"""Dynamic analysis: install a package inside a locked-down Docker container
and record what it does (processes, network connections, file access) with
strace.

Container restrictions: no network (--network none), all Linux capabilities
dropped except SYS_PTRACE (needed by strace), no privilege escalation,
read-only root file system, memory/process limits, unprivileged user, and a
time limit. Only the one package file is mounted, read-only.

SAFETY POLICY: the sandbox is used for demo samples and legitimate packages.
It refuses to run anything from the real-malware dataset folders.
"""

from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

HERE = Path(__file__).parent
IMAGE = "supplyguard-sandbox:0.2"
FORBIDDEN_PARTS = {"external", "malicious", "datadog", "samples"}

# Helper programs that pip/npm themselves run during a normal install.
EXPECTED_PROGRAMS = re.compile(r"^(python[\d.]*|pip[\d.]*|sh|dash|node|npm|npm-cli\.js|uname|ldconfig[\w.]*|"
                               r"lsb_release|getopt|cut|tr|sed|cat|ls|id|env|which)$")
SUSPICIOUS_PROGRAMS = {"curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "base64", "chmod", "crontab",
                       "systemctl", "powershell", "pwsh", "socat", "telnet", "ftp", "bash", "perl", "ruby"}
SENSITIVE_PATHS = re.compile(r"/\.ssh/|/\.aws/|/\.gnupg/|/\.docker/config|/\.kube/config|/\.pypirc|"
                             r"/\.git-credentials|/\.bash_history|/etc/shadow|/Login Data$|/Cookies$|"
                             r"/Local Storage/leveldb|/wallet\.dat$|/\.electrum/|/\.ethereum/keystore")
ALLOWED_WRITE_PREFIXES = ("/tmp", "/out", "/dev/", "/proc/", "/home/sandbox/.cache", "/home/sandbox/.npm")

_EXECVE = re.compile(r'execve\("([^"]+)", \[([^\]]*)\]')
_CONNECT4 = re.compile(r'connect\(\d+, \{sa_family=AF_INET, sin_port=htons\((\d+)\), sin_addr=inet_addr\("([^"]+)"\)')
_CONNECT6 = re.compile(r'connect\(\d+, \{sa_family=AF_INET6, sin6_port=htons\((\d+)\),.*?inet_pton\(AF_INET6, "([^"]+)"')
_OPENAT = re.compile(r'openat\((?:AT_FDCWD|\d+), "([^"]+)", ([A-Z_|]+)')


@dataclass
class DynamicReport:
    package: str
    ecosystem: str
    exit_code: int | None
    verdict: str
    network_attempts: int = 0
    remote_endpoints: list[str] = field(default_factory=list)
    processes: dict[str, int] = field(default_factory=dict)
    unexpected_processes: list[str] = field(default_factory=list)
    suspicious_processes: list[str] = field(default_factory=list)
    sensitive_file_access: list[str] = field(default_factory=list)
    writes_outside_tmp: list[str] = field(default_factory=list)
    trace_lines: int = 0
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def parse_trace(text: str, extra_allowed_writes: tuple[str, ...] = ()) -> dict:
    """Turn a raw strace log into behavior counts."""
    procs: Counter = Counter()
    endpoints: list[str] = []
    sensitive: list[str] = []
    writes: list[str] = []
    allowed = ALLOWED_WRITE_PREFIXES + tuple(extra_allowed_writes)
    lines = text.splitlines()
    for line in lines:
        m = _EXECVE.search(line)
        if m:
            procs[Path(m.group(1)).name] += 1
            continue
        m = _CONNECT4.search(line)
        if m:
            port, ip = m.groups()
            if not (ip.startswith("127.") or ip == "0.0.0.0"):
                endpoints.append(f"{ip}:{port}")
            continue
        m = _CONNECT6.search(line)
        if m:
            port, ip = m.groups()
            if ip not in ("::1", "::"):
                endpoints.append(f"[{ip}]:{port}")
            continue
        m = _OPENAT.search(line)
        if m:
            path, flags = m.groups()
            if SENSITIVE_PATHS.search(path):
                sensitive.append(path)
            # relative paths are inside the working directory (a temporary folder)
            if ("O_WRONLY" in flags or "O_RDWR" in flags or "O_CREAT" in flags) and path.startswith("/") \
                    and not path.startswith(allowed) and "/.npm/_" not in path:  # npm's own logs/cache
                writes.append(path)
    unexpected = sorted(p for p in procs if not EXPECTED_PROGRAMS.match(p))
    suspicious = sorted(p for p in procs if p in SUSPICIOUS_PROGRAMS)
    return {
        "network_attempts": len(endpoints), "remote_endpoints": sorted(set(endpoints)),
        "processes": dict(procs), "unexpected_processes": unexpected, "suspicious_processes": suspicious,
        "sensitive_file_access": sorted(set(sensitive)), "writes_outside_tmp": sorted(set(writes))[:50],
        "trace_lines": len(lines),
    }


def verdict_for(b: dict) -> str:
    if b["network_attempts"] or b["sensitive_file_access"] or b["suspicious_processes"]:
        return "MALICIOUS BEHAVIOR"
    if b["unexpected_processes"] or b["writes_outside_tmp"]:
        return "SUSPICIOUS"
    return "NO SUSPICIOUS BEHAVIOR"


def check_allowed(path: Path) -> None:
    parts = {p.lower() for p in path.resolve().parts}
    if parts & FORBIDDEN_PARTS:
        raise PermissionError(
            "Refusing to run this file: it is in a real-malware dataset folder. The sandbox is only used "
            "for demo samples and legitimate packages (see the safety policy in the report).")


def docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def build_image(force: bool = False) -> None:
    if not force and subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0:
        return
    print("building sandbox image (first time only, a few minutes)...")
    subprocess.run(["docker", "build", "-t", IMAGE, str(HERE)], check=True)


def run_sandbox(path: str | Path, ecosystem: str = "pypi", out_dir: str | Path | None = None,
                timeout: int = 120, use_docker: bool = True) -> DynamicReport:
    """Install `path` in the sandbox and analyze its behavior.
    use_docker=False runs the trace script directly on this Linux machine and
    exists ONLY for automated tests with harmless samples."""
    src = Path(path)
    check_allowed(src)
    out = Path(out_dir or Path("results") / "sandbox" / src.name.replace(".", "_"))
    out.mkdir(parents=True, exist_ok=True)
    for old in ("trace.log", "output.log", "exit_code"):
        (out / old).unlink(missing_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        pkg_dir = Path(tmp) / "pkg"
        pkg_dir.mkdir()
        shutil.copy2(src, pkg_dir / src.name)
        if use_docker:
            build_image()
            cmd = ["docker", "run", "--rm", "--network", "none",
                   "--cap-drop", "ALL", "--cap-add", "SYS_PTRACE", "--security-opt", "no-new-privileges",
                   "--read-only", "--tmpfs", "/tmp:rw,exec,size=512m",
                   "--tmpfs", "/home/sandbox:rw,size=64m,uid=1000,gid=1000",
                   "--memory", "768m", "--pids-limit", "256",
                   "-e", f"SANDBOX_TIMEOUT={timeout}",
                   "-v", f"{pkg_dir.resolve()}:/pkg:ro", "-v", f"{out.resolve()}:/out",
                   IMAGE, src.name, ecosystem]
            subprocess.run(cmd, capture_output=True, timeout=timeout + 60)
            extra = ()
        else:
            work = Path(tmp) / "work"
            work.mkdir()
            env = {"PKG_DIR": str(pkg_dir), "OUT_DIR": str(out.resolve()), "WORK_DIR": str(work),
                   "SANDBOX_TIMEOUT": str(timeout), "PATH": "/usr/local/bin:/usr/bin:/bin",
                   "HOME": str(work / "home"), "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
            (work / "home").mkdir()
            subprocess.run(["sh", str(HERE / "trace_install.sh"), src.name, ecosystem], env=env,
                           capture_output=True, timeout=timeout + 60)
            extra = (tmp, str(out.resolve()), str(Path.home() / ".npm"), str(Path.home() / ".cache"))

    trace = (out / "trace.log").read_text(errors="replace") if (out / "trace.log").exists() else ""
    code_txt = (out / "exit_code").read_text().strip() if (out / "exit_code").exists() else ""
    behavior = parse_trace(trace, extra)
    rep = DynamicReport(package=src.name, ecosystem=ecosystem,
                        exit_code=int(code_txt) if code_txt.lstrip("-").isdigit() else None,
                        verdict=verdict_for(behavior), **behavior)
    if not trace:
        rep.note = "no trace recorded (is Docker running?)"
    (out / "report.json").write_text(json.dumps(rep.to_dict(), indent=2))
    return rep


def run_batch(folder: str | Path, ecosystem: str = "pypi", limit: int = 20, out_csv: str | Path | None = None,
              use_docker: bool = True) -> list[DynamicReport]:
    files = sorted(p for p in Path(folder).iterdir()
                   if p.is_file() and p.name.lower().endswith((".tar.gz", ".whl", ".tgz", ".zip")))[:limit]
    reports = []
    for i, f in enumerate(files, 1):
        r = run_sandbox(f, ecosystem, use_docker=use_docker)
        reports.append(r)
        print(f"[{i}/{len(files)}] {r.verdict:24s} {f.name}  (network={r.network_attempts}, "
              f"sensitive={len(r.sensitive_file_access)}, unexpected={r.unexpected_processes})")
    out_csv = Path(out_csv or Path("results") / f"sandbox_{ecosystem}.csv")
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with open(out_csv, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["package", "verdict", "exit_code", "network_attempts", "sensitive_file_access",
                    "unexpected_processes", "suspicious_processes", "writes_outside_tmp"])
        for r in reports:
            w.writerow([r.package, r.verdict, r.exit_code, r.network_attempts, len(r.sensitive_file_access),
                        " ".join(r.unexpected_processes), " ".join(r.suspicious_processes),
                        len(r.writes_outside_tmp)])
    summary = Counter(r.verdict for r in reports)
    print("summary:", dict(summary), "->", out_csv)
    return reports
