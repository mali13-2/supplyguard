"""Static analysis of npm (JavaScript) packages.

JavaScript files are parsed into abstract syntax trees with the Acorn parser
(run through Node.js, see js/analyze.js). If Node.js or Acorn is not
available, a simpler regular-expression analyzer is used instead, and the
report says so.

npm attacks usually live in package.json lifecycle scripts (preinstall,
install, postinstall), which npm runs automatically during `npm install`.
To reuse the same machine learning pipeline as PyPI, npm signals are mapped
onto the same 24 feature names:

  n_py_files            -> number of JavaScript files
  has_setup_py          -> package.json has an install-time lifecycle script
  setup_cmdclass        -> number of install-time lifecycle scripts
  setup_*               -> signals inside install-time scripts
  init_shell_or_network -> shell/network use in the package's main file
  pth_files             -> native build files (binding.gyp)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections import Counter
from functools import lru_cache
from pathlib import Path, PurePosixPath

from .archive import iter_package_files
from .static_analyzer import (FEATURE_NAMES, SENSITIVE_STRINGS, SUSPICIOUS_URL_PATTERNS, StaticReport,
                              _BLOB_RE, shannon_entropy)

JS_DIR = Path(__file__).parent / "js"
JS_SUFFIXES = (".js", ".mjs", ".cjs")
LIFECYCLE = ("preinstall", "install", "postinstall")
MAX_JS_BYTES = 8_000_000  # per package, sent to the parser

_URL_RES = [re.compile(p, re.I) for p in SUSPICIOUS_URL_PATTERNS]
_SHELL_WORDS = re.compile(r"\b(curl|wget|bash|sh\s+-c|powershell|nc|ncat|netcat|/dev/tcp|chmod|base64)\b", re.I)


@lru_cache(maxsize=4)
def _acorn_resolves(node_path: str) -> bool:
    try:
        r = subprocess.run(["node", "-e", "require.resolve('acorn'); require.resolve('acorn-walk')"],
                           capture_output=True, timeout=30, env=_node_env(), cwd=str(JS_DIR))
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def node_available() -> bool:
    """True if Node.js is installed AND the acorn parser can be loaded."""
    return shutil.which("node") is not None and _acorn_resolves(os.environ.get("NODE_PATH", ""))


def _node_env() -> dict:
    env = dict(os.environ)
    paths = [str(JS_DIR / "node_modules")] + ([env["NODE_PATH"]] if env.get("NODE_PATH") else [])
    env["NODE_PATH"] = os.pathsep.join(paths)
    return env


def _acorn_analyze(files: list[tuple[str, str]]) -> dict[str, dict] | None:
    """Return {name: {"ok", "counts", "strings"}} or None if Node/Acorn fail."""
    if not files or not node_available():
        return None
    payload = json.dumps({"files": [{"name": n, "code": c} for n, c in files]})
    try:
        r = subprocess.run(["node", str(JS_DIR / "analyze.js")], input=payload, capture_output=True,
                           text=True, encoding="utf-8", timeout=180, env=_node_env())
        if r.returncode != 0:
            return None
        return {f["name"]: f for f in json.loads(r.stdout)["files"]}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError):
        return None


_RX = {
    "exec_calls": re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.run\w*\s*\("),
    "dynamic_imports": re.compile(r"\brequire\s*\(\s*[^'\"`\s)]"),
    "shell_calls": re.compile(r"\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\("),
    "decode_calls": re.compile(r"Buffer\.from\([^)]*['\"](?:base64|hex)['\"]|\batob\s*\(|\b(?:inflate|gunzip)Sync\s*\("),
    "network_imports": re.compile(r"(?:require\s*\(|from\s+)\s*['\"](?:node:)?(?:https?|net|dns|tls|dgram|axios|node-fetch|request|got|ws)['\"]"),
    "shell_imports": re.compile(r"(?:require\s*\(|from\s+)\s*['\"](?:node:)?child_process['\"]"),
    "env_access": re.compile(r"\bprocess\.env\b"),
    "chr_obfuscation": re.compile(r"String\.fromCharCode\s*\("),
}
_STR_RE = re.compile(r"'([^'\\\n]{4,})'|\"([^\"\\\n]{4,})\"|`([^`\\]{4,})`")


_BARE_SHELL = re.compile(r"(?<![.\w])(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\(")


def _regex_analyze(code: str) -> dict:
    counts = {k: len(rx.findall(code)) for k, rx in _RX.items()}
    if counts["shell_imports"]:
        counts["shell_calls"] += len(_BARE_SHELL.findall(code))
    strings = [a or b or c for a, b, c in _STR_RE.findall(code)][:3000]
    return {"ok": False, "counts": counts, "strings": strings}


def _script_targets(script: str, js_names: dict[str, str]) -> list[str]:
    """Map 'node ./scripts/post.js && echo hi' to the package's file names."""
    out = []
    for ref in re.findall(r"([\w@./\\-]+\.(?:c|m)?js)\b", script):
        ref = ref.replace("\\", "/").lstrip("./")
        for short, full in js_names.items():
            if short == ref or short.endswith("/" + ref):
                out.append(full)
    return out


def analyze_npm_package(path: str | Path, password: str | None = "infected") -> StaticReport:
    files = {}
    pkg_json_name, pkg_json_depth = None, 99
    gyp = 0
    total = 0
    for name, content in iter_package_files(path, password):
        n = name.replace("\\", "/")
        low = n.lower()
        if low.endswith("/node_modules") or "/node_modules/" in low:
            continue
        if PurePosixPath(n).name == "package.json":
            depth = n.count("/")
            if depth < pkg_json_depth:
                pkg_json_name, pkg_json_depth = n, depth
                files["__package.json__"] = content.decode("utf-8", errors="replace")
        elif low.endswith(JS_SUFFIXES) and total < MAX_JS_BYTES:
            files[n] = content.decode("utf-8", errors="replace")
            total += len(content)
        elif PurePosixPath(n).name == "binding.gyp":
            gyp += 1

    f = Counter()
    findings: list[str] = []
    f["pth_files"] = gyp
    root = pkg_json_name.rsplit("/", 1)[0] + "/" if pkg_json_name and "/" in pkg_json_name else ""
    js_short = {k[len(root):] if k.startswith(root) else k: k for k in files if k != "__package.json__"}

    meta = {}
    if "__package.json__" in files:
        try:
            meta = json.loads(files.pop("__package.json__"))
        except json.JSONDecodeError:
            f["parse_errors"] += 1
            files.pop("__package.json__", None)
    scripts = meta.get("scripts", {}) if isinstance(meta, dict) else {}
    scripts = scripts if isinstance(scripts, dict) else {}
    hooks = {k: str(v) for k, v in scripts.items() if k in LIFECYCLE}
    f["has_setup_py"] = int(bool(hooks))
    f["setup_cmdclass"] = len(hooks)
    install_files: set[str] = set()
    for hook, cmd in hooks.items():
        install_files.update(_script_targets(cmd, js_short))
        if _SHELL_WORDS.search(cmd):
            f["setup_shell_calls"] += 1
            findings.append(f"package.json '{hook}' script runs shell commands: {cmd[:80]}")
        if re.search(r"https?://", cmd):
            f["setup_network_imports"] += 1
        if re.search(r"base64\s+(-d|--decode)", cmd):
            f["setup_decode_calls"] += 1
        for r in _URL_RES:
            if r.search(cmd):
                f["suspicious_urls"] += 1
    if hooks:
        findings.append("package.json runs code at install time: " + ", ".join(sorted(hooks)))

    main = str(meta.get("main", "index.js")) if isinstance(meta, dict) else "index.js"
    main_files = set(_script_targets(main if main.endswith(JS_SUFFIXES) else main + ".js", js_short))

    names = list(files)
    acorn = _acorn_analyze([(n, files[n]) for n in names])
    max_entropy = 0.0
    for n in names:
        code = files[n]
        res = acorn.get(n) if acorn else None
        if not res or not res.get("ok"):
            if acorn is not None:
                f["parse_errors"] += 1
            res = _regex_analyze(code)
        c = res["counts"]
        f["n_py_files"] += 1
        f["n_lines"] += code.count("\n") + 1
        for k in ("exec_calls", "dynamic_imports", "shell_calls", "decode_calls", "network_imports",
                  "shell_imports", "env_access", "chr_obfuscation"):
            f[k] += c.get(k, 0)
        for s in res.get("strings", []):
            if len(s) >= 200:
                f["long_strings"] += 1
            if len(s) >= 40:
                max_entropy = max(max_entropy, shannon_entropy(s))
            if _BLOB_RE.match(s.strip()):
                f["hex_or_b64_blobs"] += 1
            low = s.lower()
            f["sensitive_strings"] += sum(1 for w in SENSITIVE_STRINGS if w.lower() in low)
            f["suspicious_urls"] += sum(1 for r in _URL_RES if r.search(s))
        if n in install_files:
            f["setup_exec_calls"] += c.get("exec_calls", 0)
            f["setup_shell_calls"] += c.get("shell_calls", 0)
            f["setup_network_imports"] += c.get("network_imports", 0)
            f["setup_decode_calls"] += c.get("decode_calls", 0)
            if c.get("network_imports") and (c.get("shell_calls") or c.get("exec_calls") or c.get("env_access")):
                findings.append(f"{n}: install script combines network access with code execution or env access")
        if n in main_files and (c.get("shell_calls") or c.get("network_imports")):
            f["init_shell_or_network"] += 1
        if c.get("exec_calls") and c.get("decode_calls"):
            findings.append(f"{n}: decodes data and executes it (classic hidden payload)")

    f["max_string_entropy"] = round(max_entropy, 3)
    if f["suspicious_urls"]:
        findings.append(f"{f['suspicious_urls']} suspicious URL(s) or raw IP address(es) found")
    if f["sensitive_strings"]:
        findings.append(f"{f['sensitive_strings']} reference(s) to credential or secret locations")
    features = {k: float(f.get(k, 0)) for k in FEATURE_NAMES}
    report = StaticReport(package=Path(path).name, features=features, findings=findings)
    report.parser = "acorn" if acorn is not None else "regex-fallback"  # type: ignore[attr-defined]
    return report
