"""Static analysis of Python package source code.

Parses each .py file into an abstract syntax tree (AST) and counts patterns
that are common in malicious packages: dynamic code execution, encoded
payloads, shell commands, network calls, credential theft, and code that
runs at install time (setup.py). Produces a numeric feature vector for the
machine learning model plus human-readable findings.
"""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .archive import iter_text_files

EXEC_CALLS = {"exec", "eval", "compile"}
DYNAMIC_IMPORT = {"__import__", "import_module"}
SHELL_CALLS = {"system", "popen", "Popen", "call", "run", "check_output", "check_call", "spawn"}
DECODE_CALLS = {"b64decode", "b32decode", "b16decode", "a85decode", "decompress", "loads", "fromhex", "unhexlify"}
NETWORK_MODULES = {"socket", "urllib", "urllib2", "urllib3", "requests", "http", "httpx", "aiohttp", "ftplib", "smtplib", "paramiko"}
SHELL_MODULES = {"subprocess", "os", "pty", "commands"}

SENSITIVE_STRINGS = [
    ".ssh", "id_rsa", ".aws", "credentials", "/etc/passwd", "/etc/shadow",
    ".bash_history", "discord", "Local Storage", "leveldb", "Login Data",
    "Cookies", "wallet", ".kube", ".docker/config", "keychain", "token",
]
SUSPICIOUS_URL_PATTERNS = [
    r"discord(?:app)?\.com/api/webhooks", r"pastebin\.com", r"transfer\.sh",
    r"ngrok\.io", r"requestbin", r"webhook\.site", r"t\.me/", r"api\.telegram\.org",
    r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
]

FEATURE_NAMES = [
    "n_py_files", "n_lines", "has_setup_py", "setup_cmdclass",
    "exec_calls", "dynamic_imports", "shell_calls", "decode_calls",
    "network_imports", "shell_imports", "env_access", "sensitive_strings",
    "suspicious_urls", "long_strings", "max_string_entropy", "hex_or_b64_blobs",
    "chr_obfuscation", "parse_errors",
    "setup_exec_calls", "setup_shell_calls", "setup_network_imports",
    "setup_decode_calls", "init_shell_or_network", "pth_files",
]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _call_name(node: ast.Call) -> str | None:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.c: Counter = Counter()
        self.strings: list[str] = []
        self.has_cmdclass = False

    def visit_Import(self, node):
        for a in node.names:
            top = a.name.split(".")[0]
            if top in NETWORK_MODULES:
                self.c["network_imports"] += 1
            if top in SHELL_MODULES:
                self.c["shell_imports"] += 1
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        top = (node.module or "").split(".")[0]
        if top in NETWORK_MODULES:
            self.c["network_imports"] += 1
        if top in SHELL_MODULES:
            self.c["shell_imports"] += 1
        self.generic_visit(node)

    def visit_Call(self, node):
        name = _call_name(node)
        if name in EXEC_CALLS:
            self.c["exec_calls"] += 1
        if name in DYNAMIC_IMPORT:
            self.c["dynamic_imports"] += 1
        if name in SHELL_CALLS:
            self.c["shell_calls"] += 1
        if name in DECODE_CALLS:
            self.c["decode_calls"] += 1
        if name == "getenv":
            self.c["env_access"] += 1
        if name == "chr":
            self.c["chr_obfuscation"] += 1
        for kw in node.keywords:
            if kw.arg == "cmdclass":
                self.has_cmdclass = True
        self.generic_visit(node)

    def visit_Attribute(self, node):
        if node.attr == "environ":
            self.c["env_access"] += 1
        self.generic_visit(node)

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            self.strings.append(node.value)
        elif isinstance(node.value, bytes):
            self.strings.append(node.value.decode("latin-1"))


@dataclass
class StaticReport:
    package: str
    features: dict[str, float]
    findings: list[str] = field(default_factory=list)


_BLOB_RE = re.compile(r"^[A-Za-z0-9+/=]{80,}$|^[0-9a-fA-F]{80,}$")


def _scan_source(src: str) -> tuple[Counter, list[str], bool, bool]:
    """Return (counts, string_constants, has_cmdclass, parsed_ok)."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return Counter(), [], False, False
    v = _Visitor()
    try:
        v.visit(tree)
    except RecursionError:
        pass
    return v.c, v.strings, v.has_cmdclass, True


def analyze_package(path: str | Path, password: str | None = "infected") -> StaticReport:
    f = Counter()
    findings: list[str] = []
    max_entropy = 0.0
    url_res = [re.compile(p, re.I) for p in SUSPICIOUS_URL_PATTERNS]

    for name, src in iter_text_files(path, password):
        base = Path(name).name
        if base.endswith(".pth"):
            f["pth_files"] += 1
            if "import" in src:
                findings.append(f"{name}: .pth file runs code on every Python start-up")
            continue
        if not base.endswith((".py", ".pyw")):
            continue

        f["n_py_files"] += 1
        f["n_lines"] += src.count("\n") + 1
        counts, strings, cmdclass, ok = _scan_source(src)
        if not ok:
            f["parse_errors"] += 1
        f.update(counts)

        for s in strings:
            if len(s) >= 200:
                f["long_strings"] += 1
            if len(s) >= 40:
                max_entropy = max(max_entropy, shannon_entropy(s))
            if _BLOB_RE.match(s.strip()):
                f["hex_or_b64_blobs"] += 1
            for word in SENSITIVE_STRINGS:
                if word.lower() in s.lower():
                    f["sensitive_strings"] += 1
            for r in url_res:
                if r.search(s):
                    f["suspicious_urls"] += 1

        if base == "setup.py":
            f["has_setup_py"] = 1
            f["setup_cmdclass"] = max(f["setup_cmdclass"], int(cmdclass))
            f["setup_exec_calls"] += counts["exec_calls"]
            f["setup_shell_calls"] += counts["shell_calls"]
            f["setup_network_imports"] += counts["network_imports"]
            f["setup_decode_calls"] += counts["decode_calls"]
            if counts["network_imports"] and (counts["shell_calls"] or counts["exec_calls"]):
                findings.append(f"{name}: setup.py combines network access with code execution (runs at install time)")
            if cmdclass:
                findings.append(f"{name}: setup.py overrides install commands (cmdclass)")
        if base == "__init__.py" and (counts["shell_calls"] or counts["network_imports"]):
            f["init_shell_or_network"] += 1

        if counts["exec_calls"] and counts["decode_calls"]:
            findings.append(f"{name}: decodes data and executes it (classic hidden payload)")

    f["max_string_entropy"] = round(max_entropy, 3)
    if f["suspicious_urls"]:
        findings.append(f"{f['suspicious_urls']} suspicious URL(s) or raw IP address(es) found")
    if f["sensitive_strings"]:
        findings.append(f"{f['sensitive_strings']} reference(s) to credential or secret locations")

    features = {k: float(f.get(k, 0)) for k in FEATURE_NAMES}
    return StaticReport(package=Path(path).name, features=features, findings=findings)
