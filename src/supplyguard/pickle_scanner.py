"""Scanner for pickle-based AI model files.

PyTorch .pt/.pth/.bin and many other model files use Python's pickle format.
Loading a pickle can call any Python function, so a model file can hide code
that runs the moment someone calls torch.load(). This scanner disassembles
the pickle opcodes WITHOUT loading the file and lists every Python object
the file would import, then flags the dangerous ones.
"""

from __future__ import annotations

import io
import pickletools
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

# Imports that let a pickle run commands, code, or touch the network/files.
DANGEROUS = {
    "os": "*", "posix": "*", "nt": "*", "subprocess": "*", "pty": "*",
    "socket": "*", "shutil": "*", "runpy": "*", "webbrowser": "*",
    "ctypes": "*", "marshal": "*", "importlib": "*", "code": "*",
    "commands": "*", "sys": "*", "pickle": "*", "_pickle": "*",
    "requests": "*", "urllib": "*", "urllib.request": "*", "http.client": "*",
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr",
                 "setattr", "delattr", "globals", "locals", "input", "breakpoint"},
    "__builtin__": {"eval", "exec", "compile", "open", "__import__", "getattr"},
    "types": {"FunctionType", "CodeType", "LambdaType"},
    "operator": {"attrgetter", "methodcaller"},
}

# Imports normally found in legitimate model files.
SAFE_PREFIXES = (
    "torch", "collections.OrderedDict", "numpy.core.multiarray._reconstruct",
    "numpy.dtype", "numpy.ndarray", "numpy.core.multiarray.scalar",
    "numpy._core", "_codecs.encode", "builtins.set", "builtins.frozenset",
    "builtins.slice", "builtins.bytearray", "builtins.complex", "builtins.range",
    "sklearn", "__builtin__.set",
)

PICKLE_SUFFIXES = (".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dat", ".data")
STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "SHORT_BINSTRING", "BINSTRING", "STRING"}


@dataclass
class PickleReport:
    file: str
    verdict: str                    # "safe", "suspicious", "dangerous", "not-a-pickle"
    imports: list[str] = field(default_factory=list)
    dangerous: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)
    n_reduce: int = 0
    note: str = ""


def _is_dangerous(module: str, name: str) -> bool:
    for mod, names in DANGEROUS.items():
        if module == mod or module.startswith(mod + "."):
            return names == "*" or name in names
    return False


def _is_safe(module: str, name: str) -> bool:
    full = f"{module}.{name}"
    return any(full == p or full.startswith(p) for p in SAFE_PREFIXES)


def extract_globals(data: bytes) -> tuple[list[str], int]:
    """Return the list of 'module.name' globals referenced and the number of
    REDUCE/INST/OBJ opcodes (function calls). Raises on invalid pickles."""
    imports: list[str] = []
    calls = 0
    recent_strings: list[str] = []
    memo: dict[int, str] = {}
    for op, arg, _pos in pickletools.genops(io.BytesIO(data)):
        if op.name in STRING_OPS and isinstance(arg, (str, bytes)):
            s = arg.decode("latin-1") if isinstance(arg, bytes) else arg
            recent_strings.append(s)
        elif op.name in ("BINPUT", "LONG_BINPUT", "PUT") and recent_strings:
            memo[int(arg)] = recent_strings[-1]
        elif op.name == "MEMOIZE" and recent_strings:
            memo[len(memo)] = recent_strings[-1]
        elif op.name in ("BINGET", "LONG_BINGET", "GET") and int(arg) in memo:
            recent_strings.append(memo[int(arg)])
        elif op.name in ("GLOBAL", "INST") and isinstance(arg, str):
            module, _, name = arg.partition(" ")
            imports.append(f"{module}.{name}")
            if op.name == "INST":
                calls += 1
        elif op.name == "STACK_GLOBAL" and len(recent_strings) >= 2:
            imports.append(f"{recent_strings[-2]}.{recent_strings[-1]}")
        elif op.name in ("REDUCE", "OBJ", "NEWOBJ", "NEWOBJ_EX"):
            calls += 1
    return imports, calls


def _pickles_in(path: Path) -> list[tuple[str, bytes]]:
    data = path.read_bytes()
    if zipfile.is_zipfile(io.BytesIO(data)):  # PyTorch >= 1.6 zip format
        out = []
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for n in zf.namelist():
                if n.endswith(".pkl"):
                    out.append((f"{path.name}:{n}", zf.read(n)))
        return out
    return [(path.name, data)]


def scan_model_file(path: str | Path) -> PickleReport:
    p = Path(path)
    if p.suffix == ".safetensors":
        return PickleReport(p.name, "safe", note="safetensors format stores only tensors and cannot run code")

    all_imports: list[str] = []
    calls = 0
    parsed_any = False
    for _label, blob in _pickles_in(p):
        try:
            imps, c = extract_globals(blob)
            parsed_any = True
        except Exception:
            continue
        all_imports += imps
        calls += c

    if not parsed_any:
        return PickleReport(p.name, "not-a-pickle", note="file is not a readable pickle")

    uniq = sorted(set(all_imports))
    dangerous, unknown = [], []
    for full in uniq:
        module, _, name = full.rpartition(".")
        if _is_dangerous(module, name):
            dangerous.append(full)
        elif not _is_safe(module, name):
            unknown.append(full)

    if dangerous:
        verdict, note = "dangerous", "loading this file would call functions that can run code or commands"
    elif unknown:
        verdict, note = "suspicious", "imports objects outside the known-safe list; review before loading"
    else:
        verdict, note = "safe", "only standard tensor/container objects referenced"
    if p.with_suffix(".safetensors").exists():
        note += "; a safetensors version is available, prefer it"
    return PickleReport(p.name, verdict, uniq, dangerous, unknown, calls, note)


def scan_directory(path: str | Path) -> list[PickleReport]:
    return [scan_model_file(f) for f in sorted(Path(path).rglob("*"))
            if f.is_file() and f.suffix.lower() in PICKLE_SUFFIXES + (".safetensors",)]
