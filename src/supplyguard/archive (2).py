"""Safe reading of package archives.

Files are read into memory only. Nothing is extracted to disk and no code
from the package is ever executed. Supports source distributions (.tar.gz),
wheels (.whl), zip files (including password-protected sample archives such
as the Datadog dataset, password 'infected'), nested archives, and plain
directories.
"""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path
from typing import Iterator

MAX_FILE_BYTES = 2_000_000      # skip single files bigger than 2 MB
MAX_TOTAL_BYTES = 50_000_000    # stop after reading 50 MB from one package
MAX_DEPTH = 3                   # nested archives

TEXT_SUFFIXES = (".py", ".pyw", ".cfg", ".toml", ".txt", ".pth", ".sh", ".js", ".json")


def _is_archive_name(name: str) -> bool:
    n = name.lower()
    return n.endswith((".tar.gz", ".tgz", ".tar", ".tar.bz2", ".zip", ".whl"))


def _iter_zip(data: bytes, password: bytes | None, depth: int, budget: list[int]):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size > MAX_FILE_BYTES:
                continue
            if budget[0] <= 0:
                return
            try:
                content = zf.read(info, pwd=password)
            except RuntimeError:
                continue  # wrong / missing password
            budget[0] -= len(content)
            yield from _dispatch(info.filename, content, password, depth, budget)


def _iter_tar(data: bytes, password: bytes | None, depth: int, budget: list[int]):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for m in tf.getmembers():
            if not m.isfile() or m.size > MAX_FILE_BYTES:
                continue  # skips symlinks, devices, etc.
            if budget[0] <= 0:
                return
            f = tf.extractfile(m)
            if f is None:
                continue
            content = f.read()
            budget[0] -= len(content)
            yield from _dispatch(m.name, content, password, depth, budget)


def _dispatch(name: str, content: bytes, password, depth: int, budget):
    if _is_archive_name(name) and depth < MAX_DEPTH:
        try:
            if name.lower().endswith((".zip", ".whl")):
                yield from _iter_zip(content, password, depth + 1, budget)
            else:
                yield from _iter_tar(content, password, depth + 1, budget)
            return
        except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError):
            pass
    yield name, content


def iter_package_files(path: str | Path, password: str | None = "infected") -> Iterator[tuple[str, bytes]]:
    """Yield (relative_name, bytes) for every file inside a package."""
    p = Path(path)
    pwd = password.encode() if password else None
    budget = [MAX_TOTAL_BYTES]
    if p.is_dir():
        for f in sorted(p.rglob("*")):
            if f.is_file() and not f.is_symlink() and f.stat().st_size <= MAX_FILE_BYTES:
                content = f.read_bytes()
                budget[0] -= len(content)
                if budget[0] <= 0:
                    return
                yield from _dispatch(str(f.relative_to(p)), content, pwd, 0, budget)
        return
    data = p.read_bytes()
    yield from _dispatch(p.name, data, pwd, 0, budget)


def iter_text_files(path: str | Path, password: str | None = "infected") -> Iterator[tuple[str, str]]:
    """Like iter_package_files, but only text/code files, decoded as UTF-8."""
    for name, content in iter_package_files(path, password):
        if name.lower().endswith(TEXT_SUFFIXES) or Path(name).name in ("setup.py", "PKG-INFO", "METADATA"):
            yield name, content.decode("utf-8", errors="replace")
