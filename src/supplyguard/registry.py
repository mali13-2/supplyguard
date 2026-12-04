"""Talk to package registries without installing anything.

* PyPI-style "simple" indexes (PEP 503): pypi.org, devpi, Artifactory...
* npm registries: registry.npmjs.org, Verdaccio...

Used to download a package for scanning BEFORE it is installed, and to detect
dependency confusion: an internal package name that also exists on a public
registry, often with a higher version so pip/npm prefer the attacker's copy.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

from packaging.version import InvalidVersion, Version

from .typosquat import normalize

ARCHIVE_EXTS = (".tar.gz", ".zip", ".whl", ".tgz", ".tar.bz2")


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href = None

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")

    def handle_data(self, data):
        if self._href is not None and data.strip():
            self.links.append((self._href, data.strip()))

    def handle_endtag(self, tag):
        if tag == "a":
            self._href = None


def _get(url: str, accept: str | None = None, timeout: int = 30) -> bytes | None:
    req = urllib.request.Request(url, headers={"Accept": accept} if accept else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def file_version(filename: str) -> str | None:
    base = filename
    for ext in ARCHIVE_EXTS:
        if base.lower().endswith(ext):
            base = base[: -len(ext)]
            break
    if filename.endswith(".whl"):
        parts = base.split("-")
        return parts[1] if len(parts) > 1 else None
    return base.rsplit("-", 1)[1] if "-" in base else None


def _vkey(v: str | None):
    try:
        return (1, Version(v or ""))
    except InvalidVersion:
        return (0, Version("0"))


def simple_index_files(index_url: str, name: str) -> list[tuple[str, str, str | None]]:
    """[(filename, absolute_url, version)] for a project on a PEP 503 index."""
    page_url = f"{index_url.rstrip('/')}/{normalize(name)}/"
    html = _get(page_url)
    if html is None:
        return []
    p = _Links()
    p.feed(html.decode("utf-8", errors="replace"))
    out = []
    for href, text in p.links:
        url = urllib.parse.urljoin(page_url, href).split("#")[0]
        fname = text if text.lower().endswith(ARCHIVE_EXTS) else Path(urllib.parse.urlparse(url).path).name
        if fname.lower().endswith(ARCHIVE_EXTS):
            out.append((fname, url, file_version(fname)))
    return out


def npm_versions(registry: str, name: str) -> tuple[list[str], dict]:
    data = _get(f"{registry.rstrip('/')}/{urllib.parse.quote(name, safe='@')}", accept="application/json")
    if data is None:
        return [], {}
    meta = json.loads(data)
    return sorted(meta.get("versions", {}), key=_vkey), meta


def index_versions(index: str, name: str, ecosystem: str = "pypi") -> list[str]:
    if ecosystem == "npm":
        return npm_versions(index, name)[0]
    return sorted({v for _, _, v in simple_index_files(index, name) if v}, key=_vkey)


def download(index: str, name: str, dest: str | Path, ecosystem: str = "pypi") -> Path | None:
    """Download the newest release of `name` (no install, no code execution)."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    if ecosystem == "npm":
        versions, meta = npm_versions(index, name)
        if not versions:
            return None
        v = meta.get("dist-tags", {}).get("latest") or versions[-1]
        url = meta["versions"][v]["dist"]["tarball"]
        target = dest / f"{name.replace('/', '__')}-{v}.tgz"
    else:
        files = simple_index_files(index, name)
        if not files:
            return None
        # newest version; prefer the source archive (it contains setup.py)
        fname, url, _ = max(files, key=lambda f: (_vkey(f[2]), f[0].endswith((".tar.gz", ".zip"))))
        target = dest / fname
    data = _get(url, timeout=120)
    if data is None:
        return None
    target.write_bytes(data)
    return target


def check_confusion(names: list[str], private_index: str, public_index: str, ecosystem: str = "pypi") -> list[dict]:
    """Flag internal names that can also be installed from a public registry."""
    results = []
    for name in names:
        priv = index_versions(private_index, name, ecosystem)
        pub = index_versions(public_index, name, ecosystem)
        if not pub:
            risk, why = "OK", "name only exists on the private registry"
        elif not priv or _vkey(pub[-1]) > _vkey(priv[-1]):
            risk = "HIGH"
            why = (f"public registry has version {pub[-1]}"
                   + (f", higher than private {priv[-1]}" if priv else " and the private registry has none")
                   + ": pip/npm may install the attacker's copy")
        else:
            risk, why = "MEDIUM", f"name also exists publicly (latest {pub[-1]}); claim or block it"
        results.append({"name": name, "risk": risk, "private_versions": priv, "public_versions": pub, "reason": why})
    return results


def parse_requirements(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith("-"):
            continue
        names.append(re.split(r"[<>=!~\[; @]", line, maxsplit=1)[0])
    return names
