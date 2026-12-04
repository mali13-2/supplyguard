"""Sigstore provenance checks for PyPI packages (PEP 740 attestations).

Projects that publish through PyPI "Trusted Publishing" can attach Sigstore-
signed attestations proving which CI workflow built a file. PyPI serves them
through its Integrity API:

    GET https://pypi.org/integrity/{project}/{version}/{filename}/provenance

This module (1) checks whether a file has provenance and who published it,
(2) optionally verifies the signature cryptographically with the official
`pypi-attestations` tool, and (3) measures how many popular packages publish
provenance at all.
"""

from __future__ import annotations

import csv
import json
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

from .registry import file_version
from .typosquat import normalize

INTEGRITY = "https://pypi.org/integrity/{project}/{version}/{filename}/provenance"
ACCEPT = "application/vnd.pypi.integrity.v1+json"


def fetch_provenance(project: str, version: str, filename: str) -> dict | None:
    url = INTEGRITY.format(project=normalize(project), version=version, filename=filename)
    req = urllib.request.Request(url, headers={"Accept": ACCEPT})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def publisher_info(prov: dict) -> dict:
    bundles = prov.get("attestation_bundles", []) if prov else []
    pub = bundles[0].get("publisher", {}) if bundles else {}
    return {"kind": pub.get("kind"), "repository": pub.get("repository"), "workflow": pub.get("workflow"),
            "n_attestations": sum(len(b.get("attestations", [])) for b in bundles)}


def repo_url(info: dict) -> str | None:
    repo, kind = info.get("repository"), (info.get("kind") or "").lower()
    if not repo:
        return None
    if repo.startswith("http"):
        return repo
    return f"https://gitlab.com/{repo}" if kind == "gitlab" else f"https://github.com/{repo}"


def verify_with_cli(file_url: str, repository_url: str) -> bool | None:
    """Cryptographically verify with `pypi-attestations verify pypi`.
    Returns None if the tool is not installed."""
    exe = shutil.which("pypi-attestations")
    if not exe:
        return None
    r = subprocess.run([exe, "verify", "pypi", "--repository", repository_url, file_url],
                       capture_output=True, text=True, timeout=180)
    return r.returncode == 0


def check_package(name: str, version: str | None = None, verify: bool = True) -> list[dict]:
    url = f"https://pypi.org/pypi/{name}/{version}/json" if version else f"https://pypi.org/pypi/{name}/json"
    with urllib.request.urlopen(url, timeout=30) as r:
        meta = json.load(r)
    version = meta["info"]["version"]
    out = []
    for f in meta.get("urls", []):
        prov = fetch_provenance(name, version, f["filename"])
        info = publisher_info(prov)
        verified = None
        if prov and verify and repo_url(info):
            verified = verify_with_cli(f["url"], repo_url(info))
        out.append({"file": f["filename"], "version": version, "has_provenance": prov is not None,
                    **info, "verified": verified})
    return out


def _project_from_filename(fname: str) -> str:
    base = fname
    for ext in (".tar.gz", ".zip", ".whl"):
        if base.endswith(ext):
            base = base[: -len(ext)]
    return base.split("-")[0] if fname.endswith(".whl") else base.rsplit("-", 1)[0]


def measure(benign_dir: str, out_dir: str = "results", verify_sample: int = 20) -> dict:
    """How many of the downloaded popular packages publish provenance?"""
    files = sorted(p.name for p in Path(benign_dir).iterdir() if p.is_file())
    rows, kinds = [], Counter()
    verified_ok = verified_tried = 0
    for i, fname in enumerate(files, 1):
        project, version = _project_from_filename(fname), file_version(fname)
        try:
            prov = fetch_provenance(project, version, fname) if version else None
            info = publisher_info(prov)
        except Exception as e:
            print(f"  skip {fname}: {e}")
            continue
        verified = None
        if prov and verified_tried < verify_sample and repo_url(info):
            file_url = None
            try:
                with urllib.request.urlopen(f"https://pypi.org/pypi/{project}/{version}/json", timeout=30) as r:
                    file_url = next((u["url"] for u in json.load(r)["urls"] if u["filename"] == fname), None)
            except Exception:
                pass
            if file_url:
                verified = verify_with_cli(file_url, repo_url(info))
                if verified is not None:
                    verified_tried += 1
                    verified_ok += int(verified)
        if prov:
            kinds[info["kind"] or "unknown"] += 1
        rows.append({"file": fname, "project": project, "version": version, "has_provenance": prov is not None,
                     "publisher_kind": info["kind"], "repository": info["repository"], "verified": verified})
        if i % 50 == 0:
            print(f"  {i}/{len(files)} checked, {sum(r['has_provenance'] for r in rows)} with provenance")
        time.sleep(0.05)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "provenance.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else ["file"])
        w.writeheader()
        w.writerows(rows)
    with_prov = sum(r["has_provenance"] for r in rows)
    summary = {"packages_checked": len(rows), "with_provenance": with_prov,
               "percent_with_provenance": round(100 * with_prov / max(len(rows), 1), 1),
               "publisher_kinds": dict(kinds), "signatures_verified": verified_ok,
               "signatures_checked": verified_tried}
    (out / "provenance_summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return summary
