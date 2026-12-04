"""Dependency resolution and CycloneDX SBOM generation.

Builds a Software Bill of Materials (SBOM) in CycloneDX 1.5 JSON format from
a requirements.txt (PyPI) or package.json (npm). For PyPI it resolves the
transitive dependency graph from PyPI metadata (no installation), and every
component is checked for typosquatting, so the SBOM doubles as a review list.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement

from . import __version__
from .typosquat import check_name, load_popular, normalize


def _pypi_json(name: str, version: str | None = None) -> dict | None:
    url = f"https://pypi.org/pypi/{name}/{version}/json" if version else f"https://pypi.org/pypi/{name}/json"
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return json.load(r)
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError):
        return None


def _pinned(req: Requirement) -> str | None:
    specs = list(req.specifier)
    return specs[0].version if len(specs) == 1 and specs[0].operator == "==" else None


def resolve_pypi(requirements: list[str], max_depth: int = 3, max_packages: int = 300) -> tuple[dict, dict]:
    """Return ({name: version}, {name: [dependency names]}) by walking PyPI's
    requires_dist metadata breadth-first."""
    env = default_environment()
    env["extra"] = ""
    versions: dict[str, str | None] = {}
    edges: dict[str, list[str]] = {}
    queue = deque()
    for line in requirements:
        try:
            req = Requirement(line)
        except InvalidRequirement:
            continue
        queue.append((req, 0))
    while queue and len(versions) < max_packages:
        req, depth = queue.popleft()
        name = normalize(req.name)
        if name in versions:
            continue
        meta = _pypi_json(req.name, _pinned(req)) or (_pypi_json(req.name) if _pinned(req) else None)
        versions[name] = meta["info"]["version"] if meta else None
        edges[name] = []
        if not meta or depth >= max_depth:
            continue
        for dep in meta["info"].get("requires_dist") or []:
            try:
                d = Requirement(dep)
                if d.marker and not d.marker.evaluate(env):
                    continue  # optional extra or a different platform
            except Exception:
                continue
            edges[name].append(normalize(d.name))
            queue.append((d, depth + 1))
    return versions, edges


def build_sbom(manifest: str | Path, resolve: bool = True, popular_file: str | None = None,
               ecosystem: str | None = None) -> dict:
    path = Path(manifest)
    ecosystem = ecosystem or ("npm" if path.name == "package.json" else "pypi")
    popular = load_popular(popular_file, ecosystem=ecosystem)
    if ecosystem == "npm":
        meta = json.loads(path.read_text(encoding="utf-8"))
        deps = {**meta.get("dependencies", {}), **meta.get("devDependencies", {})}
        versions = {n: re.sub(r"^[\^~>=<\s]+", "", str(v)) or None for n, v in deps.items()}
        edges = {n: [] for n in deps}
        root = meta.get("name", path.parent.name)
    else:
        lines = [l.split("#")[0].strip() for l in path.read_text().splitlines()]
        lines = [l for l in lines if l and not l.startswith("-")]
        if resolve:
            versions, edges = resolve_pypi(lines)
        else:
            versions = {}
            for l in lines:
                try:
                    r = Requirement(l)
                    versions[normalize(r.name)] = _pinned(r)
                except InvalidRequirement:
                    pass
            edges = {n: [] for n in versions}
        root = path.parent.resolve().name

    def purl(n, v):
        p = f"pkg:{ecosystem}/{urllib.parse.quote(n, safe='')}"
        return p + (f"@{v}" if v else "")

    refs = {n: purl(n, v) for n, v in versions.items()}
    components = []
    for n, v in versions.items():
        ts = check_name(n, popular)
        props = [{"name": "supplyguard:typosquat", "value": str(ts.is_suspicious).lower()}]
        if ts.is_suspicious:
            props.append({"name": "supplyguard:reason", "value": ts.reason})
        if v is None:
            props.append({"name": "supplyguard:note", "value": "not found on the registry or version unknown"})
        comp = {"type": "library", "bom-ref": refs[n], "name": n, "purl": refs[n], "properties": props}
        if v:
            comp["version"] = v
        components.append(comp)
    root_ref = f"root:{root}"
    top = [normalize(n) if ecosystem == "pypi" else n for n in (edges if ecosystem == "npm" else [])]
    if ecosystem == "pypi":
        children = {c for deps in edges.values() for c in deps}
        top = [n for n in versions if n not in children] or list(versions)
    dependencies = [{"ref": root_ref, "dependsOn": [refs[n] for n in top if n in refs]}]
    dependencies += [{"ref": refs[n], "dependsOn": sorted({refs[d] for d in ds if d in refs})}
                     for n, ds in edges.items() if n in refs]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "tools": {"components": [{"type": "application", "name": "supplyguard", "version": __version__}]},
            "component": {"type": "application", "bom-ref": root_ref, "name": root},
        },
        "components": components,
        "dependencies": dependencies,
    }
