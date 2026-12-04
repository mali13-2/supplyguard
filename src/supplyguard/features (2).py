"""Combine all analyzers into one feature vector per package."""

from __future__ import annotations

import re
from pathlib import Path

from .static_analyzer import FEATURE_NAMES as STATIC_FEATURES, analyze_package
from .typosquat import check_name, normalize

ALL_FEATURES = STATIC_FEATURES + ["typosquat_flag", "typosquat_distance", "name_length", "name_digits"]

_VERSION_RE = re.compile(r"[-_]v?\d+(\.\d+)*.*$")
ARCHIVE_EXTS = (".tar.gz", ".tgz", ".tar.bz2", ".zip", ".whl", ".tar")


def guess_package_name(path: str | Path, ecosystem: str = "pypi") -> str:
    """Turn 'requests-2.31.0.tar.gz', '2023-01-01-reqeusts-v1.0.zip' or
    '@babel__core-7.2.0.tgz' into a package name."""
    base = Path(path).name
    for ext in ARCHIVE_EXTS:
        if base.lower().endswith(ext):
            base = base[: -len(ext)]
            break
    base = re.sub(r"^\d{4}-\d{2}-\d{2}-", "", base)  # Datadog date prefix
    name = _VERSION_RE.sub("", base) or base
    if ecosystem == "npm":
        name = name.replace("__", "/")  # scoped packages are saved as @scope__name
    return name


def extract_features(path: str | Path, popular: list[str], name: str | None = None,
                     exclude_self: bool = False, ecosystem: str = "pypi") -> tuple[dict, list[str]]:
    """exclude_self=True is used when BUILDING THE TRAINING SET: the benign
    samples come from the popular-packages list, so without it every benign
    package would be an exact match (distance 0) and the model would learn
    "in the list = benign" instead of anything useful (label leakage)."""
    name = name or guess_package_name(path, ecosystem)
    if ecosystem == "npm":
        from .npm_analyzer import analyze_npm_package
        static = analyze_npm_package(path)
    else:
        static = analyze_package(path)
    if exclude_self:
        own = normalize(name)
        popular = [p for p in popular if p != own]
    ts = check_name(name, popular)
    feats = dict(static.features)
    feats["typosquat_flag"] = float(ts.is_suspicious)
    feats["typosquat_distance"] = float(ts.distance if ts.distance is not None else 10)
    feats["name_length"] = float(len(name))
    feats["name_digits"] = float(sum(ch.isdigit() for ch in name))
    findings = list(static.findings)
    if ts.is_suspicious:
        findings.insert(0, f"name '{name}' looks like typosquatting: {ts.reason}")
    return feats, findings
