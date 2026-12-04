"""Typosquatting detection.

Compares a package name against a list of popular package names and flags
names that are suspiciously close to a popular one (but not identical).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path

# Small built-in fallback list so the tool works even without the full
# top-packages file. scripts/download_top_packages.py fetches the real list.
FALLBACK_POPULAR = [
    "requests", "numpy", "pandas", "urllib3", "boto3", "setuptools",
    "django", "flask", "scipy", "matplotlib", "pyyaml", "cryptography",
    "certifi", "idna", "six", "python-dateutil", "pip", "wheel",
    "tensorflow", "torch", "scikit-learn", "beautifulsoup4", "pillow",
    "colorama", "jinja2", "click", "pytest", "selenium", "openai",
]

FALLBACK_POPULAR_NPM = [
    "lodash", "express", "react", "chalk", "debug", "axios", "commander", "moment",
    "request", "semver", "uuid", "webpack", "typescript", "eslint", "jquery",
    "dotenv", "colors", "async", "minimist", "yargs", "mongoose", "socket.io",
]

# Keys that sit next to each other on a QWERTY keyboard.
_KEYBOARD_ROWS = ["1234567890-", "qwertyuiop", "asdfghjkl", "zxcvbnm"]


def _neighbors() -> dict[str, set[str]]:
    near: dict[str, set[str]] = {}
    for r, row in enumerate(_KEYBOARD_ROWS):
        for c, ch in enumerate(row):
            s = near.setdefault(ch, set())
            for dr in (-1, 0, 1):
                rr = r + dr
                if 0 <= rr < len(_KEYBOARD_ROWS):
                    for dc in (-1, 0, 1):
                        cc = c + dc
                        if 0 <= cc < len(_KEYBOARD_ROWS[rr]) and (dr, dc) != (0, 0):
                            s.add(_KEYBOARD_ROWS[rr][cc])
    return near


KEY_NEIGHBORS = _neighbors()


def normalize(name: str) -> str:
    """PEP 503 normalization: lowercase, runs of -_. become '-'."""
    return re.sub(r"[-_.]+", "-", name).lower()


def damerau_levenshtein(a: str, b: str) -> int:
    """Edit distance counting insertions, deletions, substitutions and
    swaps of two neighbouring characters."""
    da = {}
    inf = len(a) + len(b)
    d = [[inf] * (len(b) + 2) for _ in range(len(a) + 2)]
    for i in range(len(a) + 1):
        d[i + 1][0] = inf
        d[i + 1][1] = i
    for j in range(len(b) + 1):
        d[0][j + 1] = inf
        d[1][j + 1] = j
    for i in range(1, len(a) + 1):
        db = 0
        for j in range(1, len(b) + 1):
            i1 = da.get(b[j - 1], 0)
            j1 = db
            cost = 0 if a[i - 1] == b[j - 1] else 1
            if cost == 0:
                db = j
            d[i + 1][j + 1] = min(
                d[i][j] + cost,
                d[i + 1][j] + 1,
                d[i][j + 1] + 1,
                d[i1][j1] + (i - i1 - 1) + 1 + (j - j1 - 1),
            )
        da[a[i - 1]] = i
    return d[len(a) + 1][len(b) + 1]


def keyboard_typo(a: str, b: str) -> bool:
    """True if a and b differ by exactly one substitution between
    neighbouring keyboard keys (e.g. 'requesta' vs 'requests')."""
    if len(a) != len(b):
        return False
    diffs = [(x, y) for x, y in zip(a, b) if x != y]
    return len(diffs) == 1 and diffs[0][1] in KEY_NEIGHBORS.get(diffs[0][0], set())


@dataclass
class TyposquatResult:
    name: str
    is_suspicious: bool
    closest_popular: str | None
    distance: int | None
    keyboard_typo: bool
    reason: str

    def to_dict(self) -> dict:
        return asdict(self)


def load_popular(path: str | Path | None = None, limit: int = 5000, ecosystem: str = "pypi") -> list[str]:
    """Load popular package names from the JSON file produced by
    scripts/download_top_packages.py (PyPI) or js/top_npm.mjs (npm), or fall
    back to a small built-in list."""
    if path and Path(path).exists():
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        rows = data.get("rows", data) if isinstance(data, dict) else data
        names = [r["project"] if isinstance(r, dict) else r for r in rows]
        return [normalize(n) for n in names[:limit]]
    return [normalize(n) for n in (FALLBACK_POPULAR_NPM if ecosystem == "npm" else FALLBACK_POPULAR)]


def check_name(name: str, popular: list[str], max_distance: int = 2) -> TyposquatResult:
    n = normalize(name)
    if n in popular:
        return TyposquatResult(name, False, n, 0, False, "exact match with a popular package")

    best, best_d = None, None
    for p in popular:
        # Skip very short names: almost everything is "close" to them.
        if len(p) < 4 or abs(len(p) - len(n)) > max_distance:
            continue
        d = damerau_levenshtein(n, p)
        if best_d is None or d < best_d:
            best, best_d = p, d

    # Separator tricks: "python-dateutil" vs "python_dateutil" vs "pythondateutil".
    collapsed = n.replace("-", "")
    for p in popular:
        if p != n and p.replace("-", "") == collapsed:
            return TyposquatResult(name, True, p, 0, False, f"same as '{p}' with separators changed")

    if best is not None and best_d is not None and 0 < best_d <= max_distance:
        kt = keyboard_typo(n, best)
        why = "one neighbouring-key typo" if kt else f"edit distance {best_d}"
        return TyposquatResult(name, True, best, best_d, kt, f"close to popular '{best}' ({why})")

    return TyposquatResult(name, False, best, best_d, False, "not close to any popular package")
