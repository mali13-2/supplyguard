"""Build the labelled feature dataset (CSV) from folders of packages.

data/malicious/  -> label 1   (e.g. Datadog malicious-software-packages-dataset)
data/benign/     -> label 0   (downloaded popular PyPI packages)

The same builder handles npm packages with ecosystem="npm".

Every archive file (.zip/.tar.gz/.whl) counts as one sample. A directory with
no archives inside counts as one sample too.
"""

from __future__ import annotations

import csv
import sys
import time
from pathlib import Path

from .features import ALL_FEATURES, extract_features, guess_package_name
from .typosquat import load_popular

ARCHIVE_EXT = (".zip", ".tar.gz", ".tgz", ".whl", ".tar.bz2", ".tar")


def find_samples(root: Path) -> list[Path]:
    archives = [p for p in root.rglob("*") if p.is_file() and p.name.lower().endswith(ARCHIVE_EXT)]
    if archives:
        return sorted(archives)
    return sorted(p for p in root.iterdir() if p.is_dir())


def cap_versions(samples: list[Path], max_per_name: int, ecosystem: str = "pypi") -> list[Path]:
    """Some malicious packages were uploaded in dozens of near-identical
    versions. Keep at most max_per_name versions per package name so a few
    packages do not dominate the dataset."""
    seen: dict[str, int] = {}
    kept = []
    for s in samples:
        n = guess_package_name(s, ecosystem).lower()
        if seen.get(n, 0) < max_per_name:
            kept.append(s)
            seen[n] = seen.get(n, 0) + 1
    return kept


def build(malicious_dir: str, benign_dir: str, out_csv: str, popular_file: str | None = None,
          limit_per_class: int | None = None, max_per_name: int = 2, ecosystem: str = "pypi") -> int:
    popular = load_popular(popular_file, ecosystem=ecosystem)
    print(f"ecosystem: {ecosystem}, popular names loaded: {len(popular)}")
    rows = []
    for label, folder in ((1, malicious_dir), (0, benign_dir)):
        samples = cap_versions(find_samples(Path(folder)), max_per_name, ecosystem)
        if limit_per_class:
            samples = samples[:limit_per_class]
        print(f"[{'malicious' if label else 'benign'}] {len(samples)} samples in {folder}")
        t0 = time.time()
        for i, s in enumerate(samples, 1):
            name = guess_package_name(s, ecosystem)
            try:
                feats, findings = extract_features(s, popular, name=name, exclude_self=True, ecosystem=ecosystem)
            except Exception as e:  # a broken archive should not stop the run
                print(f"  skip {s.name}: {e}", file=sys.stderr)
                continue
            rows.append({"name": name, "label": label, "path": str(s), "n_findings": len(findings), **feats})
            if i % 100 == 0:
                print(f"  {i}/{len(samples)} done ({time.time() - t0:.0f}s)")

    Path(out_csv).parent.mkdir(parents=True, exist_ok=True)
    with open(out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["name", "label", "path", "n_findings"] + ALL_FEATURES)
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {len(rows)} rows -> {out_csv}")
    return len(rows)
