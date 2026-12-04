"""Download a SMALL sample of the Datadog malicious-packages dataset.

The full repository is around 100 GB, so cloning it is not practical. This
script:
  1. clones only the file list (no file contents) - a few MB,
  2. picks one sample per malicious PyPI package (up to --count packages),
  3. downloads only those files, one by one, from GitHub.

Dataset layout: samples/pypi/<category>/<package>/<version>/<file>.zip
where category is "malicious_intent" (packages written to be malicious) or
"compromised_lib" (real libraries whose release was hijacked).

Usage:  python scripts/download_malicious.py --count 800
        python scripts/download_malicious.py --count 800 --ecosystem npm

The samples are password-protected zips (password: infected). Do NOT open or
extract them. SupplyGuard reads them in memory without running anything.
"""

import argparse
import random
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

URL = "https://github.com/DataDog/malicious-software-packages-dataset"
RAW = "https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset"

ap = argparse.ArgumentParser()
ap.add_argument("--count", type=int, default=800, help="number of malicious packages to download")
ap.add_argument("--out", default="external/datadog")
ap.add_argument("--seed", type=int, default=42)
ap.add_argument("--url", default=URL)
ap.add_argument("--raw-base", default=RAW)
ap.add_argument("--ecosystem", choices=["pypi", "npm"], default="pypi")
a = ap.parse_args()

repo = Path(a.out)


def git(*args, cwd=None):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"git {' '.join(args)} failed:\n{r.stderr}")
    return r.stdout


if not (repo / ".git").exists():
    print("step 1/3: downloading the file list only (no samples yet)...")
    repo.parent.mkdir(parents=True, exist_ok=True)
    git("clone", "--depth", "1", "--filter=blob:none", "--no-checkout", a.url, str(repo))
else:
    print("step 1/3: file list already downloaded")

commit = git("rev-parse", "HEAD", cwd=repo).strip()

print("step 2/3: choosing samples...")
MAX_REL_PATH = 150  # Windows cannot create paths longer than ~260 characters
all_paths = [p for p in git("ls-tree", "-r", "--name-only", "HEAD", cwd=repo).splitlines()
             if p.lower().endswith(".zip") and p.startswith(f"samples/{a.ecosystem}/")]
paths = [p for p in all_paths if len(p) <= MAX_REL_PATH]
if len(paths) < len(all_paths):
    print(f"  skipping {len(all_paths) - len(paths)} files with paths too long for Windows")
by_pkg: dict[str, list[str]] = {}
for p in paths:
    parts = p.split("/")
    # .../<package>/<version>/<file>.zip  -> package is 3rd from the end
    pkg = parts[-3] if len(parts) >= 4 else parts[-1]
    by_pkg.setdefault(pkg.lower(), []).append(p)
print(f"  dataset lists {len(paths)} {a.ecosystem} sample files from {len(by_pkg)} packages")

rng = random.Random(a.seed)
pkgs = sorted(by_pkg)
rng.shuffle(pkgs)
chosen = [sorted(by_pkg[pkg])[-1] for pkg in pkgs[: a.count]]  # newest file per package
(repo / f"selected_samples_{a.ecosystem}.txt").write_text("\n".join(chosen) + "\n")
cats = Counter(p.split("/")[2] for p in chosen if p.count("/") >= 3)
print("  chosen by category: " + ", ".join(f"{k}={v}" for k, v in sorted(cats.items())))

print(f"step 3/3: downloading {len(chosen)} samples...")
ok = failed = 0
for i, p in enumerate(chosen, 1):
    dest = repo / p
    try:
        if dest.exists() and dest.stat().st_size > 0:
            ok += 1
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:  # e.g. path still too long on this machine
        failed += 1
        print(f"  skip {p[:80]}...: {e.__class__.__name__}")
        continue
    url = f"{a.raw_base}/{commit}/{urllib.parse.quote(p)}"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                dest.write_bytes(r.read())
            ok += 1
            break
        except Exception as e:
            if attempt == 2:
                failed += 1
                print(f"  skip {p}: {e}")
            time.sleep(1)
    if i % 50 == 0:
        print(f"  {i}/{len(chosen)} done")

print(f"done: {ok} malicious samples in {repo / 'samples' / a.ecosystem} ({failed} failed)")
print("REMINDER: do not open or extract these files.")
