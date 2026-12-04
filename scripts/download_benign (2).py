"""Download source archives of popular (benign) PyPI packages into data/benign/.

Usage:  python scripts/download_benign.py --count 800

Files are fetched directly from PyPI's JSON API with urllib. Nothing is
installed and no package code is run (unlike 'pip download', which can run
setup.py to read metadata). Source distributions (.tar.gz) are preferred
because they contain setup.py, where most install-time attacks live.
"""

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--count", type=int, default=800)
ap.add_argument("--skip", type=int, default=0, help="skip the first N names")
ap.add_argument("--out", default="data/benign")
ap.add_argument("--max-mb", type=float, default=20, help="skip archives bigger than this")
a = ap.parse_args()

top = Path("data/top_packages/top-pypi-packages.json")
if not top.exists():
    sys.exit("run scripts/download_top_packages.py first")
names = [r["project"] for r in json.loads(top.read_text())["rows"]][a.skip:a.skip + a.count]
out = Path(a.out)
out.mkdir(parents=True, exist_ok=True)


def pick_file(urls):
    sdists = [u for u in urls if u["packagetype"] == "sdist"]
    wheels = [u for u in urls if u["packagetype"] == "bdist_wheel" and "none-any" in u["filename"]]
    for u in sdists + wheels:
        if u["size"] <= a.max_mb * 1_000_000:
            return u
    return None


ok = 0
for i, name in enumerate(names, 1):
    try:
        with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/json", timeout=30) as r:
            info = json.load(r)
        f = pick_file(info.get("urls", []))
        if f is None:
            continue
        dest = out / f["filename"]
        if not dest.exists():
            urllib.request.urlretrieve(f["url"], dest)
        ok += 1
    except Exception as e:
        print(f"  skip {name}: {e}")
    if i % 25 == 0:
        print(f"{i}/{len(names)} tried, {ok} downloaded")
    time.sleep(0.1)  # be polite to PyPI
print(f"done: {ok} packages in {out}")
