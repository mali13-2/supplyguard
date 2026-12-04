"""Download popular (benign) npm packages into data/benign_npm/.

Usage:
    node src/supplyguard/js/top_npm.mjs data/top_packages/top-npm-packages.json
    python scripts/download_benign_npm.py --count 800

Package tarballs (.tgz) are fetched directly from the npm registry with
urllib. Nothing is installed and no package code (or install script) is run.
Scoped packages such as @babel/core are saved as @babel__core-<version>.tgz.
"""

import argparse
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--count", type=int, default=800)
ap.add_argument("--skip", type=int, default=0)
ap.add_argument("--out", default="data/benign_npm")
ap.add_argument("--registry", default="https://registry.npmjs.org")
ap.add_argument("--max-mb", type=float, default=20)
a = ap.parse_args()

top = Path("data/top_packages/top-npm-packages.json")
if not top.exists():
    sys.exit("first run:  node src/supplyguard/js/top_npm.mjs data/top_packages/top-npm-packages.json")
names = [r["project"] for r in json.loads(top.read_text(encoding="utf-8-sig"))["rows"]][a.skip:a.skip + a.count]
out = Path(a.out)
out.mkdir(parents=True, exist_ok=True)

ok = 0
for i, name in enumerate(names, 1):
    try:
        url = f"{a.registry}/{urllib.parse.quote(name, safe='@')}/latest"
        with urllib.request.urlopen(url, timeout=30) as r:
            meta = json.load(r)
        version = meta["version"]
        dest = out / f"{name.replace('/', '__')}-{version}.tgz"
        if not dest.exists():
            with urllib.request.urlopen(meta["dist"]["tarball"], timeout=60) as r:
                data = r.read(int(a.max_mb * 1_000_000) + 1)
            if len(data) > a.max_mb * 1_000_000:
                continue
            dest.write_bytes(data)
        ok += 1
    except Exception as e:
        print(f"  skip {name}: {e}")
    if i % 25 == 0:
        print(f"{i}/{len(names)} tried, {ok} downloaded")
    time.sleep(0.05)
print(f"done: {ok} packages in {out}")
