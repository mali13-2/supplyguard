"""Download the list of the most downloaded PyPI packages (Hugo van Kemenade's
'top-pypi-packages' project) to data/top_packages/top-pypi-packages.json."""

import json
import sys
import urllib.request
from pathlib import Path

URLS = [
    "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json",
    "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json",
]
out = Path("data/top_packages/top-pypi-packages.json")
out.parent.mkdir(parents=True, exist_ok=True)

for url in URLS:
    try:
        with urllib.request.urlopen(url, timeout=60) as r:
            data = json.load(r)
        out.write_text(json.dumps(data))
        print(f"saved {len(data.get('rows', []))} package names -> {out}")
        sys.exit(0)
    except Exception as e:
        print(f"failed {url}: {e}")
sys.exit("could not download the top-packages list; the tool will use its small built-in list")
