"""Command-line interface.

Static analysis
    supplyguard check-name reqeusts [--ecosystem npm]
    supplyguard scan package.tar.gz [--ecosystem npm]
    supplyguard scan-model model.pt
    supplyguard scan-requirements requirements.txt [--index-url URL]
    supplyguard scan-npm package.json --registry URL
Registries and supply chain
    supplyguard check-confusion --internal acme-billing --private-index URL --public-index URL
    supplyguard sbom requirements.txt -o sbom.json
    supplyguard provenance requests | supplyguard provenance-measure
Dynamic analysis
    supplyguard sandbox demo/reqeusts-2.31.0.tar.gz | supplyguard sandbox-batch data/benign --limit 20
Machine learning
    supplyguard build-dataset | train [--embeddings F] | temporal | retrain
    supplyguard embed | finetune   (code is read in memory; nothing written to disk)
Other
    supplyguard serve | demo

Exit code 1 means "blocked", so the tool can stop a CI pipeline.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

POPULAR = {"pypi": "data/top_packages/top-pypi-packages.json", "npm": "data/top_packages/top-npm-packages.json"}
MODELS = {"pypi": "results/model.joblib", "npm": "results_npm/model.joblib"}
RED, YELLOW, GREEN, END = "\033[91m", "\033[93m", "\033[92m", "\033[0m"


def _popular(a, eco: str):
    from .typosquat import load_popular
    return load_popular(a.popular or POPULAR[eco], ecosystem=eco)


def _risk(feats: dict, model_path: str) -> tuple[float | None, str]:
    p = Path(model_path)
    if not p.exists():
        return None, "no trained model found, using rule findings only"
    import joblib
    bundle = joblib.load(p)
    x = [[feats[f] for f in bundle["features"]]]
    return float(bundle["model"].predict_proba(x)[0, 1]), f"model: {bundle['name']}"


def cmd_check_name(a) -> int:
    from .typosquat import check_name
    r = check_name(a.name, _popular(a, a.ecosystem))
    color = RED if r.is_suspicious else GREEN
    print(f"{color}{'SUSPICIOUS' if r.is_suspicious else 'OK'}{END}  {a.name}: {r.reason}")
    return 1 if r.is_suspicious else 0


def scan_one(path: str, eco: str, a, name: str | None = None, quiet_json: bool = False) -> int:
    from .features import extract_features
    feats, findings = extract_features(path, _popular(a, eco), name=name, ecosystem=eco)
    score, how = _risk(feats, getattr(a, "model", None) or MODELS[eco])
    threshold = getattr(a, "threshold", 0.5)
    if score is None:
        blocked = len(findings) >= 2
        verdict = "BLOCK" if blocked else ("WARN" if findings else "ALLOW")
    else:
        blocked = score >= threshold
        verdict = "BLOCK" if blocked else ("WARN" if score >= threshold / 2 or findings else "ALLOW")
    if getattr(a, "json", False) and not quiet_json:
        print(json.dumps({"package": Path(path).name, "ecosystem": eco, "verdict": verdict, "risk": score,
                          "findings": findings, "features": feats}, indent=2))
    else:
        color = {"BLOCK": RED, "WARN": YELLOW, "ALLOW": GREEN}[verdict]
        risk_txt = f"risk={score:.2f}" if score is not None else "risk=n/a"
        print(f"{color}{verdict}{END}  {Path(path).name}  ({risk_txt}, {how})")
        for f in findings:
            print(f"   - {f}")
    return 1 if blocked else 0


def cmd_scan(a) -> int:
    return scan_one(a.path, a.ecosystem, a, name=a.name)


def cmd_scan_model(a) -> int:
    from .pickle_scanner import scan_model_file, scan_directory
    p = Path(a.path)
    reports = scan_directory(p) if p.is_dir() else [scan_model_file(p)]
    worst = 0
    for r in reports:
        color = {"dangerous": RED, "suspicious": YELLOW}.get(r.verdict, GREEN)
        print(f"{color}{r.verdict.upper()}{END}  {r.file}: {r.note}")
        for d in r.dangerous:
            print(f"   - dangerous import: {d}")
        for u in r.unknown[:10]:
            print(f"   - unknown import: {u}")
        if r.verdict == "dangerous" or (a.strict and r.verdict == "suspicious"):
            worst = 1
    return worst


def cmd_scan_requirements(a) -> int:
    """Typosquatting check for every requirement; with --index-url each package
    is also downloaded from that index (not installed) and fully scanned."""
    from .registry import download, parse_requirements
    from .typosquat import check_name
    popular = _popular(a, "pypi")
    blocked = 0
    names = parse_requirements(Path(a.file).read_text())
    for name in names:
        r = check_name(name, popular)
        if r.is_suspicious:
            blocked = 1
            print(f"{RED}BLOCK{END}  {name}: {r.reason}")
        else:
            print(f"{GREEN}OK{END}     {name}")
    if a.index_url:
        print(f"\ndownloading and scanning each package from {a.index_url} (nothing is installed)")
        with tempfile.TemporaryDirectory() as tmp:
            for name in names:
                pkg = download(a.index_url, name, tmp)
                if pkg is None:
                    print(f"{YELLOW}MISSING{END} {name}: not on this index")
                    continue
                blocked |= scan_one(str(pkg), "pypi", a, name=name)
    if a.packages_dir:
        for pkg in sorted(Path(a.packages_dir).iterdir()):
            blocked |= scan_one(str(pkg), "pypi", a)
    return blocked


def cmd_scan_npm(a) -> int:
    """Check and scan every dependency of a package.json from an npm registry."""
    from .registry import download
    from .typosquat import check_name
    meta = json.loads(Path(a.file).read_text(encoding="utf-8"))
    names = list({**meta.get("dependencies", {}), **meta.get("devDependencies", {})})
    popular = _popular(a, "npm")
    blocked = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name in names:
            r = check_name(name, popular)
            if r.is_suspicious:
                print(f"{RED}TYPOSQUAT{END} {name}: {r.reason}")
            pkg = download(a.registry, name, tmp, ecosystem="npm")
            if pkg is None:
                print(f"{YELLOW}MISSING{END} {name}: not on {a.registry}")
                blocked |= int(r.is_suspicious)
                continue
            blocked |= scan_one(str(pkg), "npm", a, name=name) | int(r.is_suspicious)
    return blocked


def cmd_check_confusion(a) -> int:
    from .registry import check_confusion
    names = list(a.internal or [])
    if a.internal_file:
        from .registry import parse_requirements
        names += parse_requirements(Path(a.internal_file).read_text())
    public = a.public_index or ("https://registry.npmjs.org" if a.ecosystem == "npm" else "https://pypi.org/simple")
    worst = 0
    for r in check_confusion(names, a.private_index, public, a.ecosystem):
        color = {"HIGH": RED, "MEDIUM": YELLOW}.get(r["risk"], GREEN)
        print(f"{color}{r['risk']:6s}{END} {r['name']}: {r['reason']}")
        worst |= int(r["risk"] == "HIGH")
    return worst


def cmd_sbom(a) -> int:
    from .sbom import build_sbom
    bom = build_sbom(a.manifest, resolve=not a.no_resolve, popular_file=a.popular)
    Path(a.out).write_text(json.dumps(bom, indent=2))
    flagged = [c["name"] for c in bom["components"]
               if any(p["name"] == "supplyguard:typosquat" and p["value"] == "true" for p in c["properties"])]
    print(f"CycloneDX SBOM with {len(bom['components'])} components -> {a.out}")
    for n in flagged:
        print(f"{RED}FLAGGED{END} {n}: possible typosquat")
    return 1 if flagged else 0


def cmd_provenance(a) -> int:
    from .provenance import check_package
    for r in check_package(a.name, a.version, verify=not a.no_verify):
        if r["has_provenance"]:
            v = {True: f"{GREEN}signature verified{END}", False: f"{RED}VERIFICATION FAILED{END}",
                 None: "signature not checked (install pypi-attestations)"}[r["verified"]]
            print(f"{GREEN}PROVENANCE{END} {r['file']}: published by {r['kind']} {r['repository']} "
                  f"({r['workflow']}); {v}")
        else:
            print(f"{YELLOW}NONE{END}       {r['file']}: no Sigstore provenance published")
    return 0


def cmd_provenance_measure(a) -> int:
    from .provenance import measure
    measure(a.benign, a.out, a.verify_sample)
    return 0


def cmd_sandbox(a) -> int:
    from .sandbox import docker_available, run_sandbox
    if not a.no_docker and not docker_available():
        print(f"{RED}Docker is not running.{END} Start Docker Desktop and wait for 'Engine running'.")
        return 2
    r = run_sandbox(a.path, a.ecosystem, timeout=a.timeout, use_docker=not a.no_docker)
    color = {"MALICIOUS BEHAVIOR": RED, "SUSPICIOUS": YELLOW}.get(r.verdict, GREEN)
    print(f"{color}{r.verdict}{END}  {r.package}  (install exit code {r.exit_code}, {r.trace_lines} syscalls traced)")
    for ep in r.remote_endpoints:
        print(f"   - network connection attempt to {ep}")
    for p in r.sensitive_file_access:
        print(f"   - accessed sensitive file {p}")
    for p in r.unexpected_processes:
        print(f"   - started program '{p}'{'  (suspicious)' if p in r.suspicious_processes else ''}")
    for p in r.writes_outside_tmp[:5]:
        print(f"   - wrote outside temporary folders: {p}")
    if r.note:
        print(f"   note: {r.note}")
    return 1 if r.verdict == "MALICIOUS BEHAVIOR" else 0


def cmd_sandbox_batch(a) -> int:
    from .sandbox import docker_available, run_batch
    if not docker_available():
        print(f"{RED}Docker is not running.{END}")
        return 2
    run_batch(a.folder, a.ecosystem, a.limit)
    return 0


def cmd_build_dataset(a) -> int:
    from .dataset import build
    build(a.malicious, a.benign, a.out, a.popular or POPULAR[a.ecosystem], a.limit, a.max_per_name, a.ecosystem)
    return 0


def cmd_train(a) -> int:
    from .train import run
    run(a.dataset, a.out, embeddings=a.embeddings)
    return 0


def cmd_temporal(a) -> int:
    from .temporal import run_temporal
    run_temporal(a.dataset, a.out, a.periods)
    return 0


def cmd_retrain(a) -> int:
    from .temporal import retrain_and_promote
    retrain_and_promote(a.dataset, a.eval, a.model)
    return 0


def cmd_extract_text(a) -> int:
    from .codebert import extract_texts
    extract_texts(a.dataset, a.out, a.ecosystem)
    return 0


def cmd_embed(a) -> int:
    from .codebert import embed
    embed(a.texts or a.dataset, a.out, ecosystem=a.ecosystem)
    return 0


def cmd_finetune(a) -> int:
    from .codebert import finetune
    finetune(a.dataset, a.texts, a.out, epochs=a.epochs, max_length=a.max_length, ecosystem=a.ecosystem)
    return 0


def cmd_serve(a) -> int:
    import uvicorn
    print(f"SupplyGuard API on http://{a.host}:{a.port}  (interactive docs: http://{a.host}:{a.port}/docs)")
    uvicorn.run("supplyguard.api:app", host=a.host, port=a.port)
    return 0


def cmd_demo(a) -> int:
    from .demo import make_demo
    for k, p in make_demo(a.out).items():
        print(f"created {k:22s} {p}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="supplyguard",
                                 description="Detect malicious PyPI/npm packages and unsafe AI model files.")
    ap.add_argument("--popular", default=None, help="JSON list of popular package names (default per ecosystem)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    eco = dict(choices=["pypi", "npm"], default="pypi")

    s = sub.add_parser("check-name", help="check one package name for typosquatting")
    s.add_argument("name"); s.add_argument("--ecosystem", **eco); s.set_defaults(fn=cmd_check_name)

    s = sub.add_parser("scan", help="scan a package archive or folder")
    s.add_argument("path"); s.add_argument("--name"); s.add_argument("--ecosystem", **eco)
    s.add_argument("--model"); s.add_argument("--threshold", type=float, default=0.5)
    s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("scan-model", help="scan a pickle-based AI model file or folder")
    s.add_argument("path"); s.add_argument("--strict", action="store_true", help="also block 'suspicious'")
    s.set_defaults(fn=cmd_scan_model)

    s = sub.add_parser("scan-requirements", help="check a requirements.txt (CI use)")
    s.add_argument("file"); s.add_argument("--packages-dir"); s.add_argument("--index-url")
    s.add_argument("--model"); s.add_argument("--threshold", type=float, default=0.5)
    s.set_defaults(fn=cmd_scan_requirements)

    s = sub.add_parser("scan-npm", help="check and scan the dependencies of a package.json")
    s.add_argument("file"); s.add_argument("--registry", default="https://registry.npmjs.org")
    s.add_argument("--model"); s.add_argument("--threshold", type=float, default=0.5)
    s.set_defaults(fn=cmd_scan_npm)

    s = sub.add_parser("check-confusion", help="detect dependency confusion for internal package names")
    s.add_argument("--internal", action="append", help="internal package name (repeatable)")
    s.add_argument("--internal-file", help="file with one internal name per line")
    s.add_argument("--private-index", required=True); s.add_argument("--public-index")
    s.add_argument("--ecosystem", **eco); s.set_defaults(fn=cmd_check_confusion)

    s = sub.add_parser("sbom", help="resolve dependencies and write a CycloneDX SBOM")
    s.add_argument("manifest"); s.add_argument("-o", "--out", default="sbom.json")
    s.add_argument("--no-resolve", action="store_true"); s.set_defaults(fn=cmd_sbom)

    s = sub.add_parser("provenance", help="check Sigstore provenance of a PyPI package")
    s.add_argument("name"); s.add_argument("--version"); s.add_argument("--no-verify", action="store_true")
    s.set_defaults(fn=cmd_provenance)

    s = sub.add_parser("provenance-measure", help="measure provenance adoption among the benign packages")
    s.add_argument("--benign", default="data/benign"); s.add_argument("--out", default="results")
    s.add_argument("--verify-sample", type=int, default=20); s.set_defaults(fn=cmd_provenance_measure)

    s = sub.add_parser("sandbox", help="install a package in the Docker sandbox and trace its behavior")
    s.add_argument("path"); s.add_argument("--ecosystem", **eco); s.add_argument("--timeout", type=int, default=120)
    s.add_argument("--no-docker", action="store_true", help=argparse.SUPPRESS)
    s.set_defaults(fn=cmd_sandbox)

    s = sub.add_parser("sandbox-batch", help="sandbox every package in a folder (legitimate packages only)")
    s.add_argument("folder"); s.add_argument("--ecosystem", **eco); s.add_argument("--limit", type=int, default=20)
    s.set_defaults(fn=cmd_sandbox_batch)

    s = sub.add_parser("build-dataset", help="extract features from labelled folders into a CSV")
    s.add_argument("--malicious", default="data/malicious"); s.add_argument("--benign", default="data/benign")
    s.add_argument("--out", default="data/features.csv"); s.add_argument("--limit", type=int)
    s.add_argument("--max-per-name", type=int, default=2); s.add_argument("--ecosystem", **eco)
    s.set_defaults(fn=cmd_build_dataset)

    s = sub.add_parser("train", help="train and compare models")
    s.add_argument("--dataset", default="data/features.csv"); s.add_argument("--out", default="results")
    s.add_argument("--embeddings", help="CodeBERT embeddings (.npz) to add as extra feature sets")
    s.set_defaults(fn=cmd_train)

    s = sub.add_parser("temporal", help="time-ordered evaluation with retraining and promotion")
    s.add_argument("--dataset", default="data/features.csv"); s.add_argument("--out", default="results")
    s.add_argument("--periods", type=int, default=5); s.set_defaults(fn=cmd_temporal)

    s = sub.add_parser("retrain", help="retrain and promote the model only if it beats the current one")
    s.add_argument("--dataset", default="data/features.csv"); s.add_argument("--eval", required=True)
    s.add_argument("--model", default="results/model.joblib"); s.set_defaults(fn=cmd_retrain)

    s = sub.add_parser("extract-text", help="(optional) save extracted code to a file; antivirus may flag it")
    s.add_argument("--dataset", default="data/features.csv"); s.add_argument("--out", default="data/texts.jsonl")
    s.add_argument("--ecosystem", **eco); s.set_defaults(fn=cmd_extract_text)

    s = sub.add_parser("embed", help="compute CodeBERT embeddings (code read in memory from the archives)")
    s.add_argument("--dataset", default="data/features.csv"); s.add_argument("--texts", help="optional saved .jsonl")
    s.add_argument("--out", default="data/codebert.npz"); s.add_argument("--ecosystem", **eco)
    s.set_defaults(fn=cmd_embed)

    s = sub.add_parser("finetune", help="fine-tune CodeBERT as a classifier")
    s.add_argument("--dataset", default="data/features.csv"); s.add_argument("--texts", help="optional saved .jsonl")
    s.add_argument("--out", default="results"); s.add_argument("--epochs", type=int, default=2)
    s.add_argument("--max-length", type=int, default=256); s.add_argument("--ecosystem", **eco)
    s.set_defaults(fn=cmd_finetune)

    s = sub.add_parser("serve", help="run the SupplyGuard web API")
    s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=8000)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("demo", help="create harmless demo samples")
    s.add_argument("--out", default="demo"); s.set_defaults(fn=cmd_demo)

    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
