"""SupplyGuard web API (FastAPI).

Run:  supplyguard serve        then open http://127.0.0.1:8000/docs

Endpoints
  GET  /health                      model status
  GET  /check-name/{name}           typosquatting check
  POST /scan?ecosystem=pypi|npm     upload a package archive, get a verdict
  POST /scan-model                  upload a model file (.pkl/.pt/.bin)
Uploaded files are analyzed statically and deleted; nothing is executed.
"""

from __future__ import annotations

import tempfile
from functools import lru_cache
from pathlib import Path

import joblib
from fastapi import FastAPI, File, HTTPException, Query, UploadFile

from . import __version__
from .features import extract_features
from .pickle_scanner import scan_model_file
from .typosquat import check_name, load_popular

MODELS = {"pypi": "results/model.joblib", "npm": "results_npm/model.joblib"}
POPULAR = {"pypi": "data/top_packages/top-pypi-packages.json", "npm": "data/top_packages/top-npm-packages.json"}
MAX_UPLOAD = 50_000_000

app = FastAPI(title="SupplyGuard API", version=__version__,
              description="Detect malicious packages and unsafe AI model files before they enter a project.")


@lru_cache(maxsize=2)
def _model(eco: str):
    p = Path(MODELS[eco])
    return joblib.load(p) if p.exists() else None


@lru_cache(maxsize=2)
def _popular(eco: str):
    return load_popular(POPULAR[eco], ecosystem=eco)


async def _save(upload: UploadFile, tmp: str) -> Path:
    name = Path(upload.filename or "upload.bin").name
    data = await upload.read()
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "file too large")
    p = Path(tmp) / name
    p.write_bytes(data)
    return p


@app.get("/health")
def health():
    return {"status": "ok", "version": __version__,
            "models": {eco: (m["name"] if (m := _model(eco)) else None) for eco in MODELS}}


@app.get("/check-name/{name:path}")
def check(name: str, ecosystem: str = Query("pypi", pattern="^(pypi|npm)$")):
    return check_name(name, _popular(ecosystem)).to_dict()


@app.post("/scan")
async def scan(file: UploadFile = File(...), ecosystem: str = Query("pypi", pattern="^(pypi|npm)$"),
               threshold: float = 0.5):
    with tempfile.TemporaryDirectory() as tmp:
        path = await _save(file, tmp)
        try:
            feats, findings = extract_features(path, _popular(ecosystem), ecosystem=ecosystem)
        except Exception as e:
            raise HTTPException(400, f"could not read package: {e}")
    bundle = _model(ecosystem)
    risk = float(bundle["model"].predict_proba([[feats[f] for f in bundle["features"]]])[0, 1]) if bundle else None
    if risk is None:
        verdict = "BLOCK" if len(findings) >= 2 else ("WARN" if findings else "ALLOW")
    else:
        verdict = "BLOCK" if risk >= threshold else ("WARN" if risk >= threshold / 2 or findings else "ALLOW")
    return {"package": file.filename, "ecosystem": ecosystem, "verdict": verdict, "risk": risk,
            "model": bundle["name"] if bundle else None, "findings": findings, "features": feats}


@app.post("/scan-model")
async def scan_model(file: UploadFile = File(...)):
    with tempfile.TemporaryDirectory() as tmp:
        path = await _save(file, tmp)
        r = scan_model_file(path)
    return {"file": file.filename, "verdict": r.verdict, "dangerous": r.dangerous, "unknown": r.unknown[:20],
            "note": r.note}
