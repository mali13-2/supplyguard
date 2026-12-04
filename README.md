# SupplyGuard

**Detect malicious PyPI and npm packages and unsafe AI model files before they enter your project.**

Graduate project for IT 457 (Defensive Security), Illinois State University.

Attackers increasingly target the software supply chain: typosquatted package
names (`reqeusts` instead of `requests`), install scripts that steal credentials
the moment you run `pip install` or `npm install`, dependency confusion attacks
on internal package names, and AI model files that run hidden code when loaded
with `torch.load()`. Vulnerability scanners miss these because the code has no
CVE. SupplyGuard inspects packages and model files **before** they are installed,
combines static analysis, sandboxed dynamic analysis, provenance checks and
machine learning, and returns a non-zero exit code so it can block a CI pipeline.

## Features

| Area | What it does |
|---|---|
| Static analysis (PyPI) | Python AST analysis of package code and `setup.py`: 24 features (exec of decoded data, shell and network use at install time, credential paths, obfuscation) |
| Static analysis (npm) | JavaScript AST analysis with **Acorn** (Node.js), `package.json` lifecycle scripts, regex fallback |
| Typosquatting | Damerau-Levenshtein, keyboard-neighbour and separator checks against the top PyPI / npm packages |
| AI model scanner | Pickle opcode disassembly for `.pkl`/`.pt`/`.bin` (incl. PyTorch zip) without loading the file |
| Dynamic analysis | **Docker** sandbox (no network, read-only, unprivileged) that installs a package under **strace** and reports network attempts, sensitive file access and spawned programs |
| Machine learning | Logistic regression, random forest, **XGBoost**; grouped CV; **SHAP** explanations; **MLflow** tracking; behavior-only ablation |
| AI code models | **CodeBERT** embeddings (PyTorch + Hugging Face) and a fine-tuned CodeBERT classifier |
| Drift and MLOps | Time-ordered evaluation, automatic retraining with a promotion rule, **DVC** data versioning |
| Registries | **devpi** (PyPI) and **Verdaccio** (npm) lab registries; download-and-scan before install; dependency confusion detection |
| Supply chain metadata | Dependency resolver + **CycloneDX** SBOM; **Sigstore** provenance checks (PEP 740) with signature verification |
| Delivery | CLI, **FastAPI** web API, GitHub Action, CI workflow |

## Architecture

```
 requirements.txt / package.json / archive / model file
        │
        ├─► registry download (devpi, Verdaccio, PyPI, npm) ─ nothing installed
        ├─► typosquatting + dependency-confusion checks
        ├─► static AST analysis (Python ast / Acorn) ─► 28 features ─► ML risk score
        ├─► pickle opcode scanner (model files)
        ├─► Docker + strace sandbox (dynamic behavior)
        └─► SBOM (CycloneDX) + Sigstore provenance
                         │
              ALLOW / WARN / BLOCK  (exit code 1 = block CI)
```

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[ml,dev]"
pytest                                   # run the tests
supplyguard demo                         # create harmless demo samples
supplyguard scan demo/reqeusts-2.31.0.tar.gz
supplyguard scan-model demo
supplyguard scan-requirements demo/requirements.txt
```

Full lab walkthrough: `docs/STEP_BY_STEP.md` and `docs/STEP_BY_STEP_PART2.md`.

## Reproducing the experiments

```bash
python scripts/download_top_packages.py          # popular package names
python scripts/download_benign.py --count 800    # benign samples
python scripts/download_malicious.py --count 800
supplyguard build-dataset --malicious external/datadog/samples/pypi --benign data/benign
supplyguard train                                # tables and plots -> results/
mlflow ui                                        # optional: browse experiment runs
```

> **Safety:** the malicious dataset contains real malware. SupplyGuard reads the
> encrypted sample archives in memory and never extracts or executes them, but
> run the experiments inside an isolated VM. Never upload samples to GitHub
> (`.gitignore` already excludes them).

## Results

_See `results/metrics.md` and the final report._

## Limitations and future work

Static analysis can be evaded by heavy obfuscation or by payloads downloaded at
run time; the sandbox is only run on demo samples and legitimate packages, never
on real malware. See the final report for the evaluation and its limitations.

## References

- P. Ladisa et al., "SoK: Taxonomy of Attacks on Open-Source Software Supply Chains," IEEE S&P 2023.
- M. Ohm et al., "Backstabber's Knife Collection," DIMVA 2020.
- A. Sejfia and M. Schäfer, "Practical Automated Detection of Malicious npm Packages," ICSE 2022.
- Datadog, Malicious Software Packages Dataset (Apache-2.0).

## License

MIT
