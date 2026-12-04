# Part 2: the rest of the proposal (start here)

Do the steps in order. Every command goes in the VS Code terminal, inside your
project folder (`Desktop\supplyguard`), with `(.venv)` at the start of the
line. If you open a new terminal, first run `.venv\Scripts\activate`.

Some steps need a **second terminal** for a server that keeps running. Open it
with the **+** button at the top-right of the terminal panel, and activate the
venv there too.

📸 = take a screenshot (Windows + PrtSc).

**Time:** about 4–5 hours in total, much of it waiting. A good split:
Session 1 = Steps 0–6, Session 2 = Steps 7–14.

---

## Step 0 — Install the update (10 min)

1. Download `supplyguard_update.zip` and extract it (right-click → Extract All).
2. Open the extracted folder, then the `supplyguard` folder inside it.
3. Select everything inside it (Ctrl + A) → Copy (Ctrl + C).
4. Open `Desktop\supplyguard` → Paste (Ctrl + V) → choose
   **"Replace the files in the destination"**.

Your `data`, `external` and `results` folders are not touched.

## Step 1 — Install the new tools (15–25 min, mostly waiting)

```
python -m pip install -e ".[all]"
npm install --prefix src/supplyguard/js
pytest -v
```

You should see **32 passed**. 📸

> If PyTorch fails to install, tell me the error. Everything except the
> CodeBERT step still works without it.

## Step 2 — CodeBERT: AI code embeddings (30–50 min, mostly waiting)

```
supplyguard extract-text
supplyguard embed
```

The first command pulls out each package's install script. The second
downloads CodeBERT (about 500 MB, first time only) and turns each script into
an AI "fingerprint". It prints how many minutes are left.

## Step 3 — Retrain with all feature sets (15–25 min)

```
supplyguard train --embeddings data/codebert.npz
```

This re-runs the earlier models (same numbers as before) and adds three new
comparisons: **behavior_only** (without the size features), **codebert_only**,
and **codebert_plus_all**. 📸 the printed results.

## Step 4 — Time-based evaluation and automatic retraining (3 min)

```
supplyguard temporal
```

Trains on older malware, tests on newer malware, and shows when the
retrained model gets promoted. Creates `results/temporal.csv`,
`results/temporal_drift.png` and `results/promotion_log.json`. 📸

## Step 5 — Fine-tune CodeBERT (20–60 min, leave it running)

```
supplyguard finetune
```

Trains CodeBERT itself as a malware detector on your laptop's processor. It
shows the minutes left. You can do Step 6 in a second terminal meanwhile,
but it will make both slower. 📸 the final line.

## Step 6 — npm: data, features, model (45–60 min, mostly waiting)

```
node src/supplyguard/js/top_npm.mjs data/top_packages/top-npm-packages.json
python scripts/download_benign_npm.py --count 800
python scripts/download_malicious.py --count 800 --ecosystem npm
supplyguard build-dataset --ecosystem npm --malicious external/datadog/samples/npm --benign data/benign_npm --out data/features_npm.csv
supplyguard train --dataset data/features_npm.csv --out results_npm
```

Same rules as before: **never open or extract anything in `external`**.
Write down the "wrote N rows" number. 📸 the training results.

---

## Step 7 — Docker sandbox (30–40 min)

Make sure Docker Desktop is open and says **Engine running**.

```
supplyguard demo
supplyguard sandbox demo/reqeusts-2.31.0.tar.gz
supplyguard sandbox demo/tinyutils-1.0.0.tar.gz
supplyguard sandbox demo/npm/expresss-4.18.2.tgz --ecosystem npm
supplyguard sandbox demo/npm/tinyhelper-1.0.0.tgz --ecosystem npm
```

The first run builds the sandbox image (about 5 minutes, once). The fake
malicious packages should show **MALICIOUS BEHAVIOR** (network attempt to
192.0.2.1, opened ~/.ssh/id_rsa); the normal ones **NO SUSPICIOUS BEHAVIOR**. 📸 each.

Then test false alarms on 20 real, legitimate packages from each ecosystem:

```
supplyguard sandbox-batch data/benign --limit 20
supplyguard sandbox-batch data/benign_npm --ecosystem npm --limit 20
```

📸 the summary lines. (The sandbox refuses to run the real malware, by design.)

## Step 8 — devpi private registry: dependency confusion + typosquatting (20 min)

**Second terminal** (leave it running):
```
devpi-init
devpi-server
```

**Main terminal:**
```
devpi use http://localhost:3141
devpi login root --password=
devpi index -c internal bases= volatile=True
devpi index -c public bases= volatile=True
devpi use root/internal
devpi upload demo/registry/internal/acme-billing-1.0.0.tar.gz
devpi use root/public
devpi upload demo/registry/public/acme-billing-99.0.0.tar.gz demo/registry/public/reqeusts-2.31.0.tar.gz
```

Now the attack: "internal" holds your company's real `acme-billing` 1.0.0;
"public" holds an attacker's `acme-billing` 99.0.0 and a typosquat.

```
supplyguard check-confusion --internal acme-billing --private-index http://localhost:3141/root/internal/+simple --public-index http://localhost:3141/root/public/+simple
supplyguard scan-requirements demo/registry/requirements-internal.txt --index-url http://localhost:3141/root/public/+simple
```

Expected: **HIGH** dependency-confusion risk, and both attacker packages
**BLOCKED**. 📸 both. Stop the server with Ctrl + C in the second terminal.

## Step 9 — Verdaccio npm registry (15 min)

**Second terminal** (leave it running; type `y` if npx asks to install):
```
npx verdaccio --config demo/verdaccio/config.yaml
```

**Main terminal** (any username/password/email you like):
```
npm adduser --registry http://localhost:4873 --auth-type=legacy
npm publish demo/npm/tinyhelper --registry http://localhost:4873
npm publish demo/npm/expresss --registry http://localhost:4873
supplyguard scan-npm demo/npm/project/package.json --registry http://localhost:4873
```

Expected: `tinyhelper` **ALLOW**, `expresss` **TYPOSQUAT** + **BLOCK**. 📸
Stop Verdaccio with Ctrl + C.

## Step 10 — FastAPI web API (10 min)

**Second terminal:** `supplyguard serve`

In your browser open **http://127.0.0.1:8000/docs**. 📸 the page. Then:
1. Open **GET /check-name/{name}** → Try it out → name `reqeusts` → Execute. 📸
2. Open **POST /scan** → Try it out → choose file `demo/reqeusts-2.31.0.tar.gz` → Execute. 📸

Stop with Ctrl + C.

## Step 11 — SBOM and Sigstore provenance (15 min)

```
supplyguard sbom demo/requirements.txt -o sbom.json
supplyguard provenance sigstore
supplyguard provenance requests
supplyguard provenance-measure
```

The SBOM step resolves every dependency from PyPI and writes a CycloneDX
file. `provenance sigstore` should show a verified signature; the last
command measures how many of your 766 popular packages publish provenance
(about 5 minutes). 📸 each.

## Step 12 — MLflow screenshot (2 min)

```
mlflow ui
```

Open **http://127.0.0.1:5000** → experiment **supplyguard**. 📸 Ctrl + C to stop.

## Step 13 — Git + DVC + GitHub (20 min)

First time only, tell Git who you are:
```
git config --global user.name "Your Name"
git config --global user.email "you@example.com"
```

Version the project and its data:
```
git init
dvc init
dvc add data/features.csv data/features_npm.csv data/codebert.npz results/model.joblib results_npm/model.joblib
git add .
git commit -m "SupplyGuard: PyPI and npm malicious package detection with ML, CodeBERT, sandbox, SBOM, provenance"
```

On github.com: **New repository** → name `supplyguard` → Public → no README →
Create. Then:
```
git branch -M main
git remote add origin https://github.com/<your-username>/supplyguard.git
git push -u origin main
```

A browser window asks you to sign in to GitHub the first time. Open the
**Actions** tab and wait for the green check. 📸

## Step 14 — Send me the results

Upload these to the chat:
- `results/metrics.csv`, `results/finetune_metrics.csv`
- `results/temporal.csv`, `results/temporal_drift.png`, `results/promotion_log.json`
- `results/sandbox_pypi.csv`, `results/sandbox_npm.csv`
- `results/provenance_summary.json`
- `results_npm/metrics.csv` and the PNG charts in `results_npm`
- the new `results/shap_summary.png` and `results/feature_importance.png`
- the "wrote N rows" number from Step 6, and your screenshots

Then I update the report with everything.

---

## If something goes wrong

| Problem | Fix |
|---|---|
| `supplyguard: command not found` | `.venv\Scripts\activate` |
| Step 1 says it can't find `npm` | Close VS Code, reopen it (Node.js was installed after it started) |
| `Docker is not running` | Open Docker Desktop, wait for "Engine running" |
| `devpi login` asks for a password | Press Enter (it is empty) |
| Port already in use | A server from an earlier step is still running; Ctrl + C in its terminal |
| Anything else | Send me a photo of the error |
