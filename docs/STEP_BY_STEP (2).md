# Step-by-step guide (start here)

Follow these steps in order. Each step says what to type and what to save for
the report. Commands go in the Ubuntu terminal unless it says otherwise.

---

## Step 1 — Get a Linux VM (about 30 min)

Use an **Ubuntu 22.04 or 24.04 VM in Proxmox** (the course lab). If you cannot
get one quickly, any Ubuntu VM on your laptop (VirtualBox) works. Give it at
least 4 GB RAM and 30 GB disk.

> Why a VM: Step 5 downloads real malware samples. SupplyGuard never runs
> them, but keeping them in a VM is the safe, professional way to do it, and
> it is worth one sentence in your report ("experiments ran in an isolated
> Proxmox VM").

In the VM terminal:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git unzip
```

## Step 2 — Put the project on GitHub (about 15 min)

1. On github.com, click **New repository** → name it `supplyguard` → Public →
   do NOT add a README (the project already has one) → Create.
2. Copy `supplyguard.zip` into the VM (or download it there), then:

```bash
unzip supplyguard.zip && cd supplyguard
git init
git add .
git commit -m "Initial project structure, analyzers, CLI and tests"
git branch -M main
git remote add origin https://github.com/<your-username>/supplyguard.git
git push -u origin main
```

GitHub asks for a password: use a **personal access token**
(GitHub → Settings → Developer settings → Personal access tokens → Generate,
tick `repo`).

After the push, open the **Actions** tab on GitHub. The CI workflow runs the
tests and the demo automatically. 📸 **Screenshot the green check.**

Tip for your portfolio: commit after each step below with a short message,
instead of one giant commit.

## Step 3 — Install and test (about 10 min)

```bash
python3 -m venv .venv
source .venv/bin/activate          # do this every time you open a new terminal
pip install -e ".[ml,dev]"
pytest -v
```

You should see `17 passed`. 📸 **Screenshot.**

## Step 4 — Run the demo (about 10 min)

```bash
supplyguard demo
supplyguard check-name reqeusts
supplyguard scan demo/reqeusts-2.31.0.tar.gz
supplyguard scan demo/tinyutils-1.0.0.tar.gz
supplyguard scan-model demo
supplyguard scan-requirements demo/requirements.txt
```

📸 **Screenshot each output.** These are your "tool in action" figures. (The
demo "malicious" files are harmless: they only look malicious.)

## Step 5 — Download the data (30–60 min, mostly waiting)

```bash
python scripts/download_top_packages.py
python scripts/download_benign.py --count 800
python scripts/download_malicious.py --count 800
```

- Benign: popular PyPI packages, saved in `data/benign/`.
- Malicious: a sample of Datadog's dataset of real malicious PyPI packages
  (one file per package; the full dataset is ~100 GB, so the script
  downloads only what it needs), stored as password-protected zips. **Do not unzip them.** SupplyGuard reads them
  directly.
- Both folders are in `.gitignore`, so they will never be pushed to GitHub.

Write down for the report: how many files are in each folder.

```bash
ls data/benign | wc -l
find external/datadog/samples/pypi -name "*.zip" | wc -l
```

## Step 6 — Build the feature dataset (15–40 min)

```bash
supplyguard build-dataset --malicious external/datadog/samples/pypi --benign data/benign
```

This reads every package and writes one row of 28 features per package to
`data/features.csv`. It keeps at most 2 versions per package name so a few
heavily re-uploaded malware packages do not dominate.

Want a quick trial first? Add `--limit 100` to process only 100 per class.

📸 **Screenshot the last lines** (number of rows).

## Step 7 — Train and compare the models (5–15 min)

```bash
supplyguard train
```

This compares 3 models × 3 feature sets and saves everything to `results/`:

| File | Use in the report |
|---|---|
| `metrics.md` / `metrics.csv` | Main results table |
| `confusion_matrix.png` | Figure |
| `roc_curve.png` | Figure |
| `feature_importance.png` | Figure: which signals matter |
| `shap_summary.png` | Figure: explanation of predictions |

📸 **Screenshot the printed results.** Optional: `mlflow ui`, open
http://127.0.0.1:5000 in the VM's browser, and screenshot the experiment list.

After training, `supplyguard scan` uses the trained model and prints a risk
score. Run Step 4 again and 📸 screenshot the new output with risk scores.

## Step 8 — Lab scenario: block an attack in CI (about 20 min)

Show the tool stopping a typosquatting attack in a real pipeline:

1. Create a second small GitHub repo, e.g. `victim-app`.
2. Add a `requirements.txt` containing `requests`, `numpy`, and `reqeusts`.
3. Add `.github/workflows/deps.yml`:

```yaml
name: dependency check
on: [push]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: <your-username>/supplyguard@main
        with:
          requirements: requirements.txt
```

4. Push. The workflow should **fail** (red X) because of `reqeusts`.
   📸 Screenshot.
5. Remove `reqeusts`, push again. It should pass (green). 📸 Screenshot.

## Step 9 — Send the results back

Send these and the report gets written around your real numbers:

- `results/metrics.md`
- the PNG files in `results/`
- your screenshots
- the sample counts from Step 5

## If something goes wrong

| Problem | Fix |
|---|---|
| `supplyguard: command not found` | Run `source .venv/bin/activate` first |
| `pip install` fails on xgboost/shap | Run `pip install -e ".[dev]"`; the tool falls back to scikit-learn's gradient boosting and skips SHAP |
| Very slow `build-dataset` | Use `--limit 300` |
| `git push` asks for a password | Use a personal access token, not your GitHub password |
