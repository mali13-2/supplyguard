"""Time-based evaluation, model drift, and automatic retraining.

Random splits can hide how quickly a detector goes stale, because the test
set contains malware from the same campaigns as the training set
(Pendlebury et al., TESSERACT). Here malicious packages are ordered by the
date in their Datadog file name (YYYY-MM-DD) and split into consecutive
periods. For each new period:

  * STALE model   - trained once on the first period only, never updated.
  * RETRAINED     - a candidate trained on every period before this one.
  * DEPLOYED      - the model in production. After each period's malware is
                    labelled, the candidate replaces it ONLY if it scores at
                    least as well on that period (promotion rule).

Legitimate packages have no comparable dates (they are current releases),
so they are split once by package name and kept fixed, which measures false
positives consistently across periods.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from .features import ALL_FEATURES
from .train import make_models, metrics

_DATE = re.compile(r"(\d{4}-\d{2}-\d{2})")


def sample_date(path: str) -> pd.Timestamp | None:
    m = _DATE.search(Path(str(path)).name)
    return pd.Timestamp(m.group(1)) if m else None


def _rf(pos_weight: float):
    return make_models(pos_weight)["random_forest"]


def run_temporal(dataset_csv: str, out_dir: str = "results", n_periods: int = 5, seed: int = 42) -> pd.DataFrame:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(dataset_csv)
    df["date"] = df["path"].map(sample_date)
    mal = df[(df.label == 1) & df.date.notna()].sort_values("date")
    ben = df[df.label == 0]
    print(f"{len(mal)} dated malicious samples ({mal.date.min().date()} to {mal.date.max().date()}), "
          f"{len(ben)} benign")
    periods = np.array_split(mal.index.to_numpy(), n_periods)

    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
    b_tr, b_te = next(gss.split(ben, ben.label, ben.name.astype(str)))
    ben_train, ben_test = ben.index[b_tr], ben.index[b_te]

    X = df[ALL_FEATURES].to_numpy(dtype=float)
    y = df.label.to_numpy()

    def fit(mal_idx):
        idx = np.concatenate([ben_train, mal_idx])
        model = _rf(len(ben_train) / max(len(mal_idx), 1))
        model.fit(X[idx], y[idx])
        return model

    def evaluate(model, mal_idx):
        idx = np.concatenate([ben_test, mal_idx])
        prob = model.predict_proba(X[idx])[:, 1]
        return metrics(y[idx], (prob >= 0.5).astype(int), prob)

    stale = fit(periods[0])
    deployed, deployed_name = stale, "period 1"
    rows, log = [], []
    for i in range(1, n_periods):
        test_mal = periods[i]
        lo, hi = df.loc[test_mal, "date"].min().date(), df.loc[test_mal, "date"].max().date()
        candidate = fit(np.concatenate(periods[:i]))
        m_stale, m_dep, m_cand = evaluate(stale, test_mal), evaluate(deployed, test_mal), evaluate(candidate, test_mal)
        promote = m_cand["f1"] >= m_dep["f1"]
        rows.append({"period": i + 1, "from": str(lo), "to": str(hi), "n_malicious": len(test_mal),
                     "stale_recall": m_stale["recall"], "stale_f1": m_stale["f1"],
                     "deployed_recall": m_dep["recall"], "deployed_f1": m_dep["f1"],
                     "retrained_recall": m_cand["recall"], "retrained_f1": m_cand["f1"],
                     "retrained_fpr": m_cand["false_positive_rate"], "promoted": promote})
        log.append({"period": i + 1, "deployed_before": deployed_name, "candidate_f1": round(m_cand["f1"], 4),
                    "deployed_f1": round(m_dep["f1"], 4), "decision": "PROMOTE" if promote else "KEEP"})
        print(f"period {i + 1} ({lo} to {hi}, {len(test_mal)} malware): stale recall={m_stale['recall']:.3f}  "
              f"retrained recall={m_cand['recall']:.3f}  -> {'PROMOTE' if promote else 'KEEP'} candidate")
        if promote:
            deployed, deployed_name = candidate, f"trained on periods 1-{i}"

    res = pd.DataFrame(rows)
    res.to_csv(out / "temporal.csv", index=False)
    (out / "promotion_log.json").write_text(json.dumps(log, indent=2))

    plt.figure(figsize=(7, 4))
    labels = [f"P{r['period']}\n{r['from'][:7]}–{r['to'][:7]}" for r in rows]
    plt.plot(labels, res.stale_recall, "o--", label="Stale model (trained on period 1 only)")
    plt.plot(labels, res.retrained_recall, "o-", label="Retrained on all earlier periods")
    plt.ylim(0, 1.02); plt.ylabel("Recall on that period's malware"); plt.xlabel("Test period")
    plt.title("Detection over time (time-ordered malware)"); plt.legend(loc="lower left"); plt.grid(alpha=0.3)
    plt.tight_layout(); plt.savefig(out / "temporal_drift.png", dpi=150); plt.close()
    print(f"saved {out / 'temporal.csv'}, {out / 'temporal_drift.png'}, {out / 'promotion_log.json'}")
    return res


def retrain_and_promote(dataset_csv: str, eval_csv: str, model_path: str = "results/model.joblib") -> bool:
    """Operational retraining: train a candidate on dataset_csv, compare it with
    the current model on NEW labelled data (eval_csv), and replace the current
    model only if the candidate is at least as good. Suitable for a scheduled
    job (cron / Windows Task Scheduler)."""
    train = pd.read_csv(dataset_csv)
    new = pd.read_csv(eval_csv)
    X, y = train[ALL_FEATURES].to_numpy(dtype=float), train.label.to_numpy()
    Xn, yn = new[ALL_FEATURES].to_numpy(dtype=float), new.label.to_numpy()
    cand = _rf((y == 0).sum() / max((y == 1).sum(), 1)).fit(X, y)
    pc = cand.predict_proba(Xn)[:, 1]
    mc = metrics(yn, (pc >= 0.5).astype(int), pc)
    mp = Path(model_path)
    if mp.exists():
        cur = joblib.load(mp)
        pp = cur["model"].predict_proba(new[cur["features"]].to_numpy(dtype=float))[:, 1]
        mcur = metrics(yn, (pp >= 0.5).astype(int), pp)
    else:
        mcur = {"f1": -1.0}
    promote = mc["f1"] >= mcur["f1"]
    print(f"current F1={mcur['f1']:.3f}  candidate F1={mc['f1']:.3f}  -> {'PROMOTE' if promote else 'KEEP current'}")
    if promote:
        joblib.dump({"model": cand, "features": ALL_FEATURES, "name": "random_forest"}, mp)
    logf = mp.parent / "promotion_log.json"
    entries = json.loads(logf.read_text()) if logf.exists() else []
    entries.append({"type": "retrain", "candidate_f1": round(mc["f1"], 4), "current_f1": round(mcur["f1"], 4),
                    "decision": "PROMOTE" if promote else "KEEP"})
    logf.write_text(json.dumps(entries, indent=2))
    return promote
