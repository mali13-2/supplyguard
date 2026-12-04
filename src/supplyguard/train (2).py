"""Train and compare models on the feature dataset.

Design choices (explain these in the report):
- Group split by package name, so different versions of the same package
  never appear in both training and test data (avoids an inflated score).
- Three feature sets are compared to answer "which signals matter":
  static code features only, name/metadata features only, and all features.
- Models: logistic regression (simple baseline), random forest, and XGBoost
  (falls back to scikit-learn's gradient boosting if xgboost is missing).
- Class imbalance is handled with class weights.
- MLflow tracking and SHAP explanations are used when installed.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (confusion_matrix, f1_score, precision_score, recall_score,
                             roc_auc_score, roc_curve, ConfusionMatrixDisplay)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .features import ALL_FEATURES
from .static_analyzer import FEATURE_NAMES as STATIC_FEATURES

NAME_FEATURES = ["typosquat_flag", "typosquat_distance", "name_length", "name_digits"]
# Size features partly reflect HOW the datasets were collected (popular libraries
# are big, malware scripts are small), so "behavior_only" drops them to measure
# performance on attack behavior alone.
SIZE_FEATURES = ["n_py_files", "n_lines", "long_strings", "has_setup_py"]
BEHAVIOR_FEATURES = [f for f in ALL_FEATURES if f not in SIZE_FEATURES]
FEATURE_SETS = {"static_only": STATIC_FEATURES, "name_only": NAME_FEATURES, "all_features": ALL_FEATURES,
                "behavior_only": BEHAVIOR_FEATURES}

try:
    from xgboost import XGBClassifier
    HAVE_XGB = True
except ImportError:
    HAVE_XGB = False
try:
    import mlflow
    HAVE_MLFLOW = True
except ImportError:
    HAVE_MLFLOW = False
try:
    import shap
    HAVE_SHAP = True
except ImportError:
    HAVE_SHAP = False


def make_models(pos_weight: float) -> dict:
    models = {
        "logistic_regression": make_pipeline(
            StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
        "random_forest": RandomForestClassifier(
            n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1),
    }
    if HAVE_XGB:
        models["xgboost"] = XGBClassifier(
            n_estimators=300, max_depth=5, learning_rate=0.1, subsample=0.9,
            colsample_bytree=0.9, scale_pos_weight=pos_weight, eval_metric="logloss",
            random_state=42, n_jobs=-1)
    else:
        models["gradient_boosting"] = HistGradientBoostingClassifier(
            class_weight="balanced", random_state=42)
    return models


def metrics(y_true, y_pred, y_prob) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "roc_auc": roc_auc_score(y_true, y_prob) if len(set(y_true)) > 1 else float("nan"),
        "false_positive_rate": fp / (fp + tn) if (fp + tn) else 0.0,
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
    }


def holdout_split(df: pd.DataFrame, seed: int = 42):
    """Hold out 20% of package NAMES as the final test set (same split everywhere)."""
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
    return next(gss.split(df, df["label"].to_numpy(), df["name"].astype(str).to_numpy()))


def load_embeddings(npz_path: str, df: pd.DataFrame) -> np.ndarray:
    """CodeBERT vectors aligned to the rows of the dataset (by file path)."""
    d = np.load(npz_path, allow_pickle=False)
    lookup = {p: v for p, v in zip(d["paths"], d["embeddings"])}
    dim = d["embeddings"].shape[1]
    missing = sum(1 for p in df["path"] if p not in lookup)
    if missing:
        print(f"warning: {missing} rows have no embedding (zeros used)")
    return np.vstack([lookup.get(p, np.zeros(dim, dtype=np.float32)) for p in df["path"]])


def run(dataset_csv: str, out_dir: str = "results", seed: int = 42, embeddings: str | None = None) -> pd.DataFrame:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(dataset_csv)
    y = df["label"].to_numpy()
    groups = df["name"].astype(str).to_numpy()
    pos_weight = (y == 0).sum() / max((y == 1).sum(), 1)
    print(f"dataset: {len(df)} samples, {int(y.sum())} malicious, {int((y == 0).sum())} benign")

    train_idx, test_idx = holdout_split(df, seed)
    if HAVE_MLFLOW:
        mlflow.set_experiment("supplyguard")

    matrices = {fs: (cols, df[cols].to_numpy(dtype=float)) for fs, cols in FEATURE_SETS.items()}
    if embeddings:
        E = load_embeddings(embeddings, df)
        emb_cols = [f"codebert_{i}" for i in range(E.shape[1])]
        matrices["codebert_only"] = (emb_cols, E)
        matrices["codebert_plus_all"] = (ALL_FEATURES + emb_cols, np.hstack([df[ALL_FEATURES].to_numpy(dtype=float), E]))

    rows, best = [], None
    for fs_name, (cols, X) in matrices.items():
        for m_name, model in make_models(pos_weight).items():
            # 5-fold grouped cross-validation on the training part
            cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
            cv_prob = cross_val_predict(model, X[train_idx], y[train_idx], groups=groups[train_idx],
                                        cv=cv, method="predict_proba")[:, 1]
            cv_m = metrics(y[train_idx], (cv_prob >= 0.5).astype(int), cv_prob)

            model.fit(X[train_idx], y[train_idx])
            prob = model.predict_proba(X[test_idx])[:, 1]
            test_m = metrics(y[test_idx], (prob >= 0.5).astype(int), prob)
            row = {"feature_set": fs_name, "model": m_name,
                   **{f"cv_{k}": v for k, v in cv_m.items() if k in ("f1", "roc_auc")},
                   **{f"test_{k}": v for k, v in test_m.items()}}
            rows.append(row)
            print(f"{fs_name:17s} {m_name:20s} test F1={test_m['f1']:.3f} "
                  f"recall={test_m['recall']:.3f} FPR={test_m['false_positive_rate']:.3f} "
                  f"AUC={test_m['roc_auc']:.3f}")

            if HAVE_MLFLOW:
                with mlflow.start_run(run_name=f"{fs_name}-{m_name}"):
                    mlflow.log_params({"feature_set": fs_name, "model": m_name, "n_features": len(cols)})
                    mlflow.log_metrics({k: float(v) for k, v in row.items() if isinstance(v, (int, float, np.floating))})

            if fs_name == "all_features" and (best is None or test_m["f1"] > best[0]):
                best = (test_m["f1"], m_name, model, prob)

    res = pd.DataFrame(rows)
    res.to_csv(out / "metrics.csv", index=False)
    try:
        table = res.round(3).to_markdown(index=False)
    except ImportError:  # 'tabulate' not installed
        table = res.round(3).to_string(index=False)
    (out / "metrics.md").write_text(table)

    # Plots and the saved model for the best all-features model
    _, best_name, best_model, best_prob = best
    X_all = df[ALL_FEATURES].to_numpy(dtype=float)
    y_test = y[test_idx]
    ConfusionMatrixDisplay(confusion_matrix(y_test, (best_prob >= 0.5).astype(int), labels=[0, 1]),
                           display_labels=["benign", "malicious"]).plot(cmap="Blues")
    plt.title(f"Confusion matrix ({best_name}, held-out test set)")
    plt.tight_layout(); plt.savefig(out / "confusion_matrix.png", dpi=150); plt.close()

    plt.figure(figsize=(6, 5))
    fpr, tpr, _ = roc_curve(y_test, best_prob)
    plt.plot(fpr, tpr, label=f"{best_name} (AUC={roc_auc_score(y_test, best_prob):.3f})")
    plt.plot([0, 1], [0, 1], "--", color="grey")
    plt.xlabel("False positive rate"); plt.ylabel("True positive rate (recall)")
    plt.title("ROC curve, held-out test set"); plt.legend(); plt.tight_layout()
    plt.savefig(out / "roc_curve.png", dpi=150); plt.close()

    final_model = best_model
    imp = None
    inner = final_model.steps[-1][1] if hasattr(final_model, "steps") else final_model
    if hasattr(inner, "feature_importances_"):
        imp = inner.feature_importances_
    elif hasattr(inner, "coef_"):
        imp = np.abs(inner.coef_[0])
    if imp is not None:
        order = np.argsort(imp)[-15:]
        plt.figure(figsize=(7, 6))
        plt.barh([ALL_FEATURES[i] for i in order], imp[order])
        plt.title(f"Top features ({best_name})"); plt.tight_layout()
        plt.savefig(out / "feature_importance.png", dpi=150); plt.close()

    if HAVE_SHAP and hasattr(inner, "feature_importances_"):
        try:
            sample = X_all[test_idx][:500]
            explainer = shap.TreeExplainer(inner)
            sv = explainer.shap_values(sample)
            sv = sv[1] if isinstance(sv, list) else sv
            if getattr(sv, "ndim", 2) == 3:
                sv = sv[:, :, 1]
            shap.summary_plot(sv, sample, feature_names=ALL_FEATURES, show=False)
            plt.tight_layout(); plt.savefig(out / "shap_summary.png", dpi=150); plt.close()
        except Exception as e:
            print(f"SHAP plot skipped: {e}")

    # Retrain the best model on all data and save it for the CLI
    final_model.fit(X_all, y)
    joblib.dump({"model": final_model, "features": ALL_FEATURES, "name": best_name}, out / "model.joblib")
    (out / "best_model.json").write_text(json.dumps({"model": best_name, "test_f1": best[0]}, indent=2))
    print(f"\nbest model: {best_name} -> saved to {out / 'model.joblib'}")
    print(f"tables and plots saved in {out}/")
    return res
