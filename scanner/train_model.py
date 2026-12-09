#!/usr/bin/env python3
"""Train and benchmark PipelineGuard ML risk models strictly on train_dev vs. unseen holdout_test.

Includes:
  - Static-rule baselines (Static >= HIGH, Static == CRITICAL)
  - 5-fold CV probability threshold selection strictly inside train_dev (no holdout leakage)
  - Structural models (LogisticRegression, RandomForest, GradientBoosting)
  - Hybrid model (22 Structural Features + YAML TF-IDF n-grams)
  - Feature importance ranking, holdout error analysis, and 666-workflow risk scoring

Requires: pip install scikit-learn pandas
"""

from __future__ import annotations

import argparse
import json
import pickle
import sys
from pathlib import Path
from typing import Any

FEATURE_COLS = [
    "line_count",
    "num_jobs",
    "num_steps",
    "has_pull_request_target",
    "has_issue_comment",
    "has_workflow_run",
    "has_pull_request_only",
    "write_scope_count",
    "has_write_all",
    "has_id_token_write",
    "secret_ref_count",
    "self_hosted_jobs",
    "untrusted_checkout_count",
    "untrusted_run_interp_count",
    "untrusted_ai_prompt_count",
    "autonomous_flag_count",
    "unpinned_actions",
    "pinned_sha_actions",
    "has_actor_gate_signal",
    "has_readonly_sandbox_signal",
    "has_tool_restriction_flag",
    "has_persist_creds_false",
]


def _pick_cv_threshold(y_true, oof_probs, beta: float = 1.0) -> float:
    from sklearn.metrics import fbeta_score

    best_t = 0.50
    best_score = -1.0
    for step in range(25, 76, 5):
        t = step / 100.0
        preds = (oof_probs >= t).astype(int)
        score = fbeta_score(y_true, preds, beta=beta, zero_division=0)
        if score > best_score:
            best_score = score
            best_t = t
    return best_t


def _eval_preds(y_true, preds, probs=None) -> dict[str, Any]:
    from sklearn.metrics import (
        average_precision_score,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    res: dict[str, Any] = {
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 3),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 3),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 3),
        "accuracy": round(float((tp + tn) / max(1, len(y_true))), 3),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }
    if probs is not None and len(set(y_true)) > 1:
        res["roc_auc"] = round(float(roc_auc_score(y_true, probs)), 3)
        res["pr_auc"] = round(float(average_precision_score(y_true, probs)), 3)
    return res


def main() -> int:
    try:
        import pandas as pd
        from sklearn.compose import ColumnTransformer
        from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.model_selection import StratifiedKFold, cross_val_predict
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import StandardScaler
    except ImportError:
        print(
            "Missing ML libraries. Install them in PowerShell:\n"
            "  python -m pip install scikit-learn pandas",
            file=sys.stderr,
        )
        return 1

    parser = argparse.ArgumentParser(description="Train & benchmark PipelineGuard ML risk models")
    parser.add_argument("--features", type=Path, default=Path("security-lab/ml_features.csv"))
    parser.add_argument("--labels", type=Path, default=Path("security-lab/labeling_sheet.csv"))
    parser.add_argument("--dataset-dir", type=Path, default=Path("security-lab/dataset_large"))
    parser.add_argument("--out-report", type=Path, default=Path("security-lab/model_report.json"))
    parser.add_argument("--out-scored", type=Path, default=Path("security-lab/scored_dataset.csv"))
    parser.add_argument("--out-model", type=Path, default=Path("security-lab/pipelineguard_rf.pkl"))
    args = parser.parse_args()

    feat_df = pd.read_csv(args.features)
    lbl_df = pd.read_csv(args.labels)
    lbl_df = lbl_df[lbl_df["human_label"].isin([0, 1, "0", "1"])].copy()
    if lbl_df.empty:
        print(f"No labeled rows found in {args.labels}.", file=sys.stderr)
        return 1

    lbl_df["human_label"] = lbl_df["human_label"].astype(int)
    merged = feat_df.merge(lbl_df[["local_file", "human_label"]], on="local_file", how="inner")

    def _read_yaml(fname: str) -> str:
        p = args.dataset_dir / fname
        return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""

    merged["yaml_text"] = merged["local_file"].map(_read_yaml)
    train_df = merged[merged["split"] == "train_dev"].reset_index(drop=True)
    test_df = merged[merged["split"] == "holdout_test"].reset_index(drop=True)

    X_train, y_train = train_df[FEATURE_COLS], train_df["human_label"]
    X_test, y_test = test_df[FEATURE_COLS], test_df["human_label"]

    results: dict[str, Any] = {
        "train_dev_count": int(len(train_df)),
        "train_dev_pos": int(y_train.sum()),
        "holdout_test_count": int(len(test_df)),
        "holdout_test_pos": int(y_test.sum()),
        "benchmarks": {},
    }

    # 1. Static-Rule Baselines on Holdout
    static_high_preds = test_df["static_max_severity"].isin(["CRITICAL", "HIGH"]).astype(int)
    static_crit_preds = (test_df["static_max_severity"] == "CRITICAL").astype(int)
    results["benchmarks"]["Static_Rules_CRITICAL_only"] = _eval_preds(y_test, static_crit_preds)
    results["benchmarks"]["Static_Rules_HIGH_or_CRITICAL"] = _eval_preds(y_test, static_high_preds)

    # 2. Structural Models with 5-Fold CV threshold tuning inside train_dev
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    models = {
        "LogisticRegression_Struct": Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression(max_iter=1000))]),
        "RandomForest_Struct": RandomForestClassifier(n_estimators=300, random_state=42, class_weight="balanced"),
        "GradientBoosting_Struct": GradientBoostingClassifier(random_state=42),
    }

    best_rf_model = None
    best_rf_threshold = 0.50

    for name, model in models.items():
        oof_probs = cross_val_predict(model, X_train, y_train, cv=cv, method="predict_proba")[:, 1]
        cv_thresh = _pick_cv_threshold(y_train, oof_probs, beta=1.2)
        model.fit(X_train, y_train)
        probs = model.predict_proba(X_test)[:, 1]

        default_metrics = _eval_preds(y_test, (probs >= 0.50).astype(int), probs)
        tuned_metrics = _eval_preds(y_test, (probs >= cv_thresh).astype(int), probs)
        results["benchmarks"][f"{name}_t0.50"] = default_metrics
        results["benchmarks"][f"{name}_cv_tuned_{cv_thresh:.2f}"] = {
            "cv_threshold": cv_thresh,
            **tuned_metrics,
        }

        if name == "RandomForest_Struct":
            best_rf_model = model
            best_rf_threshold = cv_thresh

    # 3. Hybrid Model: 22 Structural Features + YAML TF-IDF
    hybrid_pre = ColumnTransformer(
        transformers=[
            ("struct", StandardScaler(), FEATURE_COLS),
            (
                "text",
                TfidfVectorizer(max_features=1200, ngram_range=(1, 2), token_pattern=r"[A-Za-z0-9_.-]{2,}"),
                "yaml_text",
            ),
        ]
    )
    hybrid_pipe = Pipeline([
        ("prep", hybrid_pre),
        ("clf", LogisticRegression(max_iter=1000, C=1.0, class_weight="balanced")),
    ])
    hyb_cols = FEATURE_COLS + ["yaml_text"]
    oof_hyb = cross_val_predict(hybrid_pipe, train_df[hyb_cols], y_train, cv=cv, method="predict_proba")[:, 1]
    hyb_thresh = _pick_cv_threshold(y_train, oof_hyb, beta=1.2)
    hybrid_pipe.fit(train_df[hyb_cols], y_train)
    hyb_probs = hybrid_pipe.predict_proba(test_df[hyb_cols])[:, 1]
    results["benchmarks"]["Hybrid_Struct_Plus_TFIDF_t0.50"] = _eval_preds(
        y_test, (hyb_probs >= 0.50).astype(int), hyb_probs
    )
    results["benchmarks"][f"Hybrid_Struct_Plus_TFIDF_cv_{hyb_thresh:.2f}"] = {
        "cv_threshold": hyb_thresh,
        **_eval_preds(y_test, (hyb_probs >= hyb_thresh).astype(int), hyb_probs),
    }

    # 4. Feature Importances & Holdout Error Analysis (RandomForest)
    assert best_rf_model is not None
    importances = sorted(
        zip(FEATURE_COLS, best_rf_model.feature_importances_),
        key=lambda x: x[1],
        reverse=True,
    )
    results["top_features_rf"] = [{"feature": k, "importance": round(float(v), 4)} for k, v in importances[:10]]

    rf_test_probs = best_rf_model.predict_proba(X_test)[:, 1]
    rf_test_preds = (rf_test_probs >= best_rf_threshold).astype(int)
    fp_files = test_df.loc[(y_test == 0) & (rf_test_preds == 1), "local_file"].tolist()
    fn_files = test_df.loc[(y_test == 1) & (rf_test_preds == 0), "local_file"].tolist()
    results["holdout_errors_rf_tuned"] = {"false_positives": fp_files, "false_negatives": fn_files}

    # 5. Score all 666 workflows and persist model + reports
    all_probs = best_rf_model.predict_proba(feat_df[FEATURE_COLS])[:, 1]
    feat_df["ml_risk_prob"] = all_probs.round(4)
    feat_df["ml_risk_pred"] = (all_probs >= best_rf_threshold).astype(int)
    feat_df = feat_df.merge(lbl_df[["local_file", "human_label", "triage_notes"]], on="local_file", how="left")
    args.out_scored.parent.mkdir(parents=True, exist_ok=True)
    feat_df.to_csv(args.out_scored, index=False)

    with args.out_model.open("wb") as fp:
        pickle.dump({"model": best_rf_model, "threshold": best_rf_threshold, "features": FEATURE_COLS}, fp)

    args.out_report.write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Pretty Console Summary
    print(f"=== PipelineGuard Holdout Benchmark (train_dev={len(train_df)}, unseen holdout_test={len(test_df)}) ===")
    print(f"{'Model':42s} | {'ROC-AUC':7s} | {'PR-AUC':6s} | {'Prec':5s} | {'Rec':5s} | {'F1':5s} | {'FP':3s} | {'FN':3s}")
    print("-" * 92)
    for m_name, m in results["benchmarks"].items():
        auc = f"{m['roc_auc']:.3f}" if "roc_auc" in m else "  n/a"
        pra = f"{m['pr_auc']:.3f}" if "pr_auc" in m else " n/a"
        print(
            f"{m_name:42s} | {auc:7s} | {pra:6s} | {m['precision']:5.3f} | "
            f"{m['recall']:5.3f} | {m['f1']:5.3f} | {m['fp']:3d} | {m['fn']:3d}"
        )
    print("\nTop 10 Learned Features (RandomForest):")
    for item in results["top_features_rf"]:
        print(f"  {item['feature']:30s}: {item['importance']:.4f}")
    print(f"\nSaved report -> {args.out_report}")
    print(f"Saved 666 scored workflows -> {args.out_scored}")
    print(f"Saved model pickle -> {args.out_model}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
