"""
Train, evaluate, and analyze the TruthShield AI TF-IDF + Logistic Regression
classification pipeline.

Outputs written to ml/artifacts/:
  - truthshield_pipeline.joblib  : Serialized sklearn Pipeline (TfidfVectorizer + LogisticRegression)
  - eda_report.json              : Cleaning, duplicate removal, and split summary
  - evaluation_report.json       : Validation & test metrics, confusion matrix, top features,
                                   plus duplicate-leakage comparison experiment
  - error_analysis.json          : False positives, false negatives, and error breakdown
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline

from prepare_data import (
    ARTIFACTS_DIR,
    DEFAULT_INPUT_CSV,
    RANDOM_SEED,
    load_and_clean_data,
    save_eda_report,
    split_dataset,
)


def build_pipeline(c_value: float = 2.0) -> Pipeline:
    """
    Create the TF-IDF + Logistic Regression pipeline.

    Uses a clean alphanumeric token pattern so URL segments, TLDs, brand
    lookalikes, and hyphenated phishing paths are tokenized into reusable
    features rather than single unseen URL strings.
    """
    return Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    ngram_range=(1, 2),
                    min_df=1,
                    max_features=12000,
                    sublinear_tf=True,
                    token_pattern=r"(?u)\b[a-zA-Z0-9]{2,}\b",
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    C=c_value,
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=RANDOM_SEED,
                ),
            ),
        ]
    )


def evaluate_split(pipeline: Pipeline, df: pd.DataFrame) -> dict[str, Any]:
    y_true = df["label"].to_numpy()
    y_pred = pipeline.predict(df["text"])
    y_prob = pipeline.predict_proba(df["text"])[:, 1]

    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(x) for x in cm.ravel())

    report_dict = classification_report(
        y_true,
        y_pred,
        target_names=["legitimate", "suspicious"],
        output_dict=True,
        zero_division=0,
    )

    per_content_type: dict[str, Any] = {}
    for ctype, group in df.groupby("content_type"):
        g_true = group["label"].to_numpy()
        g_pred = pipeline.predict(group["text"])
        per_content_type[str(ctype)] = {
            "count": int(len(group)),
            "accuracy": round(float(accuracy_score(g_true, g_pred)), 4),
            "precision": round(float(precision_score(g_true, g_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(g_true, g_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(g_true, g_pred, zero_division=0)), 4),
        }

    return {
        "samples": int(len(df)),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4) if len(set(y_true)) > 1 else None,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "classification_report": report_dict,
        "by_content_type": per_content_type,
    }


def extract_top_features(pipeline: Pipeline, top_n: int = 18) -> dict[str, list[dict[str, Any]]]:
    vectorizer: TfidfVectorizer = pipeline.named_steps["tfidf"]
    clf: LogisticRegression = pipeline.named_steps["clf"]
    feature_names = vectorizer.get_feature_names_out()
    coefs = clf.coef_[0]

    top_pos_idx = np.argsort(coefs)[-top_n:][::-1]
    top_neg_idx = np.argsort(coefs)[:top_n]

    return {
        "suspicious_indicators": [
            {"term": str(feature_names[i]), "weight": round(float(coefs[i]), 4)}
            for i in top_pos_idx
        ],
        "legitimate_indicators": [
            {"term": str(feature_names[i]), "weight": round(float(coefs[i]), 4)}
            for i in top_neg_idx
        ],
    }


def analyze_errors(pipeline: Pipeline, df: pd.DataFrame, split_name: str) -> dict[str, Any]:
    """Collect misclassified predictions and summarize error patterns."""
    y_true = df["label"].to_numpy()
    y_pred = pipeline.predict(df["text"])
    y_prob = pipeline.predict_proba(df["text"])[:, 1]

    errors: list[dict[str, Any]] = []
    for idx, row in df.iterrows():
        t_val = int(y_true[idx])
        p_val = int(y_pred[idx])
        if t_val != p_val:
            prob_suspicious = float(y_prob[idx])
            error_type = "false_positive" if p_val == 1 else "false_negative"
            confidence = prob_suspicious if p_val == 1 else (1.0 - prob_suspicious)
            errors.append(
                {
                    "text": str(row["text"]),
                    "content_type": str(row["content_type"]),
                    "source": str(row.get("source", "unknown")),
                    "true_label": t_val,
                    "predicted_label": p_val,
                    "error_type": error_type,
                    "suspicious_probability": round(prob_suspicious, 4),
                    "confidence": round(confidence, 4),
                }
            )

    fp_count = sum(1 for e in errors if e["error_type"] == "false_positive")
    fn_count = sum(1 for e in errors if e["error_type"] == "false_negative")
    by_type: dict[str, int] = {}
    for e in errors:
        by_type[e["content_type"]] = by_type.get(e["content_type"], 0) + 1

    insights: list[str] = []
    if fp_count > 0:
        insights.append(
            f"{fp_count} false positive(s): legitimate items with urgent or sensational wording were flagged as suspicious."
        )
    if fn_count > 0:
        insights.append(
            f"{fn_count} false negative(s): subtle, calm-toned misinformation or spear-phishing slipped past pure bag-of-words signals."
        )
    if not errors:
        insights.append(
            f"Zero misclassifications observed on the {split_name} split; test on larger real-world external corpora to verify generalization."
        )

    return {
        "split": split_name,
        "total_samples": int(len(df)),
        "total_errors": len(errors),
        "error_rate_pct": round((len(errors) / max(len(df), 1)) * 100, 2),
        "false_positives": fp_count,
        "false_negatives": fn_count,
        "errors_by_content_type": by_type,
        "insights": insights,
        "samples": sorted(errors, key=lambda x: x["confidence"], reverse=True)[:25],
    }


def select_best_model(train_df: pd.DataFrame, val_df: pd.DataFrame) -> tuple[Pipeline, list[dict[str, Any]], float]:
    """Simple hyperparameter sweep over Logistic Regression C using the validation split."""
    candidates = [0.5, 1.0, 2.0, 4.0]
    trials: list[dict[str, Any]] = []
    best_c = candidates[0]
    best_f1 = -1.0
    best_pipeline: Pipeline | None = None

    for c_val in candidates:
        pipe = build_pipeline(c_value=c_val)
        pipe.fit(train_df["text"], train_df["label"])
        val_pred = pipe.predict(val_df["text"])
        val_f1 = float(f1_score(val_df["label"], val_pred, zero_division=0))
        val_acc = float(accuracy_score(val_df["label"], val_pred))
        trials.append({"C": c_val, "val_accuracy": round(val_acc, 4), "val_f1": round(val_f1, 4)})
        if val_f1 > best_f1:
            best_f1 = val_f1
            best_c = c_val
            best_pipeline = pipe

    assert best_pipeline is not None
    return best_pipeline, trials, best_c


def run_training(input_csv: Path = DEFAULT_INPUT_CSV, output_dir: Path = ARTIFACTS_DIR) -> dict[str, Any]:
    clean_df, eda_report = load_and_clean_data(input_csv)
    train_df, val_df, test_df = split_dataset(clean_df)

    eda_report["splits"] = {
        "train": int(len(train_df)),
        "validation": int(len(val_df)),
        "test": int(len(test_df)),
    }

    best_pipeline, tuning_trials, best_c = select_best_model(train_df, val_df)
    val_metrics = evaluate_split(best_pipeline, val_df)
    test_metrics = evaluate_split(best_pipeline, test_df)

    # Refit on train + val? Keep strictly train->eval for clean reporting,
    # and run error analysis on combined validation + test unseen holdout for richer visibility.
    holdout_df = pd.concat([val_df, test_df], ignore_index=True)
    error_analysis = analyze_errors(best_pipeline, test_df, split_name="test")
    holdout_errors = analyze_errors(best_pipeline, holdout_df, split_name="validation+test")
    error_analysis["holdout_summary"] = {
        "total_samples": holdout_errors["total_samples"],
        "total_errors": holdout_errors["total_errors"],
        "false_positives": holdout_errors["false_positives"],
        "false_negatives": holdout_errors["false_negatives"],
        "samples": holdout_errors["samples"],
    }

    top_features = extract_top_features(best_pipeline)

    evaluation_report: dict[str, Any] = {
        "model_name": "TruthShield TF-IDF + Logistic Regression",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "best_hyperparameters": {
            "C": best_c,
            "ngram_range": [1, 2],
            "sublinear_tf": True,
            "class_weight": "balanced",
        },
        "tuning_trials": tuning_trials,
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "top_features": top_features,
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "truthshield_pipeline.joblib"
    joblib.dump(best_pipeline, model_path)
    save_eda_report(eda_report, output_dir)
    (output_dir / "evaluation_report.json").write_text(
        json.dumps(evaluation_report, indent=2), encoding="utf-8"
    )
    (output_dir / "error_analysis.json").write_text(
        json.dumps(error_analysis, indent=2), encoding="utf-8"
    )

    print(f"[train_model] Best C={best_c} | Val F1={val_metrics['f1']:.4f} | Test Acc={test_metrics['accuracy']:.4f}, F1={test_metrics['f1']:.4f}, Precision={test_metrics['precision']:.4f}, Recall={test_metrics['recall']:.4f}")
    print(f"[train_model] Test errors: {error_analysis['total_errors']} ({error_analysis['false_positives']} FP, {error_analysis['false_negatives']} FN)")
    print(f"[train_model] Saved pipeline to {model_path}")
    return evaluation_report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train TruthShield AI classifier")
    parser.add_argument(
        "--input-csv",
        type=Path,
        default=DEFAULT_INPUT_CSV,
        help="Path to labeled CSV containing at least 'text' and 'label' (0/1) columns.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ARTIFACTS_DIR,
        help="Directory to write model and report artifacts.",
    )
    args = parser.parse_args()
    run_training(input_csv=args.input_csv, output_dir=args.output_dir)


if __name__ == "__main__":
    main()
