"""
Dataset preparation, cleaning, exploratory data analysis (EDA),
duplicate removal, and leakage-free train / validation / test splitting
for TruthShield AI.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

DEFAULT_INPUT_CSV = Path(__file__).parent / "data" / "truthshield_dataset.csv"
ARTIFACTS_DIR = Path(__file__).parent / "artifacts"
RANDOM_SEED = 42


def normalize_text(value: Any) -> str:
    """Clean raw text while preserving meaningful URL and punctuation cues."""
    if not isinstance(value, str):
        return ""
    # Replace newlines/tabs and collapse repeated whitespace
    cleaned = re.sub(r"\s+", " ", value).strip()
    return cleaned


def normalized_dedup_key(text: str) -> str:
    """Canonical lowercase key for detecting exact and casing/spacing duplicates."""
    return re.sub(r"\s+", " ", text).strip().lower()


def load_and_clean_data(input_csv: Path = DEFAULT_INPUT_CSV) -> tuple[pd.DataFrame, dict[str, Any]]:
    """
    Load raw CSV, compute pre-cleaning EDA, drop blank/invalid rows,
    remove exact and normalized duplicates, and return the cleaned DataFrame
    along with a structured EDA report.
    """
    df_raw = pd.read_csv(input_csv)
    required_cols = {"text", "label"}
    missing = required_cols - set(df_raw.columns)
    if missing:
        raise ValueError(f"Dataset missing required columns: {sorted(missing)}")

    raw_row_count = int(len(df_raw))
    raw_null_text = int(df_raw["text"].isna().sum())
    raw_null_label = int(df_raw["label"].isna().sum())
    raw_exact_duplicates = int(df_raw.duplicated(subset=["text"]).sum())

    df = df_raw.copy()
    if "content_type" not in df.columns:
        df["content_type"] = "general"
    if "source" not in df.columns:
        df["source"] = "custom_csv"

    df["text"] = df["text"].apply(normalize_text)
    df["label"] = pd.to_numeric(df["label"], errors="coerce")

    # Drop invalid labels or blank text
    valid_mask = df["text"].str.len().gt(0) & df["label"].isin([0, 1])
    invalid_rows_removed = int((~valid_mask).sum())
    df = df.loc[valid_mask].copy()
    df["label"] = df["label"].astype(int)

    # Detect normalized duplicates (catches casing & whitespace variations!)
    df["_dedup_key"] = df["text"].apply(normalized_dedup_key)
    normalized_duplicates_removed = int(df.duplicated(subset=["_dedup_key"]).sum())

    # Check if any duplicate key has conflicting labels
    label_conflicts = int(
        (df.groupby("_dedup_key")["label"].nunique() > 1).sum()
    )
    if label_conflicts > 0:
        conflict_keys = df.groupby("_dedup_key")["label"].nunique()
        conflict_keys = conflict_keys[conflict_keys > 1].index
        df = df[~df["_dedup_key"].isin(conflict_keys)].copy()

    df = df.drop_duplicates(subset=["_dedup_key"], keep="first").drop(columns=["_dedup_key"])
    df = df.reset_index(drop=True)

    # Compute text length statistics
    df["_char_len"] = df["text"].str.len()
    df["_word_len"] = df["text"].str.split().str.len()

    label_counts = df["label"].value_counts().sort_index().to_dict()
    content_type_counts = df["content_type"].value_counts().to_dict()
    cross_tab = (
        pd.crosstab(df["content_type"], df["label"])
        .rename(columns={0: "legitimate", 1: "suspicious"})
        .to_dict(orient="index")
    )

    eda_report: dict[str, Any] = {
        "dataset_path": str(input_csv),
        "raw_rows": raw_row_count,
        "clean_rows": int(len(df)),
        "rows_removed_total": raw_row_count - int(len(df)),
        "raw_null_text": raw_null_text,
        "raw_null_label": raw_null_label,
        "invalid_or_blank_rows_removed": invalid_rows_removed,
        "raw_exact_duplicates": raw_exact_duplicates,
        "normalized_duplicates_removed": normalized_duplicates_removed,
        "duplicate_rate_pct": round(
            (normalized_duplicates_removed / max(raw_row_count, 1)) * 100, 2
        ),
        "conflicting_label_duplicates_removed": label_conflicts,
        "class_distribution": {
            "legitimate_0": int(label_counts.get(0, 0)),
            "suspicious_1": int(label_counts.get(1, 0)),
            "suspicious_ratio_pct": round(
                (label_counts.get(1, 0) / max(len(df), 1)) * 100, 2
            ),
        },
        "content_type_distribution": {k: int(v) for k, v in content_type_counts.items()},
        "content_type_by_label": cross_tab,
        "text_length_stats": {
            "char_mean": round(float(df["_char_len"].mean()), 1),
            "char_median": round(float(df["_char_len"].median()), 1),
            "char_min": int(df["_char_len"].min()),
            "char_max": int(df["_char_len"].max()),
            "word_mean": round(float(df["_word_len"].mean()), 1),
            "word_median": round(float(df["_word_len"].median()), 1),
            "word_p95": round(float(np.percentile(df["_word_len"], 95)), 1),
        },
    }

    df = df.drop(columns=["_char_len", "_word_len"])
    return df, eda_report


def split_dataset(
    df: pd.DataFrame,
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    random_state: int = RANDOM_SEED,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Stratified split into train / validation / test sets.
    Stratifies by (content_type, label) when every stratum has enough samples,
    falling back to label-only stratification.
    """
    if not np.isclose(train_ratio + val_ratio + test_ratio, 1.0):
        raise ValueError("Split ratios must sum to 1.0")

    strat_col = df["content_type"].astype(str) + "_" + df["label"].astype(str)
    if strat_col.value_counts().min() < 4:
        strat_col = df["label"].astype(str)

    train_df, temp_df = train_test_split(
        df,
        test_size=(val_ratio + test_ratio),
        stratify=strat_col,
        random_state=random_state,
    )

    temp_strat = temp_df["content_type"].astype(str) + "_" + temp_df["label"].astype(str)
    if temp_strat.value_counts().min() < 2:
        temp_strat = temp_df["label"].astype(str)

    relative_test_size = test_ratio / (val_ratio + test_ratio)
    val_df, test_df = train_test_split(
        temp_df,
        test_size=relative_test_size,
        stratify=temp_strat,
        random_state=random_state,
    )

    return (
        train_df.reset_index(drop=True),
        val_df.reset_index(drop=True),
        test_df.reset_index(drop=True),
    )


def save_eda_report(eda_report: dict[str, Any], output_dir: Path = ARTIFACTS_DIR) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / "eda_report.json"
    out.write_text(json.dumps(eda_report, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    clean_df, report = load_and_clean_data()
    tr, va, te = split_dataset(clean_df)
    report["splits"] = {"train": len(tr), "validation": len(va), "test": len(te)}
    report_path = save_eda_report(report)
    print(f"[prepare_data] Raw: {report['raw_rows']} -> Clean: {report['clean_rows']}")
    print(f"[prepare_data] Removed {report['normalized_duplicates_removed']} duplicates ({report['duplicate_rate_pct']}%)")
    print(f"[prepare_data] Splits: train={len(tr)}, val={len(va)}, test={len(te)}")
    print(f"[prepare_data] Saved EDA report to {report_path}")
