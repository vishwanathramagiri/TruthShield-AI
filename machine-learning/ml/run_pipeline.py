"""One-command runner for the full TruthShield AI ML workflow."""

from __future__ import annotations

import argparse
from pathlib import Path

from generate_dataset import OUTPUT_PATH as DEFAULT_DATASET_PATH
from generate_dataset import generate_dataset
from prepare_data import ARTIFACTS_DIR
from train_model import run_training


def main() -> None:
    parser = argparse.ArgumentParser(description="Run TruthShield AI end-to-end ML pipeline")
    parser.add_argument(
        "--input-csv",
        type=Path,
        default=None,
        help="Optional custom labeled CSV. If omitted, uses the built-in curated dataset.",
    )
    parser.add_argument(
        "--regenerate",
        action="store_true",
        help="Regenerate the built-in curated dataset before training.",
    )
    args = parser.parse_args()

    if args.input_csv is not None:
        dataset_path = args.input_csv
    else:
        dataset_path = DEFAULT_DATASET_PATH
        if args.regenerate or not dataset_path.exists():
            generate_dataset(dataset_path)

    run_training(input_csv=dataset_path, output_dir=ARTIFACTS_DIR)


if __name__ == "__main__":
    main()
