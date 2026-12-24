"""ML inference service wrapping the serialized TF-IDF + Logistic Regression pipeline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from .config import settings
from .schemas import TokenContribution


class MLService:
    def __init__(self, artifacts_dir: Path | None = None) -> None:
        self.artifacts_dir = artifacts_dir or settings.artifacts_dir
        self.pipeline: Pipeline | None = None
        self.eda_report: dict[str, Any] | None = None
        self.evaluation_report: dict[str, Any] | None = None
        self.error_analysis: dict[str, Any] | None = None
        self.model_version: str = "unloaded"

    def load(self) -> bool:
        model_path = self.artifacts_dir / "truthshield_pipeline.joblib"
        if not model_path.exists():
            return False

        self.pipeline = joblib.load(model_path)
        self.eda_report = self._read_json(self.artifacts_dir / "eda_report.json")
        self.evaluation_report = self._read_json(self.artifacts_dir / "evaluation_report.json")
        self.error_analysis = self._read_json(self.artifacts_dir / "error_analysis.json")
        trained_at = (self.evaluation_report or {}).get("trained_at", "local")
        self.model_version = f"tfidf-logreg@{trained_at[:19]}"
        return True

    @staticmethod
    def _read_json(path: Path) -> dict[str, Any] | None:
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    @property
    def is_loaded(self) -> bool:
        return self.pipeline is not None

    def predict(self, text: str, top_k_tokens: int = 10) -> tuple[int, float, list[TokenContribution]]:
        if self.pipeline is None:
            raise RuntimeError(
                "ML model artifact not found. Run `python ml/run_pipeline.py` first."
            )

        probs = self.pipeline.predict_proba([text])[0]
        suspicious_prob = float(probs[1])
        predicted_label = 1 if suspicious_prob >= 0.5 else 0

        contributions = self._explain_tokens(text, top_k=top_k_tokens)
        return predicted_label, suspicious_prob, contributions

    def _explain_tokens(self, text: str, top_k: int = 10) -> list[TokenContribution]:
        """Compute exact per-token Logistic Regression log-odds contributions."""
        if self.pipeline is None:
            return []

        vectorizer: TfidfVectorizer = self.pipeline.named_steps["tfidf"]
        clf: LogisticRegression = self.pipeline.named_steps["clf"]

        vec = vectorizer.transform([text])
        indices = vec.indices
        values = vec.data
        if len(indices) == 0:
            return []

        feature_names = vectorizer.get_feature_names_out()
        coefs = clf.coef_[0]

        items: list[TokenContribution] = []
        for idx, tfidf_val in zip(indices, values):
            weight = float(coefs[idx])
            contrib = float(tfidf_val * weight)
            if abs(contrib) < 1e-4:
                continue
            items.append(
                TokenContribution(
                    term=str(feature_names[idx]),
                    tfidf=round(float(tfidf_val), 4),
                    weight=round(weight, 4),
                    contribution=round(contrib, 4),
                    direction="suspicious" if contrib > 0 else "legitimate",
                )
            )

        items.sort(key=lambda x: abs(x.contribution), reverse=True)
        return items[:top_k]


ml_service = MLService()
