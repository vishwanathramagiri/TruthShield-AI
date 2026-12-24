"""Health, model evaluation metrics, EDA, and error analysis endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, status

from ..database import get_database_dialect
from ..ml_service import ml_service
from ..schemas import HealthResponse

router = APIRouter(prefix="/api", tags=["Model & Health"])


@router.get("/health", response_model=HealthResponse)
def health_check() -> HealthResponse:
    loaded = ml_service.is_loaded
    return HealthResponse(
        status="ok" if loaded else "degraded",
        model_loaded=loaded,
        database_dialect=get_database_dialect(),
        model_version=ml_service.model_version,
        details={
            "artifacts_dir": str(ml_service.artifacts_dir),
            "eda_available": ml_service.eda_report is not None,
            "evaluation_available": ml_service.evaluation_report is not None,
            "error_analysis_available": ml_service.error_analysis is not None,
        },
    )


@router.get("/model/metrics")
def get_model_metrics() -> dict[str, Any]:
    if ml_service.evaluation_report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Evaluation report not found. Run `python ml/run_pipeline.py` first.",
        )
    return ml_service.evaluation_report


@router.get("/model/eda")
def get_model_eda() -> dict[str, Any]:
    if ml_service.eda_report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="EDA report not found. Run `python ml/run_pipeline.py` first.",
        )
    return ml_service.eda_report


@router.get("/model/errors")
def get_model_errors() -> dict[str, Any]:
    if ml_service.error_analysis is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Error analysis report not found. Run `python ml/run_pipeline.py` first.",
        )
    return ml_service.error_analysis
