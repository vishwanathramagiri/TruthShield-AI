"""Prediction, URL verification, screenshot OCR, and TruthShield AI Agent endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from ..agent import TruthShieldAgent
from ..database import get_db
from ..ml_service import ml_service
from ..models import ScanRecord
from ..ocr_service import ALLOWED_IMAGE_TYPES, ocr_service
from ..schemas import (
    BatchPredictRequest,
    OcrExtraction,
    PredictRequest,
    PredictResponse,
    ScreenshotAnalyzeResponse,
    UrlCheckRequest,
)

router = APIRouter(prefix="/api", tags=["Prediction, URL & Screenshot Agent"])
agent = TruthShieldAgent(ml_service)


def _persist_scan(db: Session, text: str, result: PredictResponse) -> PredictResponse:
    record = ScanRecord(
        input_text=text,
        content_type=result.content_type,
        verdict=result.verdict,
        risk_level=result.risk_level,
        risk_score=result.risk_score,
        ml_probability=result.ml_probability,
        heuristic_score=result.heuristic_score,
        predicted_label=result.predicted_label,
        confidence=result.confidence,
        signals_json=json.dumps([s.model_dump() for s in result.signals]),
        reasoning_json=json.dumps(result.reasoning_steps),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    result.id = record.id
    result.created_at = record.created_at
    return result


def _ensure_model_loaded() -> None:
    if not ml_service.is_loaded:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Model is not loaded yet. Run `python ml/run_pipeline.py` to train and save the model.",
        )


@router.post("/predict", response_model=PredictResponse)
@router.post("/agent/analyze", response_model=PredictResponse)
def predict_content(payload: PredictRequest, db: Session = Depends(get_db)) -> PredictResponse:
    if not payload.text.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Input text must not be empty or whitespace only.",
        )
    _ensure_model_loaded()

    result = agent.analyze(
        payload.text,
        requested_type=payload.content_type,
        input_source="text",
        live_url_check=payload.live_url_check,
    )
    if payload.save_to_history:
        result = _persist_scan(db, payload.text.strip(), result)
    return result


@router.post("/url/check", response_model=PredictResponse)
def check_url(payload: UrlCheckRequest, db: Session = Depends(get_db)) -> PredictResponse:
    raw_url = payload.url.strip()
    if not raw_url:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="URL must not be empty.",
        )
    _ensure_model_loaded()

    result = agent.analyze(
        raw_url,
        requested_type="url",
        input_source="url",
        live_url_check=payload.live_check,
    )
    if payload.save_to_history:
        result = _persist_scan(db, raw_url, result)
    return result


@router.post("/screenshot/analyze", response_model=ScreenshotAnalyzeResponse)
async def analyze_screenshot(
    file: UploadFile = File(..., description="Screenshot image (PNG, JPG, WEBP, BMP)."),
    content_type: str = Form(default="auto"),
    live_url_check: bool = Form(default=False),
    save_to_history: bool = Form(default=True),
    db: Session = Depends(get_db),
) -> ScreenshotAnalyzeResponse:
    _ensure_model_loaded()

    mime = (file.content_type or "").lower()
    if mime and mime not in ALLOWED_IMAGE_TYPES:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"Unsupported image format '{mime}'. Please upload a PNG, JPG, WEBP, or BMP screenshot.",
        )

    image_bytes = await file.read()
    try:
        ocr_raw = ocr_service.extract_text(image_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    ocr_data = OcrExtraction(**ocr_raw)
    filename = file.filename or "screenshot.png"

    if not ocr_data.extracted_text:
        return ScreenshotAnalyzeResponse(
            filename=filename,
            ocr=ocr_data,
            analysis=None,
            message="No readable text was detected in this screenshot. Try uploading a sharper or cropped image containing the message, article, or URL.",
        )

    req_type = content_type if content_type in ("auto", "news", "email", "url") else "auto"
    result = agent.analyze(
        ocr_data.extracted_text,
        requested_type=req_type,
        input_source="screenshot",
        live_url_check=live_url_check,
        extra_urls=ocr_data.urls_found,
    )
    result.reasoning_steps.insert(
        0,
        f"Extracted {len(ocr_data.text_blocks)} text line(s) from screenshot '{filename}' ({ocr_data.image_width}x{ocr_data.image_height}px, avg OCR confidence {ocr_data.avg_confidence * 100:.1f}%).",
    )

    if save_to_history:
        saved_label = f"[Screenshot: {filename}] {ocr_data.extracted_text}"
        result = _persist_scan(db, saved_label, result)

    return ScreenshotAnalyzeResponse(
        filename=filename,
        ocr=ocr_data,
        analysis=result,
        message=result.intimation_message,
    )


@router.post("/predict/batch", response_model=list[PredictResponse])
def predict_batch(payload: BatchPredictRequest, db: Session = Depends(get_db)) -> list[PredictResponse]:
    _ensure_model_loaded()

    results: list[PredictResponse] = []
    for item in payload.items:
        if not item.text.strip():
            continue
        res = agent.analyze(
            item.text,
            requested_type=item.content_type,
            input_source="text",
            live_url_check=item.live_url_check,
        )
        if item.save_to_history:
            res = _persist_scan(db, item.text.strip(), res)
        results.append(res)
    return results
