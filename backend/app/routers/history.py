"""Scan history and user feedback endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import ScanRecord
from ..schemas import FeedbackRequest, RiskSignal, ScanHistoryItem, ScanHistoryListResponse

router = APIRouter(prefix="/api/history", tags=["History"])


def _to_item(row: ScanRecord) -> ScanHistoryItem:
    raw_signals = json.loads(row.signals_json) if row.signals_json else []
    raw_reasoning = json.loads(row.reasoning_json) if row.reasoning_json else []
    return ScanHistoryItem(
        id=row.id,
        input_text=row.input_text,
        content_type=row.content_type,
        verdict=row.verdict,
        risk_level=row.risk_level,
        risk_score=row.risk_score,
        ml_probability=row.ml_probability,
        heuristic_score=row.heuristic_score,
        predicted_label=row.predicted_label,
        confidence=row.confidence,
        signals=[RiskSignal(**s) for s in raw_signals],
        reasoning_steps=raw_reasoning,
        user_feedback=row.user_feedback,
        created_at=row.created_at,
    )


@router.get("", response_model=ScanHistoryListResponse)
def list_history(
    limit: int = Query(default=30, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    content_type: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> ScanHistoryListResponse:
    stmt = select(ScanRecord)
    count_stmt = select(func.count(ScanRecord.id))

    if content_type and content_type != "all":
        stmt = stmt.where(ScanRecord.content_type == content_type)
        count_stmt = count_stmt.where(ScanRecord.content_type == content_type)
    if risk_level and risk_level != "all":
        stmt = stmt.where(ScanRecord.risk_level == risk_level)
        count_stmt = count_stmt.where(ScanRecord.risk_level == risk_level)

    total = int(db.execute(count_stmt).scalar_one())
    rows = db.execute(
        stmt.order_by(desc(ScanRecord.created_at), desc(ScanRecord.id))
        .offset(offset)
        .limit(limit)
    ).scalars().all()

    return ScanHistoryListResponse(total=total, items=[_to_item(r) for r in rows])


@router.get("/{scan_id}", response_model=ScanHistoryItem)
def get_history_item(scan_id: int, db: Session = Depends(get_db)) -> ScanHistoryItem:
    row = db.get(ScanRecord, scan_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    return _to_item(row)


@router.patch("/{scan_id}/feedback", response_model=ScanHistoryItem)
def submit_feedback(
    scan_id: int, payload: FeedbackRequest, db: Session = Depends(get_db)
) -> ScanHistoryItem:
    row = db.get(ScanRecord, scan_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    row.user_feedback = payload.feedback
    db.commit()
    db.refresh(row)
    return _to_item(row)


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_history_item(scan_id: int, db: Session = Depends(get_db)) -> None:
    row = db.get(ScanRecord, scan_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found.")
    db.delete(row)
    db.commit()
