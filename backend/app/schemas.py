"""Pydantic request and response schemas for TruthShield AI."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

ContentTypeInput = Literal["auto", "news", "email", "url"]
FeedbackType = Literal["accurate", "false_positive", "false_negative"]
AuthenticityVerdict = Literal["real", "suspicious", "fake"]
HarmfulnessVerdict = Literal["safe", "caution", "harmful"]


class PredictRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=20000, description="Text, email, headline, or URL to analyze.")
    content_type: ContentTypeInput = Field(default="auto", description="Content category or 'auto' to detect.")
    live_url_check: bool = Field(default=False, description="Run SSRF-safe DNS/TLS check on detected URLs.")
    save_to_history: bool = Field(default=True, description="Whether to persist this analysis to scan history.")


class UrlCheckRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=4096, description="URL or domain to verify for authenticity and harmfulness.")
    live_check: bool = Field(default=True, description="Run SSRF-safe DNS and SSL/TLS certificate verification.")
    save_to_history: bool = Field(default=True, description="Whether to persist this check to scan history.")


class BatchPredictRequest(BaseModel):
    items: list[PredictRequest] = Field(..., min_length=1, max_length=25)


class TokenContribution(BaseModel):
    term: str
    tfidf: float
    weight: float
    contribution: float
    direction: Literal["suspicious", "legitimate"]


class RiskSignal(BaseModel):
    code: str
    category: Literal["url", "urgency", "credential", "sensational", "lure", "safety"]
    severity: Literal["high", "medium", "low", "positive"]
    title: str
    evidence: str


class UrlCheckResult(BaseModel):
    url: str
    normalized_url: str
    domain: str
    registrable_domain: str
    scheme: str
    port: int = 443
    risk_level: Literal["low", "medium", "high"]
    authenticity: AuthenticityVerdict = "suspicious"
    is_trusted_domain: bool = False
    impersonated_brand: str | None = None
    is_shortener: bool = False
    dns_resolved: bool | None = None
    resolved_ip: str | None = None
    tls_valid: bool | None = None
    tls_issuer: str | None = None
    tls_expires: str | None = None
    findings: list[str]


class PredictResponse(BaseModel):
    id: int | None = None
    content_type: str
    input_source: str = "text"
    predicted_label: int
    verdict: str
    authenticity_verdict: AuthenticityVerdict = "suspicious"
    harmfulness_verdict: HarmfulnessVerdict = "caution"
    is_harmful: bool = False
    intimation_message: str = ""
    risk_level: Literal["low", "medium", "high"]
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    ml_probability: float = Field(..., ge=0.0, le=1.0)
    heuristic_score: float = Field(..., ge=0.0, le=1.0)
    summary: str
    token_contributions: list[TokenContribution]
    signals: list[RiskSignal]
    url_checks: list[UrlCheckResult]
    reasoning_steps: list[str]
    recommendations: list[str]
    model_version: str
    created_at: datetime | None = None


class OcrTextBlock(BaseModel):
    text: str
    confidence: float


class OcrExtraction(BaseModel):
    extracted_text: str
    text_blocks: list[OcrTextBlock]
    avg_confidence: float
    image_width: int
    image_height: int
    engine: str
    urls_found: list[str]


class ScreenshotAnalyzeResponse(BaseModel):
    filename: str
    ocr: OcrExtraction
    analysis: PredictResponse | None = None
    message: str


class ScanHistoryItem(BaseModel):
    id: int
    input_text: str
    content_type: str
    verdict: str
    risk_level: str
    risk_score: int
    ml_probability: float
    heuristic_score: float
    predicted_label: int
    confidence: float
    signals: list[RiskSignal]
    reasoning_steps: list[str]
    user_feedback: str | None = None
    created_at: datetime


class ScanHistoryListResponse(BaseModel):
    total: int
    items: list[ScanHistoryItem]


class FeedbackRequest(BaseModel):
    feedback: FeedbackType


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    model_loaded: bool
    database_dialect: str
    model_version: str
    details: dict[str, Any] = Field(default_factory=dict)
