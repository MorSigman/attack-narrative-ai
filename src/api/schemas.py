"""Pydantic v2 request/response schemas for the FastAPI backend."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str
    version: str
    timestamp: datetime


class LogIngestionRequest(BaseModel):
    """Raw logs sent to /analyze."""
    format: str = Field(
        default="cowrie",
        description="Log format: 'cowrie' (JSONL) or 'csv'",
    )
    logs: List[Dict[str, Any]] = Field(
        description="List of raw log records as dicts",
    )


class NormalizedEventResponse(BaseModel):
    event_id: str
    timestamp: datetime
    source_ip: str
    username: Optional[str]
    event_type: str
    command: Optional[str]
    status: str
    severity_hint: str
    raw_message: str


class StageTimelineEntry(BaseModel):
    stage: str
    timestamp: datetime
    event_summary: str


class AttackChainResponse(BaseModel):
    chain_id: str
    source_ip: str
    start_time: datetime
    end_time: datetime
    duration_minutes: float
    stages: List[str]
    stage_timeline: List[StageTimelineEntry]
    detection_rules_triggered: List[str]
    anomaly_score: Optional[float]
    is_anomalous: bool
    event_count: int


class RiskScoreResponse(BaseModel):
    score: float
    severity: str
    reasons: List[str]
    factor_breakdown: Dict[str, float]


class AnalystSummaryResponse(BaseModel):
    executive_summary: str
    technical_timeline: str
    attacker_intent: str
    severity_explanation: str
    recommended_actions: List[str]
    analyst_notes: str
    confidence_level: str
    generated_at: datetime
    provider: str


class PlaybookRecommendation(BaseModel):
    chain_id: str
    playbook_name: str
    match_reason: str
    content: str


class AnalysisResponse(BaseModel):
    """Full response from POST /analyze."""
    events: List[NormalizedEventResponse]
    attack_chains: List[AttackChainResponse]
    risk_scores: Dict[str, RiskScoreResponse]
    summaries: Dict[str, AnalystSummaryResponse]
    playbook_recommendations: List[PlaybookRecommendation]
    analysis_duration_seconds: float
