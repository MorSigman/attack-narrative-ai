"""FastAPI backend — production-oriented security log analysis API."""

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import Depends, FastAPI, HTTPException, Security, status
from fastapi.security.api_key import APIKeyHeader

from src.api.schemas import (
    AnalysisResponse,
    AnalystSummaryResponse,
    AttackChainResponse,
    HealthResponse,
    LogIngestionRequest,
    NormalizedEventResponse,
    PlaybookRecommendation,
    RiskScoreResponse,
    StageTimelineEntry,
)
from src.config import settings
from src.correlation.attack_chain_builder import build_attack_chains
from src.data.loader import load_jsonl, load_csv
from src.data.sample_generator import generate_cowrie_jsonl, generate_synthetic_csv_rows
from src.detection.anomaly_model import train_and_score
from src.detection.rules import get_all_source_ips, get_triggered_rules, run_all_rules
from src.genai.summary_service import SummaryService
from src.parsing.log_parser import parse_records
from src.playbooks.playbook_engine import match_playbooks
from src.risk.risk_score import score_all_chains

logging.basicConfig(level=getattr(logging, settings.log_level, logging.INFO))
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Attack Narrative AI",
    description="GenAI SOC Copilot — security log analysis API",
    version="1.0.0",
)

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def _require_api_key(api_key: str = Security(API_KEY_HEADER)) -> str:
    if api_key != settings.api_key:
        logger.warning("Rejected request with invalid API key")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing API key. Use X-API-Key header.",
        )
    return api_key


# ─── Health ──────────────────────────────────────────────────────────────────

@app.get("/health", response_model=HealthResponse, tags=["Status"])
def health() -> HealthResponse:
    """Liveness check."""
    return HealthResponse(
        status="ok",
        version="1.0.0",
        timestamp=datetime.now(timezone.utc),
    )


# ─── Sample events ────────────────────────────────────────────────────────────

@app.get("/sample-events", tags=["Data"], dependencies=[Depends(_require_api_key)])
def sample_events() -> Dict[str, Any]:
    """Return the built-in demo logs as JSON for client inspection."""
    cowrie = generate_cowrie_jsonl()
    csv_rows = generate_synthetic_csv_rows()
    return {
        "cowrie_events": cowrie[:10],
        "csv_events": csv_rows[:10],
        "total_cowrie": len(cowrie),
        "total_csv": len(csv_rows),
    }


# ─── Analyze ─────────────────────────────────────────────────────────────────

@app.post("/analyze", response_model=AnalysisResponse, tags=["Analysis"],
          dependencies=[Depends(_require_api_key)])
def analyze(request: LogIngestionRequest) -> AnalysisResponse:
    """Run the full analysis pipeline on submitted logs."""
    t0 = time.perf_counter()
    fmt = request.format.lower()
    if fmt not in ("cowrie", "csv"):
        raise HTTPException(status_code=400, detail="format must be 'cowrie' or 'csv'")

    events = parse_records(request.logs, source_format=fmt)
    if not events:
        raise HTTPException(status_code=422, detail="No valid events could be parsed from input")

    # Detection
    all_ips = get_all_source_ips(events)
    triggered_by_ip: Dict[str, List[str]] = {}
    for ip in all_ips:
        results = run_all_rules(events, ip, brute_force_threshold=settings.brute_force_threshold)
        triggered_by_ip[ip] = get_triggered_rules(results)

    # Anomaly
    anomaly_results = train_and_score(events)

    # Chain building
    chains = build_attack_chains(
        events,
        triggered_by_ip,
        anomaly_results,
        window_minutes=settings.session_window_minutes,
    )

    # Risk scoring
    risk_scores = score_all_chains(chains)

    # Summaries
    service = SummaryService()
    summaries = service.summarise_all(chains, risk_scores)

    # Playbooks
    playbook_recs: List[PlaybookRecommendation] = []
    for chain in chains:
        for match in match_playbooks(chain):
            playbook_recs.append(PlaybookRecommendation(
                chain_id=chain.chain_id,
                playbook_name=match.playbook_name,
                match_reason=match.match_reason,
                content=match.content,
            ))

    duration = time.perf_counter() - t0

    return AnalysisResponse(
        events=[
            NormalizedEventResponse(
                event_id=e.event_id,
                timestamp=e.timestamp,
                source_ip=e.source_ip,
                username=e.username,
                event_type=e.event_type,
                command=e.command,
                status=e.status,
                severity_hint=e.severity_hint,
                raw_message=e.raw_message,
            )
            for e in events
        ],
        attack_chains=[
            AttackChainResponse(
                chain_id=c.chain_id,
                source_ip=c.source_ip,
                start_time=c.start_time,
                end_time=c.end_time,
                duration_minutes=c.duration_minutes,
                stages=c.stages,
                stage_timeline=[
                    StageTimelineEntry(
                        stage=st.stage,
                        timestamp=st.timestamp,
                        event_summary=st.event_summary,
                    )
                    for st in c.stage_timeline
                ],
                detection_rules_triggered=c.detection_rules_triggered,
                anomaly_score=c.anomaly_score,
                is_anomalous=c.is_anomalous,
                event_count=len(c.events),
            )
            for c in chains
        ],
        risk_scores={
            cid: RiskScoreResponse(**rs.model_dump())
            for cid, rs in risk_scores.items()
        },
        summaries={
            cid: AnalystSummaryResponse(**s.model_dump())
            for cid, s in summaries.items()
        },
        playbook_recommendations=playbook_recs,
        analysis_duration_seconds=round(duration, 3),
    )
