"""
Core module: correlate events into attack chains with MITRE-inspired stage mapping.

This is the narrative spine of the system — it turns a flat list of events
into a structured story with a timeline, stages, and attack context.
"""

import logging
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from pydantic import BaseModel

from src.parsing.log_parser import NormalizedEvent

logger = logging.getLogger(__name__)

# Stage ordering mirrors a real attack lifecycle
STAGE_ORDER = [
    "Reconnaissance",
    "Credential Access",
    "Initial Access",
    "Execution",
    "Payload Download",
    "C2 Communication",
    "Possible Compromise",
]

RECON_COMMANDS = {"id", "uname", "whoami", "ls", "w ", "who ", "cat /etc"}
RECON_TYPES = {"network_scan", "brute_force_attempt"}


class StageEvent(BaseModel):
    """A single entry in the stage timeline."""

    stage: str
    timestamp: datetime
    event_summary: str
    source_event_id: str


class AttackChain(BaseModel):
    """A correlated group of events forming one attack session."""

    chain_id: str
    source_ip: str
    start_time: datetime
    end_time: datetime
    duration_minutes: float
    events: List[NormalizedEvent]
    stages: List[str]               # ordered, deduplicated
    stage_timeline: List[StageEvent]
    detection_rules_triggered: List[str]
    anomaly_score: Optional[float]
    is_anomalous: bool


def _infer_stage(event: NormalizedEvent) -> Optional[str]:
    """Map a single event to its MITRE-inspired stage."""
    etype = event.event_type
    cmd = (event.command or "").lower().strip()
    raw = event.raw_message.lower()

    if etype == "brute_force_attempt":
        return "Credential Access"
    if etype == "ssh_login_success":
        return "Initial Access"
    if etype == "payload_download":
        return "Payload Download"
    if etype == "c2_connection":
        return "C2 Communication"
    if etype == "network_scan":
        return "Reconnaissance"
    if etype == "command_exec":
        if any(rc in cmd or rc in raw for rc in RECON_COMMANDS):
            return "Reconnaissance"
        return "Execution"
    return None


def _event_summary(event: NormalizedEvent) -> str:
    """Human-readable one-line summary for stage timeline."""
    if event.command:
        return f"{event.event_type}: `{event.command[:80]}`"
    return event.raw_message[:100]


def _split_into_sessions(
    events: List[NormalizedEvent],
    window_minutes: int,
) -> List[List[NormalizedEvent]]:
    """Split sorted events into sessions when gap > window_minutes."""
    if not events:
        return []
    sessions: List[List[NormalizedEvent]] = [[events[0]]]
    for ev in events[1:]:
        gap = (ev.timestamp - sessions[-1][-1].timestamp).total_seconds() / 60
        if gap > window_minutes:
            sessions.append([ev])
        else:
            sessions[-1].append(ev)
    return sessions


def _is_full_compromise(events: List[NormalizedEvent]) -> bool:
    """True when the chain contains: failures + success + suspicious cmd."""
    has_fail = any(e.event_type == "brute_force_attempt" for e in events)
    has_success = any(e.event_type == "ssh_login_success" for e in events)
    suspicious_keywords = ["wget", "curl", "nc ", "nc -e", "netcat", "bash -i",
                           "chmod +x", "base64 -d", "python -c", ".sh", ".elf"]
    has_suspicious = any(
        any(kw in (e.command or "").lower() or kw in e.raw_message.lower()
            for kw in suspicious_keywords)
        for e in events
    )
    return has_fail and has_success and has_suspicious


def _build_chain(
    source_ip: str,
    session_events: List[NormalizedEvent],
    triggered_rules: List[str],
    anomaly_score: Optional[float],
    is_anomalous: bool,
) -> AttackChain:
    """Build an AttackChain from a single session's events."""
    sorted_events = sorted(session_events, key=lambda e: e.timestamp)
    start = sorted_events[0].timestamp
    end = sorted_events[-1].timestamp
    duration = max((end - start).total_seconds() / 60, 0.0)

    # Build stage timeline
    timeline: List[StageEvent] = []
    stages_seen: set = set()

    for ev in sorted_events:
        stage = _infer_stage(ev)
        if stage:
            timeline.append(StageEvent(
                stage=stage,
                timestamp=ev.timestamp,
                event_summary=_event_summary(ev),
                source_event_id=ev.event_id,
            ))
            stages_seen.add(stage)

    # Add Possible Compromise as a synthetic terminal stage if applicable
    if _is_full_compromise(sorted_events):
        stages_seen.add("Possible Compromise")
        # Use end timestamp
        timeline.append(StageEvent(
            stage="Possible Compromise",
            timestamp=end,
            event_summary="Full attack sequence confirmed: access + execution + C2",
            source_event_id="synthetic",
        ))

    # Order stages by MITRE lifecycle
    ordered_stages = [s for s in STAGE_ORDER if s in stages_seen]

    return AttackChain(
        chain_id=str(uuid.uuid4()),
        source_ip=source_ip,
        start_time=start,
        end_time=end,
        duration_minutes=round(duration, 2),
        events=sorted_events,
        stages=ordered_stages,
        stage_timeline=sorted(timeline, key=lambda t: t.timestamp),
        detection_rules_triggered=triggered_rules,
        anomaly_score=anomaly_score,
        is_anomalous=is_anomalous,
    )


def build_attack_chains(
    events: List[NormalizedEvent],
    triggered_rules_by_ip: Dict[str, List[str]],
    anomaly_results: Optional[Dict[str, Any]] = None,
    window_minutes: int = 30,
) -> List[AttackChain]:
    """
    Main entry point.
    Groups events by source_ip, splits into sessions, infers stages,
    and returns one AttackChain per session.
    """
    # Group by source_ip
    by_ip: Dict[str, List[NormalizedEvent]] = {}
    for ev in events:
        by_ip.setdefault(ev.source_ip, []).append(ev)

    chains: List[AttackChain] = []

    for source_ip, ip_events in by_ip.items():
        sorted_events = sorted(ip_events, key=lambda e: e.timestamp)
        sessions = _split_into_sessions(sorted_events, window_minutes)
        rules = triggered_rules_by_ip.get(source_ip, [])
        anomaly_result = anomaly_results.get(source_ip) if anomaly_results else None
        anomaly_score = anomaly_result.anomaly_score if anomaly_result else None
        is_anomalous = anomaly_result.is_anomaly if anomaly_result else False

        for session in sessions:
            chain = _build_chain(
                source_ip=source_ip,
                session_events=session,
                triggered_rules=rules,
                anomaly_score=anomaly_score,
                is_anomalous=is_anomalous,
            )
            chains.append(chain)
            logger.info(
                "Chain %s | IP=%s | stages=%s | events=%d | duration=%.1f min",
                chain.chain_id[:8],
                source_ip,
                chain.stages,
                len(chain.events),
                chain.duration_minutes,
            )

    chains.sort(key=lambda c: len(c.stages), reverse=True)
    return chains
