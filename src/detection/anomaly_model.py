"""IsolationForest anomaly detector — scores sessions by behaviour features."""

import logging
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from pydantic import BaseModel
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from src.parsing.log_parser import NormalizedEvent

logger = logging.getLogger(__name__)

SUSPICIOUS_KEYWORDS = [
    "wget", "curl", "nc ", "nc -e", "netcat", "bash -i",
    "/dev/tcp", "chmod +x", "base64 -d", "python -c", "perl -e",
    "payload", "evil-c2", "malware-host", ".sh", ".elf", ".exe",
]


class SessionFeatures(BaseModel):
    """Numeric features extracted per source IP session."""

    source_ip: str
    events_per_minute: float
    unique_commands: int
    failed_ratio: float
    payload_keywords_count: int
    unique_targets: int
    total_events: int


class AnomalyResult(BaseModel):
    """Anomaly detection result for one source IP."""

    source_ip: str
    anomaly_score: float   # higher = more anomalous (0–1 scale)
    is_anomaly: bool
    features: SessionFeatures


def _extract_features(
    events: List[NormalizedEvent],
    source_ip: str,
) -> Optional[SessionFeatures]:
    """Extract numeric behavioural features for one source IP."""
    ip_events = [e for e in events if e.source_ip == source_ip]
    if not ip_events:
        return None

    sorted_events = sorted(ip_events, key=lambda e: e.timestamp)
    duration_minutes = max(
        (sorted_events[-1].timestamp - sorted_events[0].timestamp).total_seconds() / 60,
        0.1,
    )

    total = len(ip_events)
    failed = sum(1 for e in ip_events if e.event_type == "brute_force_attempt")
    commands = [e.command for e in ip_events if e.command]
    unique_cmds = len(set(commands))

    payload_kw = sum(
        1 for e in ip_events
        for kw in SUSPICIOUS_KEYWORDS
        if kw in (e.command or "").lower() or kw in e.raw_message.lower()
    )

    # Unique target IPs referenced in metadata
    targets = {
        e.metadata.get("dst_ip") or e.metadata.get("target_ip")
        for e in ip_events
        if e.metadata.get("dst_ip") or e.metadata.get("target_ip")
    }
    unique_targets = len([t for t in targets if t])

    return SessionFeatures(
        source_ip=source_ip,
        events_per_minute=total / duration_minutes,
        unique_commands=unique_cmds,
        failed_ratio=failed / max(total, 1),
        payload_keywords_count=payload_kw,
        unique_targets=unique_targets,
        total_events=total,
    )


def _features_to_vector(sf: SessionFeatures) -> List[float]:
    return [
        sf.events_per_minute,
        float(sf.unique_commands),
        sf.failed_ratio,
        float(sf.payload_keywords_count),
        float(sf.unique_targets),
        float(sf.total_events),
    ]


def train_and_score(
    events: List[NormalizedEvent],
    contamination: float = 0.1,
    random_state: int = 42,
) -> Dict[str, AnomalyResult]:
    """
    Train IsolationForest on all sessions and return anomaly results per IP.

    contamination: expected fraction of anomalies in data (0.1 = 10%).
    """
    source_ips = list({e.source_ip for e in events})
    feature_list: List[SessionFeatures] = []

    for ip in source_ips:
        sf = _extract_features(events, ip)
        if sf:
            feature_list.append(sf)

    if len(feature_list) < 2:
        logger.warning("Too few sessions for anomaly training (%d)", len(feature_list))
        return {
            sf.source_ip: AnomalyResult(
                source_ip=sf.source_ip,
                anomaly_score=0.0,
                is_anomaly=False,
                features=sf,
            )
            for sf in feature_list
        }

    X = np.array([_features_to_vector(sf) for sf in feature_list])
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    clf = IsolationForest(contamination=contamination, random_state=random_state)
    clf.fit(X_scaled)

    # decision_function: negative = anomalous, positive = normal
    raw_scores = clf.decision_function(X_scaled)
    predictions = clf.predict(X_scaled)  # -1 = anomaly, 1 = normal

    # Normalise scores to 0–1 (1 = most anomalous)
    min_s, max_s = raw_scores.min(), raw_scores.max()
    if max_s > min_s:
        normalised = 1.0 - (raw_scores - min_s) / (max_s - min_s)
    else:
        normalised = np.zeros_like(raw_scores)

    results: Dict[str, AnomalyResult] = {}
    for sf, norm_score, pred in zip(feature_list, normalised, predictions):
        results[sf.source_ip] = AnomalyResult(
            source_ip=sf.source_ip,
            anomaly_score=round(float(norm_score), 4),
            is_anomaly=pred == -1,
            features=sf,
        )

    anomaly_count = sum(1 for r in results.values() if r.is_anomaly)
    logger.info(
        "Anomaly detection complete: %d/%d sessions flagged",
        anomaly_count,
        len(results),
    )
    return results
