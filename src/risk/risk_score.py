"""Weighted risk scoring engine for attack chains."""

import logging
from typing import Dict, List

from pydantic import BaseModel

from src.correlation.attack_chain_builder import AttackChain
from src.config import RISK_LOW_MAX, RISK_MEDIUM_MAX, RISK_HIGH_MAX

logger = logging.getLogger(__name__)

# Weight table — must sum to 1.0
WEIGHTS = {
    "failed_login_count":        0.15,
    "privileged_user_targeted":  0.10,
    "suspicious_command_count":  0.20,
    "payload_download":          0.20,
    "c2_connection":             0.15,
    "chain_length":              0.10,
    "stage_count":               0.10,
}

# Normalization caps
CAPS = {
    "failed_login_count":       20,
    "suspicious_command_count":  5,
    "chain_length":             30,
    "stage_count":               7,
}

SUSPICIOUS_PATTERNS = [
    "wget", "curl", "nc ", "nc -e", "netcat", "bash -i",
    "/dev/tcp", "chmod +x", "base64 -d", "python -c", "perl -e",
]
PAYLOAD_EXTENSIONS = [".sh", ".exe", ".py", ".elf", ".bin"]
C2_PATTERNS = ["nc -e", "nc ", "netcat", "/dev/tcp", "bash -i", "reverse", "4444"]
PRIVILEGED_USERS = {"root", "admin", "administrator", "sa", "oracle", "ubuntu", "pi"}


class RiskScore(BaseModel):
    """Full risk assessment result for one attack chain."""

    score: float              # 0.0 – 10.0
    severity: str             # Low / Medium / High / Critical
    reasons: List[str]
    factor_breakdown: Dict[str, float]   # {factor_name: contribution_to_score}


def _severity_label(score: float) -> str:
    if score < RISK_LOW_MAX:
        return "Low"
    if score < RISK_MEDIUM_MAX:
        return "Medium"
    if score < RISK_HIGH_MAX:
        return "High"
    return "Critical"


def _normalise(value: float, cap: float) -> float:
    return min(value / cap, 1.0)


def score_chain(chain: AttackChain) -> RiskScore:
    """Calculate the weighted risk score for an attack chain."""
    events = chain.events
    reasons: List[str] = []
    factors: Dict[str, float] = {}

    # 1. Failed login count
    failed_count = sum(1 for e in events if e.event_type == "brute_force_attempt")
    f_failed = _normalise(float(failed_count), CAPS["failed_login_count"])
    factors["failed_login_count"] = round(f_failed * WEIGHTS["failed_login_count"] * 10, 3)
    if failed_count > 0:
        reasons.append(f"{failed_count} failed login attempts (cap={CAPS['failed_login_count']})")

    # 2. Privileged user targeted
    targeted_privileged = any(
        e.username and e.username.lower() in PRIVILEGED_USERS
        for e in events
    )
    f_priv = 1.0 if targeted_privileged else 0.0
    factors["privileged_user_targeted"] = round(f_priv * WEIGHTS["privileged_user_targeted"] * 10, 3)
    if targeted_privileged:
        users = {e.username for e in events if e.username and e.username.lower() in PRIVILEGED_USERS}
        reasons.append(f"Privileged accounts targeted: {', '.join(sorted(users))}")

    # 3. Suspicious command count
    susp_count = sum(
        1 for e in events
        if any(p in (e.command or "").lower() or p in e.raw_message.lower()
               for p in SUSPICIOUS_PATTERNS)
    )
    f_susp = _normalise(float(susp_count), CAPS["suspicious_command_count"])
    factors["suspicious_command_count"] = round(f_susp * WEIGHTS["suspicious_command_count"] * 10, 3)
    if susp_count > 0:
        reasons.append(f"{susp_count} suspicious command(s) detected")

    # 4. Payload download
    has_payload = any(
        (any(t in (e.command or "").lower() for t in ("wget ", "curl ")) and
         any(ext in (e.command or "").lower() or ext in e.raw_message.lower()
             for ext in PAYLOAD_EXTENSIONS))
        for e in events
    ) or any(e.event_type == "payload_download" for e in events)
    f_payload = 1.0 if has_payload else 0.0
    factors["payload_download"] = round(f_payload * WEIGHTS["payload_download"] * 10, 3)
    if has_payload:
        reasons.append("Payload download detected (high-risk file extension or domain)")

    # 5. C2 communication
    has_c2 = any(
        e.event_type == "c2_connection" or
        any(p in (e.command or "").lower() or p in e.raw_message.lower() for p in C2_PATTERNS)
        for e in events
    )
    f_c2 = 1.0 if has_c2 else 0.0
    factors["c2_connection"] = round(f_c2 * WEIGHTS["c2_connection"] * 10, 3)
    if has_c2:
        reasons.append("C2 communication attempt detected")

    # 6. Chain length
    chain_len = len(events)
    f_chain = _normalise(float(chain_len), CAPS["chain_length"])
    factors["chain_length"] = round(f_chain * WEIGHTS["chain_length"] * 10, 3)
    reasons.append(f"Chain contains {chain_len} events")

    # 7. Stage count
    stage_cnt = len(chain.stages)
    f_stages = _normalise(float(stage_cnt), CAPS["stage_count"])
    factors["stage_count"] = round(f_stages * WEIGHTS["stage_count"] * 10, 3)
    if stage_cnt > 0:
        reasons.append(f"{stage_cnt} distinct attack stage(s): {', '.join(chain.stages)}")

    raw_score = sum(factors.values())
    score = round(min(raw_score, 10.0), 2)
    severity = _severity_label(score)

    logger.info(
        "Risk score for %s: %.2f (%s) | factors=%s",
        chain.source_ip, score, severity, factors,
    )

    return RiskScore(
        score=score,
        severity=severity,
        reasons=reasons,
        factor_breakdown=factors,
    )


def score_all_chains(chains: List[AttackChain]) -> Dict[str, RiskScore]:
    """Score every chain and return a mapping chain_id → RiskScore."""
    return {chain.chain_id: score_chain(chain) for chain in chains}
