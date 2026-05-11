"""
Structured prompt / summary templates.

Each function takes a context dict and returns a formatted string section.
The mock provider calls these; a real LLM provider would use them as system prompts.
"""

from typing import Any, Dict, List


def executive_summary_template(ctx: Dict[str, Any]) -> str:
    ip = ctx["source_ip"]
    start = ctx["start_time"]
    end = ctx["end_time"]
    duration = ctx["duration_minutes"]
    severity = ctx["severity"]
    score = ctx["score"]
    stages = ctx["stages"]
    fail_count = ctx["failed_login_count"]
    has_payload = ctx["has_payload"]
    has_c2 = ctx["has_c2"]

    if ctx["low_confidence"]:
        return (
            f"Source IP {ip} generated {ctx['total_events']} security events between "
            f"{start} and {end}. Evidence is limited. Further investigation required."
        )

    payload_line = " A malicious payload was downloaded and executed." if has_payload else ""
    c2_line = " Outbound command-and-control communication was observed." if has_c2 else ""

    return (
        f"Between {start} and {end} (duration: {duration:.1f} minutes), source IP {ip} "
        f"conducted a multi-stage attack achieving a risk score of {score:.1f}/10 "
        f"({severity} severity). The attack progressed through {len(stages)} stages: "
        f"{', '.join(stages)}.{payload_line}{c2_line} "
        f"This incident warrants immediate investigation and containment."
    )


def technical_timeline_template(ctx: Dict[str, Any]) -> str:
    lines: List[str] = [f"Attack timeline for {ctx['source_ip']}:"]
    for entry in ctx["stage_timeline"]:
        ts = entry["timestamp"].strftime("%H:%M:%S") if hasattr(entry["timestamp"], "strftime") else str(entry["timestamp"])
        lines.append(f"  [{ts}] {entry['stage']}: {entry['event_summary']}")

    fail_count = ctx["failed_login_count"]
    if fail_count > 0:
        lines.append(
            f"\n  Total failed login attempts: {fail_count} "
            f"(targeting: {', '.join(ctx['targeted_users'])})"
        )
    if ctx["has_success"]:
        lines.append(f"  Successful authentication: user '{ctx['success_user']}' at {ctx['success_time']}")
    return "\n".join(lines)


def attacker_intent_template(ctx: Dict[str, Any]) -> str:
    stages = set(ctx["stages"])
    ip = ctx["source_ip"]

    if "Possible Compromise" in stages:
        return (
            f"The activity from {ip} demonstrates a complete intrusion sequence consistent "
            f"with targeted system compromise. The attacker successfully authenticated after "
            f"automated brute-force, then executed reconnaissance and payload deployment, "
            f"followed by establishing an outbound C2 channel — indicative of a persistent "
            f"access objective, possibly data exfiltration or lateral movement staging."
        )
    if "Payload Download" in stages:
        return (
            f"The attacker from {ip} appears to be attempting to establish a persistent "
            f"foothold. Payload download activity suggests preparation for malware execution "
            f"or backdoor installation."
        )
    if "Credential Access" in stages and len(stages) <= 2:
        return (
            f"Activity from {ip} is consistent with automated credential stuffing or "
            f"brute-force scanning, likely targeting weak or default passwords. "
            f"No successful access was confirmed at this time."
        )
    if "Reconnaissance" in stages:
        return (
            f"The source {ip} appears to be conducting network reconnaissance — "
            f"mapping accessible hosts and services prior to targeted exploitation."
        )
    return (
        f"Intent unclear from available evidence. Source {ip} generated anomalous activity "
        f"that warrants further analysis."
    )


def severity_explanation_template(ctx: Dict[str, Any]) -> str:
    score = ctx["score"]
    severity = ctx["severity"]
    breakdown = ctx["factor_breakdown"]

    top_factors = sorted(breakdown.items(), key=lambda x: x[1], reverse=True)[:3]
    factor_lines = ", ".join(
        f"{name.replace('_', ' ')} ({val:.2f})" for name, val in top_factors
    )
    return (
        f"Risk score: {score:.1f}/10 — {severity}. "
        f"Top contributing factors: {factor_lines}. "
        f"Thresholds: Low <3.0, Medium 3.0–5.9, High 6.0–7.9, Critical ≥8.0."
    )


def recommended_actions_template(ctx: Dict[str, Any]) -> List[str]:
    stages = set(ctx["stages"])
    ip = ctx["source_ip"]
    actions: List[str] = []

    if "Possible Compromise" in stages or ctx["severity"] == "Critical":
        actions += [
            f"IMMEDIATE: Isolate and block source IP {ip} at perimeter firewall",
            "IMMEDIATE: Revoke all active sessions from affected host",
            "Capture memory image of compromised host before remediation",
            f"Search all logs for lateral movement from {ip} to internal targets",
        ]
    if ctx["has_payload"]:
        actions += [
            "Quarantine the downloaded payload for static and dynamic analysis",
            "Scan all hosts for presence of downloaded file hash",
        ]
    if ctx["has_c2"]:
        actions += [
            f"Block outbound traffic to {ctx.get('c2_domain', 'flagged domain')} at DNS and firewall",
            "Monitor for beaconing patterns (regular interval outbound connections)",
        ]
    if "Credential Access" in stages:
        actions += [
            "Force password reset for all targeted accounts",
            "Enable account lockout policy (≥5 failures → 15-min lockout)",
        ]
    actions += [
        "Create incident ticket and notify SOC team",
        "Preserve all relevant log evidence for forensic chain of custody",
    ]
    return actions


def analyst_notes_template(ctx: Dict[str, Any]) -> str:
    is_anomalous = ctx["is_anomalous"]
    anomaly_score = ctx.get("anomaly_score")
    rules = ctx["triggered_rules"]
    low_conf = ctx["low_confidence"]

    notes: List[str] = []
    if is_anomalous and anomaly_score is not None:
        notes.append(
            f"ML anomaly detection flagged this session (IsolationForest score: {anomaly_score:.3f}). "
            f"This session's behaviour profile deviates significantly from the baseline."
        )
    if rules:
        notes.append(f"Triggered detection rules: {', '.join(rules)}.")
    if low_conf:
        notes.append("Confidence is Low — fewer than 2 attack stages confirmed.")
    notes.append(
        "All response actions shown are simulated. Do not apply to production systems "
        "without proper change management approval."
    )
    return " ".join(notes)


def confidence_level(ctx: Dict[str, Any]) -> str:
    stage_count = len(ctx["stages"])
    score = ctx["score"]
    if stage_count >= 4 and score >= 7:
        return "High"
    if stage_count >= 2 and score >= 4:
        return "Medium"
    return "Low"
