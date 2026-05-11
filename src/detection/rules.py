"""Rule-based detection engine — six named detection rules."""

import logging
from collections import defaultdict
from datetime import timedelta
from typing import List, Optional

from pydantic import BaseModel

from src.parsing.log_parser import NormalizedEvent

logger = logging.getLogger(__name__)

PRIVILEGED_USERNAMES = {"root", "admin", "administrator", "sa", "oracle", "ubuntu", "pi"}
SUSPICIOUS_COMMAND_PATTERNS = [
    "wget", "curl", "nc ", "nc -e", "netcat", "bash -i",
    "/dev/tcp", "chmod +x", "base64 -d", "python -c", "perl -e",
]
RECON_COMMANDS = {"id", "uname", "whoami", "ls /etc", "cat /etc/passwd", "w ", "who "}


class DetectionResult(BaseModel):
    """Result from a single rule evaluation."""

    rule_name: str
    triggered: bool
    severity: str  # Low / Medium / High / Critical
    description: str
    evidence: List[str]
    affected_events: int


def _filter_by_ip(events: List[NormalizedEvent], source_ip: str) -> List[NormalizedEvent]:
    return [e for e in events if e.source_ip == source_ip]


def rule_brute_force(
    events: List[NormalizedEvent],
    source_ip: str,
    threshold: int = 5,
    window_minutes: int = 5,
) -> DetectionResult:
    """RULE_BRUTE_FORCE: 5+ failed logins from same IP in a 5-min sliding window."""
    ip_events = _filter_by_ip(events, source_ip)
    failed = [e for e in ip_events if e.event_type == "brute_force_attempt"]
    failed.sort(key=lambda e: e.timestamp)

    max_in_window = 0
    for i, ev in enumerate(failed):
        window_end = ev.timestamp + timedelta(minutes=window_minutes)
        count = sum(1 for e in failed[i:] if e.timestamp <= window_end)
        max_in_window = max(max_in_window, count)

    triggered = max_in_window >= threshold
    return DetectionResult(
        rule_name="RULE_BRUTE_FORCE",
        triggered=triggered,
        severity="High",
        description=(
            f"{max_in_window} failed login attempts within {window_minutes} minutes "
            f"from {source_ip} (threshold={threshold})"
        ),
        evidence=[f"{max_in_window} failed logins in sliding window"] if triggered else [],
        affected_events=len(failed),
    )


def rule_privileged_user_target(
    events: List[NormalizedEvent],
    source_ip: str,
) -> DetectionResult:
    """RULE_PRIVILEGED_USER_TARGET: login attempts targeting privileged usernames."""
    ip_events = _filter_by_ip(events, source_ip)
    targeted = {
        e.username
        for e in ip_events
        if e.username and e.username.lower() in PRIVILEGED_USERNAMES
    }
    triggered = len(targeted) > 0
    return DetectionResult(
        rule_name="RULE_PRIVILEGED_USER_TARGET",
        triggered=triggered,
        severity="Medium",
        description=f"Login attempts targeting privileged accounts: {', '.join(sorted(targeted))}",
        evidence=[f"Targeted: {u}" for u in sorted(targeted)],
        affected_events=sum(
            1 for e in ip_events if e.username and e.username.lower() in PRIVILEGED_USERNAMES
        ),
    )


def rule_suspicious_command(
    events: List[NormalizedEvent],
    source_ip: str,
) -> DetectionResult:
    """RULE_SUSPICIOUS_COMMAND: dangerous command patterns detected."""
    ip_events = _filter_by_ip(events, source_ip)
    hits: List[str] = []
    for e in ip_events:
        cmd = (e.command or "").lower()
        raw = e.raw_message.lower()
        combined = f"{cmd} {raw}"
        for pattern in SUSPICIOUS_COMMAND_PATTERNS:
            if pattern in combined:
                hits.append(f"'{e.command or e.raw_message[:60]}' matches '{pattern}'")
                break

    triggered = len(hits) > 0
    return DetectionResult(
        rule_name="RULE_SUSPICIOUS_COMMAND",
        triggered=triggered,
        severity="High",
        description=f"{len(hits)} suspicious command(s) detected from {source_ip}",
        evidence=hits[:10],
        affected_events=len(hits),
    )


def rule_payload_download(
    events: List[NormalizedEvent],
    source_ip: str,
) -> DetectionResult:
    """RULE_PAYLOAD_DOWNLOAD: wget/curl targeting non-standard domain or dangerous extension."""
    ip_events = _filter_by_ip(events, source_ip)
    hits: List[str] = []
    for e in ip_events:
        combined = f"{e.command or ''} {e.raw_message}".lower()
        is_download = any(t in combined for t in ("wget ", "curl "))
        has_ext = any(ext in combined for ext in (".sh", ".exe", ".py", ".elf", ".bin"))
        has_fake_domain = any(d in combined for d in (".test", "evil-", "malware-"))
        if is_download and (has_ext or has_fake_domain):
            hits.append(e.command or e.raw_message[:80])

    triggered = len(hits) > 0
    return DetectionResult(
        rule_name="RULE_PAYLOAD_DOWNLOAD",
        triggered=triggered,
        severity="Critical",
        description=f"{len(hits)} payload download(s) detected from {source_ip}",
        evidence=hits[:5],
        affected_events=len(hits),
    )


def rule_recon_behavior(
    events: List[NormalizedEvent],
    source_ip: str,
    target_threshold: int = 10,
    window_minutes: int = 10,
) -> DetectionResult:
    """RULE_RECON_BEHAVIOR: port-scan-like targeting or post-login recon commands."""
    ip_events = _filter_by_ip(events, source_ip)
    ip_events_sorted = sorted(ip_events, key=lambda e: e.timestamp)

    # Check distinct target IPs in a time window (via metadata)
    targets_in_window: int = 0
    if ip_events_sorted:
        for i, ev in enumerate(ip_events_sorted):
            window_end = ev.timestamp + timedelta(minutes=window_minutes)
            in_window = [e for e in ip_events_sorted[i:] if e.timestamp <= window_end]
            unique_targets = {
                e.metadata.get("dst_ip") or e.metadata.get("target_ip")
                for e in in_window
                if e.metadata.get("dst_ip") or e.metadata.get("target_ip")
            }
            targets_in_window = max(targets_in_window, len(unique_targets))

    # Check recon commands after a successful login
    post_login_recon: List[str] = []
    has_success = any(e.event_type == "ssh_login_success" for e in ip_events)
    if has_success:
        for e in ip_events:
            cmd = (e.command or "").lower().strip()
            raw = e.raw_message.lower()
            if any(rc in cmd or rc in raw for rc in RECON_COMMANDS):
                post_login_recon.append(e.command or cmd)

    triggered = targets_in_window >= target_threshold or len(post_login_recon) >= 2
    evidence: List[str] = []
    if targets_in_window >= target_threshold:
        evidence.append(f"Connections to {targets_in_window} distinct targets in {window_minutes} min")
    if post_login_recon:
        evidence += [f"Recon command: {c}" for c in post_login_recon[:5]]

    return DetectionResult(
        rule_name="RULE_RECON_BEHAVIOR",
        triggered=triggered,
        severity="Medium",
        description=f"Reconnaissance behavior from {source_ip} "
                    f"(scan targets: {targets_in_window}, recon cmds: {len(post_login_recon)})",
        evidence=evidence,
        affected_events=len(ip_events),
    )


def rule_possible_compromise(
    events: List[NormalizedEvent],
    source_ip: str,
) -> DetectionResult:
    """RULE_POSSIBLE_COMPROMISE: successful login after failures + suspicious command = full chain."""
    ip_events = _filter_by_ip(events, source_ip)
    has_failures = any(e.event_type == "brute_force_attempt" for e in ip_events)
    has_success = any(e.event_type == "ssh_login_success" for e in ip_events)
    has_suspicious = any(
        any(p in (e.command or "").lower() or p in e.raw_message.lower()
            for p in SUSPICIOUS_COMMAND_PATTERNS)
        for e in ip_events
    )

    triggered = has_failures and has_success and has_suspicious
    evidence: List[str] = []
    if has_failures:
        fail_count = sum(1 for e in ip_events if e.event_type == "brute_force_attempt")
        evidence.append(f"{fail_count} failed login attempts")
    if has_success:
        evidence.append("Successful authentication achieved")
    if has_suspicious:
        evidence.append("Suspicious post-login commands executed")

    return DetectionResult(
        rule_name="RULE_POSSIBLE_COMPROMISE",
        triggered=triggered,
        severity="Critical",
        description=(
            f"Full attack sequence confirmed from {source_ip}: "
            "brute force → successful login → command execution"
        ),
        evidence=evidence,
        affected_events=len(ip_events),
    )


def run_all_rules(
    events: List[NormalizedEvent],
    source_ip: str,
    brute_force_threshold: int = 5,
) -> List[DetectionResult]:
    """Run all six rules against events for a given source IP."""
    return [
        rule_brute_force(events, source_ip, threshold=brute_force_threshold),
        rule_privileged_user_target(events, source_ip),
        rule_suspicious_command(events, source_ip),
        rule_payload_download(events, source_ip),
        rule_recon_behavior(events, source_ip),
        rule_possible_compromise(events, source_ip),
    ]


def get_triggered_rules(results: List[DetectionResult]) -> List[str]:
    """Return names of triggered rules."""
    return [r.rule_name for r in results if r.triggered]


def get_all_source_ips(events: List[NormalizedEvent]) -> List[str]:
    """Unique source IPs in the event list."""
    seen = set()
    ips = []
    for e in events:
        if e.source_ip not in seen:
            seen.add(e.source_ip)
            ips.append(e.source_ip)
    return ips
