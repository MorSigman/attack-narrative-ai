"""Normalize raw Cowrie JSONL and CSV records into NormalizedEvent objects."""

import logging
import sys
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, field_validator

logger = logging.getLogger(__name__)

# Keywords that elevate severity_hint
HIGH_SEVERITY_KEYWORDS = {
    "wget", "curl", "nc ", "netcat", "bash -i", "/dev/tcp",
    "chmod +x", "base64 -d", "python -c", "perl -e",
    ".sh", ".exe", ".elf", ".py", "payload", "evil-c2", "malware-host",
    "reverse shell", "4444", "nc -e",
}
MEDIUM_SEVERITY_KEYWORDS = {
    "id", "uname", "whoami", "cat /etc", "ls /etc", "passwd",
    "sudo", "su -", "pty.spawn", "failed", "failure",
}


def _infer_severity(text: str) -> str:
    lower = text.lower()
    if any(k in lower for k in HIGH_SEVERITY_KEYWORDS):
        return "high"
    if any(k in lower for k in MEDIUM_SEVERITY_KEYWORDS):
        return "medium"
    return "low"


def _infer_event_type(raw: Dict[str, Any]) -> str:
    """Map raw event fields to a normalised event_type string."""
    eventid = str(raw.get("eventid", "")).lower()
    etype = str(raw.get("event_type", "")).lower()

    if "login.failed" in eventid or "failure" in etype or raw.get("status") == "failure":
        return "brute_force_attempt"
    if "login.success" in eventid or "success" in etype and "ssh_login" in etype:
        return "ssh_login_success"
    if "command.input" in eventid or "command_exec" in etype:
        cmd = str(raw.get("input", raw.get("command", ""))).lower()
        if any(k in cmd for k in ["wget", "curl", ".sh", ".exe", ".elf", ".py"]):
            return "payload_download"
        if any(k in cmd for k in ["nc ", "nc -e", "netcat", "/dev/tcp", "bash -i"]):
            return "c2_connection"
        return "command_exec"
    if "payload_download" in etype:
        return "payload_download"
    if "c2_connection" in etype:
        return "c2_connection"
    if "network_scan" in etype or "direct-tcpip" in eventid:
        return "network_scan"
    if "ssh_login" in etype:
        status = str(raw.get("status", "")).lower()
        return "ssh_login_success" if status == "success" else "brute_force_attempt"
    return "unknown"


def _extract_command(raw: Dict[str, Any]) -> Optional[str]:
    return raw.get("input") or raw.get("command") or None


def _parse_timestamp(raw: Dict[str, Any]) -> datetime:
    for key in ("timestamp", "time", "ts"):
        val = raw.get(key)
        if not val:
            continue
        val = str(val).strip()
        for fmt in (
            "%Y-%m-%dT%H:%M:%S.%fZ",
            "%Y-%m-%dT%H:%M:%SZ",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
        ):
            try:
                return datetime.strptime(val, fmt)
            except ValueError:
                continue
    return datetime.utcnow()


class NormalizedEvent(BaseModel):
    """Unified representation of any security log event."""

    event_id: str
    timestamp: datetime
    source_ip: str
    username: Optional[str]
    event_type: str
    command: Optional[str]
    status: str
    severity_hint: str
    raw_message: str
    metadata: Dict[str, Any]

    @field_validator("severity_hint")
    @classmethod
    def validate_severity(cls, v: str) -> str:
        if v not in ("low", "medium", "high", "critical"):
            return "low"
        return v


def parse_cowrie_record(raw: Dict[str, Any]) -> Optional[NormalizedEvent]:
    """Parse a single Cowrie JSONL record."""
    try:
        src_ip = raw.get("src_ip", "0.0.0.0")
        username = raw.get("username")
        status_raw = raw.get("eventid", "")
        status = "success" if "success" in status_raw else "failure" if "failed" in status_raw else "unknown"

        cmd = _extract_command(raw)
        raw_msg = raw.get("message", json_safe_str(raw))
        etype = _infer_event_type(raw)

        combined = f"{raw_msg} {cmd or ''}"
        severity = _infer_severity(combined)

        return NormalizedEvent(
            event_id=str(uuid.uuid4()),
            timestamp=_parse_timestamp(raw),
            source_ip=src_ip,
            username=username,
            event_type=etype,
            command=cmd,
            status=status,
            severity_hint=severity,
            raw_message=raw_msg,
            metadata={k: v for k, v in raw.items()
                      if k not in ("src_ip", "username", "message", "timestamp")},
        )
    except Exception as exc:
        logger.error("Failed to parse Cowrie record: %s — %s", raw, exc)
        return None


def parse_csv_record(raw: Dict[str, Any]) -> Optional[NormalizedEvent]:
    """Parse a single CSV row."""
    try:
        src_ip = raw.get("source_ip", "0.0.0.0")
        username = raw.get("username") or None
        status = str(raw.get("status", "unknown")).lower()
        cmd = raw.get("command") or None
        raw_msg = raw.get("raw_message", str(raw))
        etype = _infer_event_type(raw)

        combined = f"{raw_msg} {cmd or ''} {raw.get('event_type', '')}"
        severity = _infer_severity(combined)

        return NormalizedEvent(
            event_id=str(uuid.uuid4()),
            timestamp=_parse_timestamp(raw),
            source_ip=src_ip,
            username=username,
            event_type=etype,
            command=cmd,
            status=status,
            severity_hint=severity,
            raw_message=raw_msg,
            metadata={"original_event_type": raw.get("event_type", "")},
        )
    except Exception as exc:
        logger.error("Failed to parse CSV record: %s — %s", raw, exc)
        return None


def parse_records(
    raw_records: List[Dict[str, Any]],
    source_format: str = "cowrie",
) -> List[NormalizedEvent]:
    """Parse a list of raw dicts into NormalizedEvent objects, skipping failures."""
    parser = parse_cowrie_record if source_format == "cowrie" else parse_csv_record
    events: List[NormalizedEvent] = []
    for raw in raw_records:
        event = parser(raw)
        if event is not None:
            events.append(event)
    logger.info("Parsed %d/%d events (format=%s)", len(events), len(raw_records), source_format)
    return events


def json_safe_str(obj: Any) -> str:
    import json
    try:
        return json.dumps(obj)
    except Exception:
        return str(obj)
