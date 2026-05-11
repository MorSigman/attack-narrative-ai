"""
Offline mock GenAI provider.

Generates realistic, data-grounded analyst summaries without any external API.
All text is derived from actual AttackChain and RiskScore values — no filler.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.genai.base import AnalysisContext, AnalystSummary, GenAIProvider
from src.genai.prompt_templates import (
    analyst_notes_template,
    attacker_intent_template,
    confidence_level,
    executive_summary_template,
    recommended_actions_template,
    severity_explanation_template,
    technical_timeline_template,
)

logger = logging.getLogger(__name__)

C2_DOMAINS = {"evil-c2.test", "malware-host.test"}
PRIVILEGED_USERS = {"root", "admin", "administrator", "sa", "oracle", "ubuntu", "pi"}
SUSPICIOUS_PATTERNS = ["wget", "curl", "nc ", "nc -e", "chmod +x", "base64 -d", "python -c", "perl -e"]


class MockGenAIProvider(GenAIProvider):
    """Offline provider — fills structured templates with real chain/risk data."""

    @property
    def provider_name(self) -> str:
        return "mock"

    def generate_summary(self, context: AnalysisContext) -> AnalystSummary:
        chain = context.chain
        risk = context.risk_score
        events = chain.events

        # --- Extract facts from the chain ---
        fail_count = sum(1 for e in events if e.event_type == "brute_force_attempt")
        targeted_users = sorted({
            e.username for e in events
            if e.username and e.username.lower() in PRIVILEGED_USERS
        })

        success_events = [e for e in events if e.event_type == "ssh_login_success"]
        has_success = len(success_events) > 0
        success_user = success_events[0].username if has_success else None
        success_time = (
            success_events[0].timestamp.strftime("%H:%M:%S") if has_success else None
        )

        has_payload = any(e.event_type == "payload_download" for e in events) or any(
            any(t in (e.command or "").lower() for t in ("wget ", "curl ")) and
            any(ext in (e.command or "").lower() for ext in (".sh", ".elf", ".exe", ".py"))
            for e in events
        )

        has_c2 = any(e.event_type == "c2_connection" for e in events)
        c2_domain: Optional[str] = None
        for e in events:
            combined = f"{e.command or ''} {e.raw_message}".lower()
            for d in C2_DOMAINS:
                if d in combined:
                    c2_domain = d
                    break

        low_confidence = len(chain.stages) < 2 or risk.score < 3

        ctx: Dict[str, Any] = {
            "source_ip": chain.source_ip,
            "start_time": chain.start_time.strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": chain.end_time.strftime("%Y-%m-%d %H:%M:%S"),
            "duration_minutes": chain.duration_minutes,
            "severity": risk.severity,
            "score": risk.score,
            "stages": chain.stages,
            "stage_timeline": [
                {
                    "timestamp": st.timestamp,
                    "stage": st.stage,
                    "event_summary": st.event_summary,
                }
                for st in chain.stage_timeline
            ],
            "failed_login_count": fail_count,
            "targeted_users": targeted_users or ["unknown"],
            "has_success": has_success,
            "success_user": success_user or "unknown",
            "success_time": success_time or "N/A",
            "has_payload": has_payload,
            "has_c2": has_c2,
            "c2_domain": c2_domain,
            "total_events": len(events),
            "factor_breakdown": risk.factor_breakdown,
            "triggered_rules": chain.detection_rules_triggered,
            "is_anomalous": chain.is_anomalous,
            "anomaly_score": chain.anomaly_score,
            "low_confidence": low_confidence,
        }

        summary = AnalystSummary(
            executive_summary=executive_summary_template(ctx),
            technical_timeline=technical_timeline_template(ctx),
            attacker_intent=attacker_intent_template(ctx),
            severity_explanation=severity_explanation_template(ctx),
            recommended_actions=recommended_actions_template(ctx),
            analyst_notes=analyst_notes_template(ctx),
            confidence_level=confidence_level(ctx),
            generated_at=datetime.now(timezone.utc),
            provider=self.provider_name,
        )

        logger.info(
            "Mock summary generated for %s | confidence=%s",
            chain.source_ip,
            summary.confidence_level,
        )
        return summary
