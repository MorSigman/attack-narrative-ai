"""
Tests for src/playbooks/playbook_engine.py

Verifies rule-to-playbook mapping and priority ordering.
"""

from datetime import datetime

import pytest

from src.correlation.attack_chain_builder import AttackChain
from src.playbooks.playbook_engine import get_primary_playbook, match_playbooks

BASE_TIME = datetime(2024, 3, 15, 14, 0, 0)
ATTACKER_IP = "192.168.10.55"


def _chain(triggered_rules: list) -> AttackChain:
    from src.parsing.log_parser import NormalizedEvent
    dummy_event = NormalizedEvent(
        event_id="test",
        timestamp=BASE_TIME,
        source_ip=ATTACKER_IP,
        username="root",
        event_type="brute_force_attempt",
        command=None,
        status="failure",
        severity_hint="medium",
        raw_message="test",
        metadata={},
    )
    return AttackChain(
        chain_id="test-chain",
        source_ip=ATTACKER_IP,
        start_time=BASE_TIME,
        end_time=BASE_TIME,
        duration_minutes=5.0,
        events=[dummy_event],
        stages=[],
        stage_timeline=[],
        detection_rules_triggered=triggered_rules,
        anomaly_score=None,
        is_anomalous=False,
    )


class TestPlaybookMatching:
    def test_possible_compromise_matches_pb001(self):
        chain = _chain(["RULE_POSSIBLE_COMPROMISE"])
        matches = match_playbooks(chain)
        assert len(matches) > 0
        assert "Possible Compromise" in matches[0].playbook_name

    def test_payload_download_matches_pb002(self):
        chain = _chain(["RULE_PAYLOAD_DOWNLOAD"])
        matches = match_playbooks(chain)
        assert len(matches) > 0
        assert "Payload" in matches[0].playbook_name

    def test_suspicious_command_matches_pb003(self):
        chain = _chain(["RULE_SUSPICIOUS_COMMAND"])
        matches = match_playbooks(chain)
        assert len(matches) > 0
        assert "Suspicious" in matches[0].playbook_name

    def test_brute_force_matches_pb004(self):
        chain = _chain(["RULE_BRUTE_FORCE"])
        matches = match_playbooks(chain)
        assert len(matches) > 0
        assert "Brute Force" in matches[0].playbook_name

    def test_recon_matches_pb005(self):
        chain = _chain(["RULE_RECON_BEHAVIOR"])
        matches = match_playbooks(chain)
        assert len(matches) > 0
        assert "Reconnaissance" in matches[0].playbook_name

    def test_no_rules_returns_empty(self):
        chain = _chain([])
        matches = match_playbooks(chain)
        assert matches == []

    def test_get_primary_playbook_returns_none_when_no_match(self):
        chain = _chain([])
        pb = get_primary_playbook(chain)
        assert pb is None


class TestPriorityOrdering:
    def test_possible_compromise_takes_priority_over_brute_force(self):
        chain = _chain(["RULE_BRUTE_FORCE", "RULE_POSSIBLE_COMPROMISE"])
        primary = get_primary_playbook(chain)
        assert primary is not None
        assert "Possible Compromise" in primary.playbook_name

    def test_payload_download_takes_priority_over_suspicious_command(self):
        chain = _chain(["RULE_SUSPICIOUS_COMMAND", "RULE_PAYLOAD_DOWNLOAD"])
        primary = get_primary_playbook(chain)
        assert primary is not None
        assert "Payload" in primary.playbook_name

    def test_multiple_rules_return_multiple_playbooks(self):
        chain = _chain(["RULE_BRUTE_FORCE", "RULE_SUSPICIOUS_COMMAND", "RULE_PAYLOAD_DOWNLOAD"])
        matches = match_playbooks(chain)
        assert len(matches) == 3

    def test_playbook_content_is_non_empty(self):
        chain = _chain(["RULE_BRUTE_FORCE"])
        matches = match_playbooks(chain)
        assert len(matches[0].content) > 100
