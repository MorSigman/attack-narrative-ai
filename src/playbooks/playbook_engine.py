"""Match attack chains to response playbooks based on triggered rules."""

import logging
from pathlib import Path
from typing import List, Optional, Tuple

from src.config import PLAYBOOKS_DIR
from src.correlation.attack_chain_builder import AttackChain

logger = logging.getLogger(__name__)

# Priority order — first match wins, but all applicable are returned
RULE_TO_PLAYBOOK: List[Tuple[str, str, str]] = [
    ("RULE_POSSIBLE_COMPROMISE",   "possible_compromise.md", "Full attack sequence confirmed"),
    ("RULE_PAYLOAD_DOWNLOAD",      "payload_download.md",    "Malicious payload download detected"),
    ("RULE_SUSPICIOUS_COMMAND",    "suspicious_command.md",  "Suspicious command execution"),
    ("RULE_BRUTE_FORCE",           "brute_force.md",         "Brute force credential attack"),
    ("RULE_RECON_BEHAVIOR",        "reconnaissance.md",      "Network reconnaissance activity"),
]


class PlaybookMatch(object):
    """A single playbook match result."""

    def __init__(self, playbook_name: str, file_path: Path, match_reason: str, content: str) -> None:
        self.playbook_name = playbook_name
        self.file_path = file_path
        self.match_reason = match_reason
        self.content = content

    def __repr__(self) -> str:
        return f"PlaybookMatch(name={self.playbook_name}, reason={self.match_reason})"


def _load_playbook(filename: str) -> Optional[str]:
    """Read a playbook markdown file, returning None if not found."""
    path = PLAYBOOKS_DIR / filename
    if not path.exists():
        logger.warning("Playbook not found: %s", path)
        return None
    return path.read_text(encoding="utf-8")


def match_playbooks(chain: AttackChain) -> List[PlaybookMatch]:
    """
    Return all applicable playbooks for a chain, in priority order.
    The first match is the primary recommendation.
    """
    triggered = set(chain.detection_rules_triggered)
    matches: List[PlaybookMatch] = []

    for rule_name, filename, reason in RULE_TO_PLAYBOOK:
        if rule_name in triggered:
            content = _load_playbook(filename)
            if content:
                pb_path = PLAYBOOKS_DIR / filename
                matches.append(PlaybookMatch(
                    playbook_name=filename.replace(".md", "").replace("_", " ").title(),
                    file_path=pb_path,
                    match_reason=f"{reason} (rule: {rule_name})",
                    content=content,
                ))

    if not matches:
        logger.info("No playbook match for chain %s — no rules triggered", chain.chain_id[:8])

    return matches


def get_primary_playbook(chain: AttackChain) -> Optional[PlaybookMatch]:
    """Return the highest-priority applicable playbook, or None."""
    matches = match_playbooks(chain)
    return matches[0] if matches else None
