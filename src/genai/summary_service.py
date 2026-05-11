"""Orchestrates summary generation — selects provider, handles errors."""

import logging
from typing import Dict, Optional

from src.config import settings
from src.correlation.attack_chain_builder import AttackChain
from src.genai.base import AnalysisContext, AnalystSummary, GenAIProvider
from src.genai.mock_provider import MockGenAIProvider
from src.risk.risk_score import RiskScore

logger = logging.getLogger(__name__)


def _get_provider(name: str) -> GenAIProvider:
    """Factory — returns the requested provider or falls back to mock."""
    if name == "mock":
        return MockGenAIProvider()
    logger.warning("Provider '%s' not implemented — falling back to mock", name)
    return MockGenAIProvider()


class SummaryService:
    """High-level service for generating analyst summaries across all chains."""

    def __init__(self, provider_name: Optional[str] = None) -> None:
        name = provider_name or settings.genai_provider
        self._provider = _get_provider(name)
        logger.info("SummaryService initialised with provider: %s", self._provider.provider_name)

    def summarise_chain(
        self,
        chain: AttackChain,
        risk_score: RiskScore,
    ) -> Optional[AnalystSummary]:
        """Generate one summary for a single chain."""
        context = AnalysisContext(chain=chain, risk_score=risk_score)
        try:
            return self._provider.generate_summary(context)
        except Exception as exc:
            logger.error("Summary generation failed for chain %s: %s", chain.chain_id, exc)
            return None

    def summarise_all(
        self,
        chains: list[AttackChain],
        risk_scores: Dict[str, RiskScore],
    ) -> Dict[str, AnalystSummary]:
        """Generate summaries for every chain; skip chains with missing risk scores."""
        results: Dict[str, AnalystSummary] = {}
        for chain in chains:
            risk = risk_scores.get(chain.chain_id)
            if risk is None:
                logger.warning("No risk score for chain %s — skipping summary", chain.chain_id)
                continue
            summary = self.summarise_chain(chain, risk)
            if summary:
                results[chain.chain_id] = summary
        return results
