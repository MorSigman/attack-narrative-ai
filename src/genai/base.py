"""Abstract interface for GenAI providers."""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel

from src.correlation.attack_chain_builder import AttackChain
from src.risk.risk_score import RiskScore


class AnalystSummary(BaseModel):
    """Structured analyst-style summary produced by any GenAI provider."""

    executive_summary: str
    technical_timeline: str
    attacker_intent: str
    severity_explanation: str
    recommended_actions: List[str]
    analyst_notes: str
    confidence_level: str    # Low / Medium / High
    generated_at: datetime
    provider: str            # "mock", "openai", "anthropic", etc.


class AnalysisContext(BaseModel):
    """All the data a provider needs to generate a summary."""

    chain: AttackChain
    risk_score: RiskScore


class GenAIProvider(ABC):
    """Abstract base — all providers must implement generate_summary."""

    @abstractmethod
    def generate_summary(self, context: AnalysisContext) -> AnalystSummary:
        """Generate a structured analyst summary from the analysis context."""
        ...

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Short name identifying the provider (shown in the UI)."""
        ...
