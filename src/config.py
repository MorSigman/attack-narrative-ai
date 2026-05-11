"""Central configuration — reads from environment / .env file."""

from pathlib import Path
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    genai_provider: str = Field(default="mock", alias="GENAI_PROVIDER")
    api_key: str = Field(default="demo-key", alias="API_KEY")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    session_window_minutes: int = Field(default=30, alias="SESSION_WINDOW_MINUTES")
    brute_force_threshold: int = Field(default=5, alias="BRUTE_FORCE_THRESHOLD")

    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    anthropic_api_key: str = Field(default="", alias="ANTHROPIC_API_KEY")

    model_config = {"env_file": ".env", "populate_by_name": True}


# Singleton
settings = Settings()

# Project root — works regardless of CWD
ROOT_DIR = Path(__file__).parent.parent
DATA_DIR = ROOT_DIR / "data"
SAMPLE_LOGS_DIR = DATA_DIR / "sample_logs"
PLAYBOOKS_DIR = DATA_DIR / "playbooks"

COWRIE_SAMPLE_PATH = SAMPLE_LOGS_DIR / "cowrie_sample.jsonl"
SYNTHETIC_CSV_PATH = SAMPLE_LOGS_DIR / "synthetic_security_events.csv"

# Risk score thresholds
RISK_LOW_MAX = 3.0
RISK_MEDIUM_MAX = 6.0
RISK_HIGH_MAX = 8.0
