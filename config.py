"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent
REPORTS_DIR = PROJECT_ROOT / "reports"


class Settings(BaseSettings):
    """Central configuration for the security auditor."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    app_name: str = "AI API Security Auditor Agent"
    log_level: str = "INFO"

    max_endpoints: int = 50
    max_experiments_per_endpoint: int = 5
    request_timeout_seconds: int = 10
    max_concurrent_requests: int = 3

    api_host: str = "0.0.0.0"
    api_port: int = 8000

    # Optional password for Streamlit Cloud / public demos (leave empty for local dev)
    app_password: str = ""


@lru_cache
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings()
