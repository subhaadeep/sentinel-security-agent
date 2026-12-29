"""Application settings and safe scan profile loader."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = PROJECT_ROOT / "config"
DEFAULT_DATA_DIR = PROJECT_ROOT / "sentinel_data"
FALLBACK_SQLITE_URL = "sqlite:////tmp/sentinel.db"


def _default_port() -> int:
    """Honor hosting platform PORT env var when SENTINEL_PORT is unset."""
    raw = os.getenv("PORT", "").strip()
    if raw:
        try:
            parsed = int(raw)
            if 1 <= parsed <= 65535:
                return parsed
        except ValueError:
            pass
    return 8080


def _default_database_url() -> str:
    """Use project sentinel_data/ SQLite when writable, otherwise fall back to /tmp/sentinel.db."""
    try:
        DEFAULT_DATA_DIR.mkdir(parents=True, exist_ok=True)
        db_file = DEFAULT_DATA_DIR / "sentinel.db"
        if db_file.exists() and not os.access(db_file, os.W_OK):
            return FALLBACK_SQLITE_URL
        probe = DEFAULT_DATA_DIR / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return f"sqlite:///{db_file.as_posix()}"
    except OSError:
        return FALLBACK_SQLITE_URL


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Storage (SQLite default with /tmp fallback; PostgreSQL/MySQL/Altare via SENTINEL_DATABASE_URL)
    database_url: str = Field(
        default_factory=_default_database_url,
        alias="SENTINEL_DATABASE_URL",
    )

    # AI Triage provider settings
    llm_provider: str = Field(default="auto", alias="SENTINEL_LLM_PROVIDER")
    llm_model: str = Field(default="", alias="SENTINEL_LLM_MODEL")
    gemini_api_key: str = Field(default="", alias="GEMINI_API_KEY")
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    anthropic_api_key: str = Field(default="", alias="ANTHROPIC_API_KEY")
    ollama_base_url: str = Field(default="http://127.0.0.1:11434", alias="OLLAMA_BASE_URL")

    # Server & CORS (honors PORT env var for Render, HF Spaces, Railway, Koyeb, Altare)
    host: str = Field(default="127.0.0.1", alias="SENTINEL_HOST")
    port: int = Field(default_factory=_default_port, alias="SENTINEL_PORT")
    dojo_port: int = Field(default=8099, alias="SENTINEL_DOJO_PORT")
    cors_origins: str = Field(default="*", alias="SENTINEL_CORS_ORIGINS")

    # Safety defaults
    default_user_agent: str = Field(
        default="Sentinel-Security-Agent/1.0 (+authorized-assessment; non-destructive)",
        alias="SENTINEL_DEFAULT_USER_AGENT",
    )
    max_response_bytes: int = Field(default=2_097_152, alias="SENTINEL_MAX_RESPONSE_BYTES")
    default_timeout_seconds: float = Field(default=8.0, alias="SENTINEL_DEFAULT_TIMEOUT_SECONDS")
    enable_zap_execution: bool = Field(default=False, alias="SENTINEL_ENABLE_ZAP_EXECUTION")

    @field_validator("database_url", mode="before")
    @classmethod
    def _fallback_empty_database_url(cls, value: Any) -> Any:
        if value is None or (isinstance(value, str) and not value.strip()):
            return _default_database_url()
        return value

    @field_validator("port", mode="before")
    @classmethod
    def _fallback_empty_port(cls, value: Any) -> Any:
        if value is None or (isinstance(value, str) and not value.strip()):
            return _default_port()
        return value

    def parse_cors_origins(self) -> list[str]:
        """Parse SENTINEL_CORS_ORIGINS into a normalized origin list for CORSMiddleware."""
        raw = (self.cors_origins or "").strip()
        if not raw or raw == "*":
            return ["*"]
        origins = [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]
        return origins or ["*"]

    def resolve_active_llm_provider(self) -> tuple[str, str]:
        """Return (provider_name, model_name) without leaking secrets."""
        pref = (self.llm_provider or "auto").strip().lower()
        if pref == "deterministic":
            return ("deterministic_baseline", "sentinel-evidence-rules-v1")
        if pref == "gemini" and self.gemini_api_key:
            return ("gemini", self.llm_model or "gemini-2.5-flash")
        if pref == "openai" and self.openai_api_key:
            return ("openai", self.llm_model or "gpt-4o-mini")
        if pref == "anthropic" and self.anthropic_api_key:
            return ("anthropic", self.llm_model or "claude-3-5-haiku-latest")
        if pref == "ollama":
            return ("ollama", self.llm_model or "llama3.1:8b")

        if pref == "auto":
            if self.gemini_api_key:
                return ("gemini", self.llm_model or "gemini-2.5-flash")
            if self.openai_api_key:
                return ("openai", self.llm_model or "gpt-4o-mini")
            if self.anthropic_api_key:
                return ("anthropic", self.llm_model or "claude-3-5-haiku-latest")

        return ("deterministic_baseline", "sentinel-evidence-rules-v1")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    try:
        DEFAULT_DATA_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        # Read-only or serverless filesystem; database_url falls back to /tmp/sentinel.db.
        pass
    return Settings()


def load_scan_profiles() -> dict[str, dict[str, Any]]:
    """Load safe scan profiles from config/scan_profiles.yaml."""
    profiles_path = CONFIG_DIR / "scan_profiles.yaml"
    if not profiles_path.exists():
        return {
            "passive_standard": {
                "label": "Passive Standard Assessment",
                "description": "Balanced non-destructive assessment.",
                "max_pages": 30,
                "max_depth": 2,
                "max_requests": 60,
                "rate_limit_rps": 2.0,
                "concurrency": 3,
                "timeout_seconds": 10.0,
                "max_response_bytes": 2_097_152,
                "follow_redirects": True,
                "max_redirects": 5,
                "check_dns_posture": True,
                "check_well_known": True,
                "allow_localhost": False,
                "active_mode": False,
            }
        }
    with profiles_path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    return raw.get("profiles", {})


_PROFILE_OVERRIDABLE_FIELDS = (
    "max_pages",
    "max_depth",
    "max_requests",
    "rate_limit_rps",
    "concurrency",
    "timeout_seconds",
    "max_response_bytes",
    "follow_redirects",
    "max_redirects",
    "check_dns_posture",
    "check_well_known",
    "deep_scan",
    "scan_modules",
)


def apply_scan_profile_defaults(
    scope: Any,
    profile_cfg: dict[str, Any],
    *,
    explicit_fields: set[str] | None = None,
) -> Any:
    """Apply safe profile defaults onto a ScopeConfig for fields the caller did not override.

    Security note: allow_localhost is NEVER escalated automatically from a profile.
    """
    provided = set(explicit_fields if explicit_fields is not None else getattr(scope, "model_fields_set", set()))
    updates: dict[str, Any] = {}
    for field_name in _PROFILE_OVERRIDABLE_FIELDS:
        if field_name in provided:
            continue
        if field_name in profile_cfg and profile_cfg[field_name] is not None:
            val = profile_cfg[field_name]
            updates[field_name] = list(val) if isinstance(val, list) else val
    return scope.model_copy(update=updates) if updates else scope
