"""
Application configuration via pydantic-settings.
All values are read from environment variables or .env file.
"""
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── App ────────────────────────────────────────────
    APP_NAME: str = "DATN Security Platform"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False

    # ── Database ───────────────────────────────────────
    # Use 127.0.0.1 (not "localhost") to force IPv4 on Windows.
    # "localhost" resolves to both ::1 and 127.0.0.1; asyncpg tries ::1 first,
    # fails, then retries 127.0.0.1 — doubling connection latency when DB is up,
    # and producing confusing dual-error logs when DB is down.
    DATABASE_URL: str = (
        "postgresql+asyncpg://datn_user:datn_secret@127.0.0.1:5432/datn_db"
    )

    # ── Redis ──────────────────────────────────────────
    REDIS_URL: str = "redis://127.0.0.1:6379/0"

    # ── JWT / Auth ─────────────────────────────────────
    SECRET_KEY: str = "dev-secret-key-replace-in-prod"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440        # 24h for admin dashboard
    AGENT_TOKEN_EXPIRE_DAYS: int = 365             # 1 year for enrolled agents

    # ── Agent Heartbeat ────────────────────────────────
    HEARTBEAT_TIMEOUT_SECONDS: int = 300           # 5 min → mark Offline

    # ── CORS ───────────────────────────────────────────
    ALLOWED_ORIGINS: List[str] = [
        "http://localhost:3000",
        "http://localhost:3001",
    ]

    # ── Worker Pool ────────────────────────────────────
    SCAN_WORKER_CONCURRENCY: int = 20              # async scan processing slots

    # ── Payload limits ─────────────────────────────────
    MAX_CONTENT_LENGTH: int = 10 * 1024 * 1024     # 10 MB → HTTP 413 above this


settings = Settings()
