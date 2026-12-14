from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


@dataclass(frozen=True)
class Settings:
    app_name: str = "AuthWeave"
    environment: str = os.getenv("APP_ENV", "development")
    secret_key: str = os.getenv("SECRET_KEY", "dev-only-change-me-before-deploying-please")
    evidence_signing_secret: str = os.getenv("EVIDENCE_SIGNING_SECRET", "dev-evidence-secret-change-before-deploy")
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./authweave.db")
    celery_broker_url: str | None = os.getenv("CELERY_BROKER_URL") or None
    access_token_minutes: int = int(os.getenv("ACCESS_TOKEN_MINUTES", "30"))
    max_upload_bytes: int = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
    bootstrap_admin_email: str | None = os.getenv("BOOTSTRAP_ADMIN_EMAIL") or None
    bootstrap_admin_password: str | None = os.getenv("BOOTSTRAP_ADMIN_PASSWORD") or None
    log_level: str = os.getenv("LOG_LEVEL", "INFO")
    password_spray_threshold: int = int(os.getenv("PASSWORD_SPRAY_THRESHOLD", "5"))
    password_spray_window_minutes: int = int(os.getenv("PASSWORD_SPRAY_WINDOW_MINUTES", "10"))


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
