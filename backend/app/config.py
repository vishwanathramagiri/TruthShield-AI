"""Application configuration via environment variables."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
DEFAULT_ARTIFACTS_DIR = PROJECT_ROOT / "ml" / "artifacts"
DEFAULT_SQLITE_PATH = BACKEND_DIR / "data" / "truthshield.db"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "TruthShield AI API"
    app_version: str = "1.0.0"
    database_url: str = f"sqlite:///{DEFAULT_SQLITE_PATH.as_posix()}"
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


settings = Settings()
