"""CyberShield AI - Application Settings & Environment Configuration."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    APP_NAME: str = "CyberShield AI"
    APP_ENV: str = "development"
    DEBUG: bool = True
    SECRET_KEY: str = "cybershield-dev-secret-key-change-in-production-64chars-min"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    ALLOWED_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"

    DATABASE_URL: str = f"sqlite:///{(BACKEND_DIR / 'local_data' / 'cybershield.db').as_posix()}"
    QDRANT_URL: str = "http://localhost:6333"
    QDRANT_LOCAL_PATH: str = (BACKEND_DIR / "local_data" / "qdrant_db").as_posix()
    QDRANT_COLLECTION: str = "cybershield_knowledge"
    REDIS_URL: str = "redis://localhost:6379/0"

    LLM_PROVIDER: str = "auto"
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"
    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o-mini"
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.2"

    ENABLE_DEEP_LEARNING: bool = True
    EMBEDDING_MODEL: str = "all-MiniLM-L6-v2"
    MAX_UPLOAD_SIZE_MB: int = 10
    RATE_LIMIT_PER_MINUTE: int = 120

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]

    @property
    def saved_models_dir(self) -> Path:
        return PROJECT_ROOT / "ml" / "saved_models"

    @property
    def knowledge_base_dir(self) -> Path:
        return PROJECT_ROOT / "knowledge_base"

    @property
    def charts_dir(self) -> Path:
        return PROJECT_ROOT / "ml" / "evaluation" / "charts"


@lru_cache()
def get_settings() -> Settings:
    return Settings()
