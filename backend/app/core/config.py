from typing import List
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_DEFAULT_DB_FILE = _PROJECT_ROOT / "nexus_ndr.db"


class Settings(BaseSettings):
    APP_NAME: str = "NEXUS-NDR"
    APP_ENV: str = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"
    SECRET_KEY: str = "nexus_super_secret_development_key_change_in_production_32_chars_min"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440

    HOST: str = "127.0.0.1"
    PORT: int = 8000
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]

    # Database
    DATABASE_URL: str = Field(
        default=f"sqlite:///{_DEFAULT_DB_FILE.as_posix()}",
        description="Database connection URL (PostgreSQL in production, SQLite for local testing)",
    )

    # ML & Risk Engine Settings
    MODEL_NAME: str = "IsolationForest-NDR"
    MODEL_VERSION: str = "1.0.0"
    MODEL_CONTAMINATION: float = 0.03
    SENSITIVITY_THRESHOLD: float = 0.65

    # Weights for Risk Scoring
    SCORE_WEIGHT_EXTERNAL: float = 0.35
    SCORE_WEIGHT_VOLUME: float = 0.35
    SCORE_WEIGHT_PORT: float = 0.30

    # Ingestion & Data Retention
    MAX_BATCH_INGEST_SIZE: int = 50000
    DATA_RETENTION_DAYS: int = 30
    LOG_LEVEL: str = "INFO"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )



settings = Settings()
