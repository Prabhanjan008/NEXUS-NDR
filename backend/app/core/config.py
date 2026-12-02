from typing import List, Any
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, field_validator

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_DEFAULT_DB_FILE = _PROJECT_ROOT / "nexus_ndr.db"


class Settings(BaseSettings):
    APP_NAME: str = "NEXUS-NDR"
    APP_ENV: str = "development"
    DEBUG: bool = True

    @field_validator("DEBUG", mode="before")
    @classmethod
    def parse_debug(cls, v: Any) -> bool:
        if isinstance(v, str):
            v_lower = v.strip().lower()
            if v_lower in ("true", "1", "yes", "t", "debug", "dev", "development"):
                return True
            if v_lower in ("false", "0", "no", "f", "release", "prod", "production"):
                return False
        if isinstance(v, bool):
            return v
        return bool(v)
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

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def normalize_sqlite_url(cls, v: Any) -> str:
        if isinstance(v, str) and v.startswith("sqlite:///") and not v.startswith("sqlite:////"):
            path_part = v.replace("sqlite:///", "")
            if not Path(path_part).is_absolute():
                canonical = (_PROJECT_ROOT / path_part.lstrip("./\\")).resolve()
                return f"sqlite:///{canonical.as_posix()}"
        return str(v)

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
