"""Settings from environment variables."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    log_level: str = "INFO"
    api_key: str = Field(default="dev-insecure-key", min_length=8)
    database_url: str = "sqlite:///./dev.db"

    ota_signing_key: str = Field(default="", description="base64 Ed25519 private key (32 bytes)")
    storage_dir: str = "./data/firmware"
    max_firmware_mb: int = Field(default=64, ge=1, le=2048)
    public_base_url: str = "http://localhost:8000"

    auto_halt_failure_rate: float = Field(default=0.2, gt=0, le=1)
    auto_halt_min_reports: int = Field(default=10, ge=1)


@lru_cache
def get_settings() -> Settings:
    return Settings()
