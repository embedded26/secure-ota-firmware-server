"""Settings from environment variables."""

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)

    app_env: str = "development"
    log_level: str = "INFO"
    # Required. There is no usable default, so the service cannot start with a known key.
    api_key: str = Field(default="", validate_default=True)
    database_url: str = "sqlite:///./dev.db"

    ota_signing_key: str = Field(default="", description="base64 Ed25519 private key (32 bytes)")
    storage_dir: str = "./data/firmware"
    max_firmware_mb: int = Field(default=64, ge=1, le=2048)
    public_base_url: str = "http://localhost:8000"

    auto_halt_failure_rate: float = Field(default=0.2, gt=0, le=1)
    auto_halt_min_reports: int = Field(default=10, ge=1)

    @field_validator("api_key")
    @classmethod
    def reject_missing_or_placeholder_key(cls, v: str) -> str:
        if len(v) < 8 or v == "dev-insecure-key" or v.startswith("change-me"):
            raise ValueError(
                "set API_KEY to a long random value, for example from: openssl rand -hex 32"
            )
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()
