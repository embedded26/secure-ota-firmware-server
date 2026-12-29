"""API models."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ota_server.services.semver import is_valid

NAME = r"^[a-zA-Z0-9_.-]+$"
ReleaseStatus = Literal["draft", "active", "paused", "revoked"]
ReportStatus = Literal["downloading", "verified", "installed", "failed", "rolled_back"]


class ReleaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    product: str
    version: str
    hw_revisions: list[str]
    min_from_version: str | None
    sha256: str
    size_bytes: int
    signature: str
    notes: str
    status: str
    rollout_percent: int
    status_reason: str
    created_at: datetime


class ReleaseUpdate(BaseModel):
    status: ReleaseStatus | None = None
    rollout_percent: int | None = Field(default=None, ge=0, le=100)
    notes: str | None = Field(default=None, max_length=4000)


class ReleaseStats(BaseModel):
    release_id: int
    counts: dict[str, int]
    failure_rate: float | None


class DeviceCreate(BaseModel):
    device_uid: str = Field(min_length=3, max_length=64, pattern=NAME)
    product: str = Field(min_length=1, max_length=64, pattern=NAME)
    hw_revision: str = Field(min_length=1, max_length=32, pattern=NAME)
    current_version: str | None = Field(default=None, max_length=64)

    @field_validator("current_version")
    @classmethod
    def semver(cls, v: str | None) -> str | None:
        if v is not None and not is_valid(v):
            raise ValueError("current_version must be semantic (e.g. 1.2.3)")
        return v


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    device_uid: str
    product: str
    hw_revision: str
    current_version: str | None
    update_protocol: str | None
    last_seen: datetime | None


class ProtocolCount(BaseModel):
    product: str
    update_protocol: str | None = Field(description="null: never checked for an update")
    devices: int
    last_seen: datetime | None = Field(description="Most recent contact of any of them")


class DeviceCreated(DeviceOut):
    token: str = Field(description="Shown once. Store it on the device.")


class CheckRequest(BaseModel):
    current_version: str = Field(max_length=64)
    hw_revision: str | None = Field(
        default=None,
        max_length=32,
        description="Ignored. The server uses the revision the device was registered with.",
    )

    @field_validator("current_version")
    @classmethod
    def semver(cls, v: str) -> str:
        if not is_valid(v):
            raise ValueError("current_version must be semantic (e.g. 1.2.3)")
        return v


class Manifest(BaseModel):
    release_id: int
    product: str
    version: str
    sha256: str
    size_bytes: int
    url: str
    signature: str
    signed_fields: dict


class CheckResponse(BaseModel):
    update_available: bool
    manifest: Manifest | None = None


class CheckV2Request(CheckRequest):
    nonce: str = Field(
        pattern=r"^[0-9a-f]{32,64}$", description="Fresh random bytes, hex. Echoed in `time`."
    )


class Offer(BaseModel):
    release_id: int
    target: str = Field(description="Name of the entry in targets.json")
    url: str


class CheckV2Response(BaseModel):
    update_available: bool
    offer: Offer | None = None
    time: dict[str, Any] = Field(description="Signed statement: nonce, time, timestamp version")


class TrustBundle(BaseModel):
    """New root versions in order, and the target list if it changes."""

    roots: list[dict[str, Any]] = Field(default_factory=list, max_length=64)
    targets: dict[str, Any] | None = None


class TrustStatus(BaseModel):
    product: str
    versions: dict[str, int]
    expires: dict[str, datetime]
    targets: list[str]


class ReportRequest(BaseModel):
    release_id: int
    status: ReportStatus
    detail: str = Field(default="", max_length=255)


class PublicKeyOut(BaseModel):
    algorithm: str = "Ed25519"
    public_key: str
