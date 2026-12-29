"""Authentication: admin API key and per-device bearer tokens."""

import hashlib
import hmac
from datetime import UTC, datetime

from fastapi import Depends, Header, HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from ota_server.config import get_settings
from ota_server.db.models import Device
from ota_server.db.session import get_db

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer = HTTPBearer(auto_error=False)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def require_api_key(key: str | None = Security(api_key_header)) -> None:
    # As bytes, because compare_digest refuses text that is not ASCII.
    expected = get_settings().api_key.encode()
    if not key or not hmac.compare_digest(key.encode(), expected):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or missing API key")


def current_device(
    creds: HTTPAuthorizationCredentials | None = Security(bearer),
    device_uid: str = Header(alias="X-Device-Id"),
    db: Session = Depends(get_db),
) -> Device:
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid device credentials")
    if creds is None:
        raise unauthorized
    device = db.scalar(select(Device).where(Device.device_uid == device_uid))
    if device is None or not hmac.compare_digest(device.token_hash, hash_token(creds.credentials)):
        raise unauthorized
    device.last_seen = datetime.now(UTC)
    db.commit()
    return device
