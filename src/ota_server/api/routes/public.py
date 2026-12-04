from fastapi import APIRouter, HTTPException, status

from ota_server.config import get_settings
from ota_server.schemas import PublicKeyOut
from ota_server.services.signing import SigningError, load_private_key, public_key_b64

router = APIRouter(tags=["public"])


@router.get("/public-key", response_model=PublicKeyOut)
def public_key():
    """Public verification key. Devices should pin this at manufacturing time."""
    try:
        key = load_private_key(get_settings().ota_signing_key)
    except SigningError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None
    return PublicKeyOut(public_key=public_key_b64(key))
