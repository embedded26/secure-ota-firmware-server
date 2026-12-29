from fastapi import APIRouter, HTTPException, status

from ota_server.config import get_settings
from ota_server.schemas import PublicKeyOut
from ota_server.services.signing import SigningError, load_private_key, public_key_b64

router = APIRouter(tags=["public"])


@router.get("/public-key", response_model=PublicKeyOut)
def public_key():
    """Key that v1 devices pin. v2 devices pin the product's first root instead."""
    settings = get_settings()
    if not settings.ota_v1_enabled:
        raise HTTPException(status.HTTP_410_GONE, "v1 is switched off")
    if not settings.ota_signing_key and settings.ota_v1_public_key:
        return PublicKeyOut(public_key=settings.ota_v1_public_key)
    try:
        key = load_private_key(settings.ota_signing_key)
    except SigningError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None
    return PublicKeyOut(public_key=public_key_b64(key))
