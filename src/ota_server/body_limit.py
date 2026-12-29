"""Upper limit for request bodies.

Forms are read, and written to a temporary file, before a route checks who is calling. Without
a limit here, anyone who can reach the port could fill the disk.
"""

import hmac

from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ota_server.config import get_settings

SMALL_BODY = 1024 * 1024
_TOO_LARGE = "request body too large"


def _limit(scope: Scope, headers: Headers) -> int:
    if scope["method"] == "POST" and scope["path"] == "/api/v1/releases":
        settings = get_settings()
        key = headers.get("x-api-key", "")
        # latin-1 is how the header was decoded. compare_digest refuses other text than ASCII.
        if hmac.compare_digest(key.encode("latin-1"), settings.api_key.encode()):
            return settings.max_firmware_mb * 1024 * 1024 + SMALL_BODY
    return SMALL_BODY


class BodyLimitMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        limit = _limit(scope, headers)
        declared = headers.get("content-length", "")
        if declared.isdecimal() and int(declared) > limit:
            await JSONResponse({"detail": _TOO_LARGE}, status_code=413)(scope, receive, send)
            return

        received = 0

        async def limited() -> Message:
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:  # sent in chunks, without a length
                raise HTTPException(413, _TOO_LARGE)
            return message

        await self.app(scope, limited, send)
