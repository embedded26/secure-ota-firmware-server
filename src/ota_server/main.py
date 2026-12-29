"""FastAPI application factory."""

import logging
import time
import uuid

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse

from ota_server import __version__
from ota_server.api.deps import require_api_key
from ota_server.api.routes import admin, device, health, public, trust
from ota_server.body_limit import BodyLimitMiddleware
from ota_server.config import get_settings
from ota_server.logging_config import configure_logging, log_extra

log = logging.getLogger("ota_server.api")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    app = FastAPI(
        title="Secure OTA Firmware Server",
        version=__version__,
        description="Signed firmware releases, staged rollouts and device update API.",
    )

    app.add_middleware(BodyLimitMiddleware)

    @app.middleware("http")
    async def request_log(request: Request, call_next):
        request_id = request.headers.get("X-Request-ID", uuid.uuid4().hex)
        start = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        log.info(
            "request",
            extra=log_extra(
                method=request.method,
                path=request.url.path,
                status=response.status_code,
                ms=round((time.perf_counter() - start) * 1000, 2),
                request_id=request_id,
            ),
        )
        return response

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.exception("unhandled error", extra=log_extra(path=request.url.path))
        return JSONResponse({"detail": "internal server error"}, status_code=500)

    app.include_router(health.router)
    secured = [Depends(require_api_key)]
    app.include_router(admin.router, dependencies=secured)
    app.include_router(trust.admin_router, dependencies=secured)
    app.include_router(device.router)
    app.include_router(trust.device_router)
    app.include_router(public.router)
    return app


app = create_app()
