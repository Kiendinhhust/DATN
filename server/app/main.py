"""
FastAPI application entry point.

Startup sequence:
  1. Initialize DB connection pool
  2. Run Alembic migrations (auto)
  3. Start background heartbeat monitor
  4. Mount API router

Shutdown sequence:
  1. Stop heartbeat monitor
  2. Close Redis connection
  3. Dispose DB engine
"""
import logging
import sys

from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.exc import TimeoutError as SATimeoutError

from app.api.v1.router import api_router
from app.core.config import settings
from app.core.database import engine
from app.core.redis_client import close_redis
from app.workers.heartbeat_monitor import (
    start_heartbeat_monitor,
    stop_heartbeat_monitor,
)

# force=True removes any handlers that uvicorn installed BEFORE importing this
# module.  Without it, basicConfig() is a documented no-op when handlers already
# exist, so every logger.info/debug call in the application is silently dropped.
logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    stream=sys.stdout,
    force=True,   # ← the critical flag; Python 3.8+
)
# Keep noisy third-party libraries quiet at DEBUG level.
for _noisy in ("asyncio", "httpcore", "httpx", "multipart", "charset_normalizer"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)

logger = logging.getLogger(__name__)
logger.debug("=== main.py module loaded — all top-level imports succeeded ===")


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "Agent-based Security Compliance & CVE Scanning Platform. "
            "Provides SCA (CIS Benchmarks) and CVE (NVD/OVAL) assessment APIs."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # ── CORS ───────────────────────────────────────────────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ── Request size limit ─────────────────────────────────────────────────────
    # Reject oversized payloads early (before body is buffered/parsed) based on
    # the declared Content-Length. Protects the SCA/inventory ingest endpoints.
    @app.middleware("http")
    async def limit_request_size(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > settings.MAX_CONTENT_LENGTH:
            logger.warning(
                "413 Payload too large on %s %s: %s bytes (limit %s)",
                request.method, request.url.path,
                content_length, settings.MAX_CONTENT_LENGTH,
            )
            return JSONResponse(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                content={
                    "detail": (
                        f"Payload exceeds the {settings.MAX_CONTENT_LENGTH} byte "
                        "limit."
                    )
                },
            )
        return await call_next(request)

    # ── RequestValidationError handler ────────────────────────────────────────
    # FastAPI returns 422 silently when Pydantic rejects a request body.
    # This handler logs the full detail so the cause is visible in server output,
    # then returns the standard 422 JSON that the client already receives.
    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = exc.errors()
        logger.warning(
            "422 Validation error on %s %s\n  Body: %s\n  Errors: %s",
            request.method,
            request.url.path,
            exc.body,          # raw body received (reveals format/content issues)
            errors,
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": jsonable_encoder(errors)},
        )

    # ── Catch-all Exception handler (500) ─────────────────────────────────────
    # @app.exception_handler(Exception) is registered in ServerErrorMiddleware
    # (the outermost layer), which is OUTSIDE CORSMiddleware. This means the
    # response it generates is sent directly to the ASGI server without passing
    # through CORSMiddleware's send wrapper.
    #
    # Consequence: any unhandled exception returns 500 WITHOUT CORS headers.
    # The browser then reports "No Access-Control-Allow-Origin" — hiding the
    # real error entirely.
    #
    # Fix: manually inject the correct CORS headers inside this handler.
    # logger.exception() logs the full traceback, which reveals the root cause
    # of the 500 immediately on the next failed request.
    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception(
            "Unhandled %s on %s %s",
            type(exc).__name__,
            request.method,
            request.url.path,
        )
        # Manually inject CORS headers so the browser can read the response body.
        origin = request.headers.get("origin", "")
        cors_headers: dict[str, str] = {}
        if origin in settings.ALLOWED_ORIGINS:
            cors_headers["Access-Control-Allow-Origin"] = origin
            cors_headers["Access-Control-Allow-Credentials"] = "true"

        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": (
                    f"Internal server error ({type(exc).__name__}). "
                    "Check the server console for the full traceback."
                )
            },
            headers=cors_headers,
        )

    # ── Global DB exception handlers (safety net) ──────────────────────────────
    # Primary handling is in get_db (database.py) which converts DB errors to
    # HTTPException(503) before they reach here. These handlers are a second
    # line of defense for any DB error that originates outside of get_db
    # (e.g. direct engine.connect() calls, or future code paths).
    _db_503_body = {
        "detail": (
            "Database is temporarily unavailable. "
            "The server is retrying — please try again in a few seconds."
        )
    }

    @app.exception_handler(OSError)
    async def handle_os_error(request: Request, exc: OSError) -> JSONResponse:
        # OSError is what asyncpg raises for TCP-level failures (ECONNREFUSED,
        # ETIMEDOUT). Only treat it as a DB error when it matches known errno codes.
        _db_errnos = {10061, 111, 110}   # ECONNREFUSED (Win/Linux), ETIMEDOUT
        if exc.errno in _db_errnos or not exc.errno:
            logger.warning(
                "DB connectivity OSError on %s %s: %s",
                request.method, request.url.path, exc,
            )
            return JSONResponse(status_code=503, content=_db_503_body)
        # Non-DB OS errors should surface as 500
        logger.error("Unhandled OSError on %s %s: %s", request.method, request.url.path, exc)
        return JSONResponse(status_code=500, content={"detail": "Internal server error."})

    @app.exception_handler(OperationalError)
    async def handle_operational_error(request: Request, exc: OperationalError) -> JSONResponse:
        logger.warning(
            "DB OperationalError on %s %s: %s",
            request.method, request.url.path, exc,
        )
        return JSONResponse(status_code=503, content=_db_503_body)

    @app.exception_handler(SATimeoutError)
    async def handle_sa_timeout(request: Request, exc: SATimeoutError) -> JSONResponse:
        logger.warning(
            "DB pool timeout on %s %s: %s",
            request.method, request.url.path, exc,
        )
        return JSONResponse(status_code=503, content=_db_503_body)

    # ── Routes ─────────────────────────────────────────────────────────────────
    app.include_router(api_router)

    # ── Lifespan hooks ─────────────────────────────────────────────────────────
    @app.on_event("startup")
    async def on_startup() -> None:
        logger.info("Starting %s v%s", settings.APP_NAME, settings.APP_VERSION)
        logger.info("DATABASE_URL = %s", settings.DATABASE_URL)

        # Probe DB connectivity at startup — informational only, does NOT block.
        # Agents can still enroll; they will receive HTTP 503 if DB is unreachable.
        try:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            logger.info("Database connectivity: OK")
        except Exception as exc:
            logger.error(
                "Database connectivity: FAILED — %s\n"
                "  ► Run: docker-compose up -d postgres\n"
                "  ► Then verify: docker-compose ps",
                exc,
            )

        await start_heartbeat_monitor()
        logger.info("All background tasks started")

    @app.on_event("shutdown")
    async def on_shutdown() -> None:
        logger.info("Shutting down...")
        await stop_heartbeat_monitor()
        await close_redis()
        await engine.dispose()
        logger.info("Shutdown complete")

    # ── Debug ping (no auth, no DB) ────────────────────────────────────────────
    @app.get("/debug/ping", tags=["System"], include_in_schema=False)
    async def debug_ping() -> dict:
        """
        Bare-metal liveness check — no DB, no auth, no middleware side-effects.
        If /health returns 500 but this returns 200, the issue is DB-related.
        If this ALSO fails, the problem is at the ASGI or import level.
        """
        return {
            "pong": True,
            "app": settings.APP_NAME,
            "python": sys.version,
        }

    # ── Health check ───────────────────────────────────────────────────────────
    @app.get("/health", tags=["System"], summary="Health check")
    async def health() -> dict:
        """
        Returns HTTP 200 when server process is alive.
        'db' field shows actual database reachability for diagnostics.
        The server continues to accept requests even when db='unreachable'
        (endpoints that need the DB will return HTTP 503 individually).
        """
        db_status = "unreachable"
        try:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            db_status = "ok"
        except Exception:
            pass

        return {
            "status": "healthy",
            "version": settings.APP_VERSION,
            "environment": settings.ENVIRONMENT,
            "db": db_status,
        }

    return app


_fastapi_app = create_app()
logger.debug("=== FastAPI app object created successfully ===")


async def app(scope, receive, send) -> None:
    """
    Outermost ASGI entry point — wraps the entire FastAPI stack.

    This function is the FIRST code executed for every request, sitting
    OUTSIDE ServerErrorMiddleware. Log output here proves that:
      - The uvicorn worker received the request
      - The Python process is alive and imports succeeded
      - The issue (if any) is inside the FastAPI/middleware stack

    If this logs but nothing else does → crash inside ServerErrorMiddleware.
    If this does NOT log → uvicorn is not routing to this process (port conflict).
    """
    if scope["type"] == "http":
        client_ip = (scope.get("client") or ("?", 0))[0]
        logger.debug(
            "[ASGI] %s %s  (client=%s)",
            scope.get("method", "?"),
            scope.get("path", "?"),
            client_ip,
        )
    await _fastapi_app(scope, receive, send)
