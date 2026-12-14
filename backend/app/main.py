from __future__ import annotations

import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import router
from app.config import settings
from app.db import Base, SessionLocal, engine
from app.models import User
from app.security import hash_password
from sqlalchemy import select

class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        request_id = getattr(record, "request_id", None)
        if request_id:
            payload["request_id"] = request_id
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO), force=True)
for log_handler in logging.getLogger().handlers:
    log_handler.setFormatter(JsonLogFormatter())
logger = logging.getLogger("authweave")
telemetry_provider = None


def configure_tracing(application: FastAPI):
    """Enable OTLP tracing only when an exporter endpoint is explicitly configured."""
    if not (os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") or os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")):
        return None
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError as exc:
        raise RuntimeError("OTLP tracing was enabled but OpenTelemetry dependencies are missing.") from exc
    provider = TracerProvider(resource=Resource.create({"service.name": os.getenv("OTEL_SERVICE_NAME", "authweave"), "service.version": "1.0.0"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(application, tracer_provider=provider)
    logger.info("OpenTelemetry FastAPI tracing enabled.")
    return provider


@asynccontextmanager
async def lifespan(application: FastAPI):
    initialize_application()
    try:
        yield
    finally:
        if telemetry_provider is not None:
            telemetry_provider.shutdown()


app = FastAPI(
    title="AuthWeave API",
    version="1.0.0",
    description="Identity threat intelligence, attack-chain reconstruction and evidence-backed investigations.",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)
app.add_middleware(GZipMiddleware, minimum_size=1000)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def initialize_application() -> None:
    if settings.environment != "production":
        Base.metadata.create_all(bind=engine)
    if settings.environment == "production":
        if len(settings.secret_key) < 32 or settings.secret_key.startswith("dev-only-"):
            raise RuntimeError("Production requires a unique SECRET_KEY of at least 32 characters.")
        if len(settings.evidence_signing_secret) < 32 or settings.evidence_signing_secret.startswith("dev-evidence-"):
            raise RuntimeError("Production requires a separate EVIDENCE_SIGNING_SECRET of at least 32 characters.")
        if not settings.database_url.startswith(("postgresql://", "postgresql+psycopg://", "postgres://")):
            raise RuntimeError("Production deployments must use PostgreSQL, not the local SQLite fallback.")
    db = SessionLocal()
    try:
        active_admin = db.scalar(select(User.id).where(User.role == "admin", User.is_active.is_(True)).limit(1))
        if not active_admin:
            if not settings.bootstrap_admin_email or not settings.bootstrap_admin_password:
                if settings.environment == "production":
                    raise RuntimeError("No active administrator exists. Set BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD for first startup.")
                return
            if len(settings.bootstrap_admin_password) < 12:
                raise RuntimeError("BOOTSTRAP_ADMIN_PASSWORD must contain at least 12 characters.")
            existing = db.scalar(select(User).where(User.email == settings.bootstrap_admin_email.lower()))
            if existing:
                raise RuntimeError("The bootstrap email is already assigned to a non-admin account. Use a different administrator email.")
            db.add(User(
                email=settings.bootstrap_admin_email.lower(),
                display_name="AuthWeave Administrator",
                password_hash=hash_password(settings.bootstrap_admin_password),
                role="admin",
            ))
            db.commit()
            logger.info("Bootstrap administrator created.")
    finally:
        db.close()


app.include_router(router)


@app.get("/healthz", tags=["health"])
def healthz():
    return {"status": "ok", "service": "authweave"}


frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"


@app.get("/", include_in_schema=False)
def root():
    index_file = frontend_dist / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {"product": "AuthWeave", "version": "1.0.0", "api_docs": "/api/docs", "status": "ok"}


if frontend_dist.exists():
    app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")

telemetry_provider = configure_tracing(app)
