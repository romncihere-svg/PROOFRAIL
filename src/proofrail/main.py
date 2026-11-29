"""PROOFRAIL Application Entry Point and FastAPI Factory."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

import proofrail
from proofrail.api.middleware import RequestContextMiddleware
from proofrail.api.router import api_v1_router, root_router
from proofrail.core.config import get_settings
from proofrail.core.errors import (
    ProofrailError,
    proofrail_error_handler,
    unhandled_exception_handler,
)
from proofrail.core.logging import configure_logging, get_logger
from proofrail.infrastructure.database.session import close_database_engine
from proofrail.infrastructure.redis.client import close_redis_client
from proofrail.observability import TelemetryAndMetricsMiddleware, setup_telemetry

logger = get_logger("proofrail")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifecycle context manager controlling startup and shutdown sequences."""
    settings = get_settings()
    configure_logging(level=settings.log_level, environment=settings.environment)
    logger.info(
        "Starting PROOFRAIL v%s in [%s] mode...",
        proofrail.__version__,
        settings.environment,
    )

    if settings.otel_enabled:
        setup_telemetry(settings)

    from proofrail.egress.capabilities import initialize_egress_runtime
    from proofrail.evidence.chain import (
        EvidenceBatchCommitter,
        initialize_evidence_runtime,
        set_active_evidence_committer,
    )
    from proofrail.execution.recovery import get_lease_recovery_worker
    from proofrail.infrastructure.database.session import (
        get_engine,
        get_session_factory,
        validate_recovery_connection_role,
    )
    from proofrail.infrastructure.redis.client import get_redis_client

    _ = get_engine()
    _ = get_redis_client()

    # Fail-closed connection, egress authority, evidence signer/WORM/KMS validation
    await validate_recovery_connection_role()
    await initialize_egress_runtime(settings)
    initialize_evidence_runtime(settings)

    recovery_worker = get_lease_recovery_worker(get_session_factory())
    recovery_worker.start()

    evidence_committer = EvidenceBatchCommitter(
        batch_interval_ms=settings.evidence_batch_interval_ms
    )
    set_active_evidence_committer(evidence_committer)
    evidence_committer.start()
    app.state.evidence_committer = evidence_committer

    try:
        yield
    finally:
        logger.info("Initiating PROOFRAIL shutdown sequence...")
        set_active_evidence_committer(None)
        await evidence_committer.stop()
        await recovery_worker.stop()
        await close_database_engine()
        await close_redis_client()
        logger.info("PROOFRAIL gracefully shut down.")


def create_app() -> FastAPI:
    """FastAPI application factory."""
    settings = get_settings()

    app = FastAPI(
        title="PROOFRAIL",
        description="Deterministic execution, cryptographic evidence, and authoritative fencing gateway for AI agents.",
        version=proofrail.__version__,
        debug=settings.debug,
        lifespan=lifespan,
        docs_url="/docs" if settings.environment != "production" else None,
        redoc_url="/redoc" if settings.environment != "production" else None,
        openapi_url="/openapi.json" if settings.environment != "production" else None,
    )

    # 1. Attach Exception Handlers
    app.add_exception_handler(ProofrailError, proofrail_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(Exception, unhandled_exception_handler)

    # 2. Attach Middlewares (Last added is executed first)
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(TelemetryAndMetricsMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"]
        if settings.environment == "development"
        else list(settings.cors_allowed_origins),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # 3. Mount Routers
    app.include_router(root_router)
    app.include_router(api_v1_router)

    return app


app = create_app()
