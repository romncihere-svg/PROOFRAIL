"""PROOFRAIL Health, Liveness, Readiness, Temporal & Evidence Reliability Probe Endpoints."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Response, status
from pydantic import BaseModel, Field

import proofrail
from proofrail.core.config import get_settings
from proofrail.core.logging import get_logger
from proofrail.evidence.chain import get_active_evidence_committer
from proofrail.infrastructure.database.session import check_database_health
from proofrail.infrastructure.redis.client import check_redis_health
from proofrail.orchestration.temporal import connect_temporal_client

logger = get_logger(__name__)

router = APIRouter(tags=["Health & Telemetry"])


class ComponentStatus(BaseModel):
    """Health status of an infrastructure component."""

    status: str = Field(description="UP, DOWN, or DEGRADED")
    error: str | None = Field(default=None, description="Detailed failure message if unhealthy")


class ReadinessResponse(BaseModel):
    """Detailed platform readiness probe payload."""

    status: str = Field(description="OVERALL readiness (UP or DOWN)")
    components: dict[str, ComponentStatus] = Field(description="Sub-system health breakdown")


class VersionResponse(BaseModel):
    """Platform build and environment information."""

    version: str
    environment: str
    service: str = "proofrail-core"


async def check_temporal_health(
    temporal_host: str,
    temporal_namespace: str,
    *,
    timeout_seconds: float = 3.0,
) -> tuple[bool, str | None]:
    """Verify live Temporal frontend connectivity and configured namespace accessibility."""
    try:
        settings = get_settings()
        await asyncio.wait_for(
            connect_temporal_client(
                settings,
                temporal_host=temporal_host,
                temporal_namespace=temporal_namespace,
            ),
            timeout=timeout_seconds,
        )
        return True, None
    except Exception as exc:
        msg = str(exc) or f"{type(exc).__name__} connecting to {temporal_host}"
        logger.warning("Temporal health check failed (%s): %s", temporal_host, msg)
        return False, msg


@router.get(
    "/healthz",
    summary="Liveness Probe",
    status_code=status.HTTP_200_OK,
)
async def healthz() -> dict[str, str]:
    """Kubernetes liveness probe. Returns 200 OK if event loop is running."""
    return {"status": "UP"}


@router.get(
    "/livez",
    summary="Liveness Probe (Kubernetes Standard)",
    status_code=status.HTTP_200_OK,
)
async def livez() -> dict[str, str]:
    """Kubernetes livez probe alias."""
    return {"status": "UP"}


@router.get(
    "/readyz",
    summary="Readiness Probe",
    response_model=ReadinessResponse,
    responses={
        status.HTTP_200_OK: {"description": "All infrastructure dependencies operational"},
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "description": "One or more infrastructure dependencies unavailable"
        },
    },
)
async def readyz(response: Response) -> ReadinessResponse:
    """Kubernetes readiness probe verifying PG, Redis, Temporal (when enabled), and Evidence Committer."""
    settings = get_settings()
    db_ok, db_err = await check_database_health()
    redis_ok, redis_err = await check_redis_health()

    components: dict[str, ComponentStatus] = {
        "database": ComponentStatus(status="UP" if db_ok else "DOWN", error=db_err),
        "redis": ComponentStatus(status="UP" if redis_ok else "DOWN", error=redis_err),
    }

    all_healthy = db_ok and redis_ok

    if settings.temporal_enabled:
        temp_ok, temp_err = await check_temporal_health(
            settings.temporal_host, settings.temporal_namespace
        )
        components["temporal"] = ComponentStatus(status="UP" if temp_ok else "DOWN", error=temp_err)
        all_healthy = all_healthy and temp_ok

    committer = get_active_evidence_committer()
    if committer is not None:
        ev_state, ev_err = committer.is_healthy()
        components["evidence_committer"] = ComponentStatus(status=ev_state, error=ev_err)
        if ev_state == "DOWN":
            all_healthy = False

    if not all_healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return ReadinessResponse(
        status="UP" if all_healthy else "DOWN",
        components=components,
    )


@router.get(
    "/health/evidence",
    summary="Evidence Batch Committer Health",
)
async def evidence_health(response: Response) -> dict[str, Any]:
    """Dedicated readiness/reliability probe surfacing evidence tenant discovery failures."""
    committer = get_active_evidence_committer()
    if committer is None:
        return {
            "status": "INACTIVE",
            "healthy": True,
            "detail": "Committer not active on this service.",
        }
    payload = committer.health_status()
    if payload["status"] == "DOWN":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return payload


@router.get(
    "/version",
    summary="Platform Version Information",
    response_model=VersionResponse,
)
async def version_info() -> VersionResponse:
    """Retrieve running application version and environment metadata."""
    settings = get_settings()
    return VersionResponse(
        version=proofrail.__version__,
        environment=settings.environment,
    )
