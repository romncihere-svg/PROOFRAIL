"""PROOFRAIL Controlled Egress Proxy FastAPI Application and Endpoints (M3-01).

Dedicated physical microservice boundary providing:
- POST /egress/v1/dispatch: Authenticated worker-to-proxy outbound mutation dispatch (DEC-17 / P0-01).
- POST /egress/v1/reconcile-gate: Authoritative 4-part evidence bundle gate reconciliation (DEC-17 / P0-02).
- GET /egress/v1/health: Service health check.
"""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel

from proofrail.api.dependencies import (
    require_permission,
    require_tenant_id,
)
from proofrail.core.config import get_settings
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import (
    AuthenticationError,
    AuthorizationError,
    TenantIsolationError,
    WorkerInstanceIdentityError,
)
from proofrail.core.logging import get_logger
from proofrail.egress.authority import (
    CredentialAuthorityUnavailableError,
    CredentialExpiredError,
    DurableCredentialAuthority,
    EvidenceAuthorityRegistry,
    ExternalAdapterVerificationError,
    default_credential_authority,
    default_evidence_authority,
)
from proofrail.egress.capabilities import default_registry
from proofrail.egress.protocol import (
    ActionQuarantinedAmbiguousError,
    ActiveTransmissionInProgressError,
    DisallowedRedirectError,
    DispatchGateAdmissionRejectedError,
    DispatchGateRevokedError,
    EgressAmbiguousOutcomeError,
    PayloadDigestMismatchError,
    PayloadTooLargeError,
    ProxyNetworkEnvironmentNotIsolatedError,
    SSRFProtectionError,
    StaleFencingTokenError,
    TargetReconciliationStateMismatchError,
    UnauthorizedQuarantineReleaseError,
    UnregisteredEndpointError,
    WorkerLeaseExpiredError,
    WorkerNotAuthorizedForActionError,
)
from proofrail.egress.reconciliation import (
    CredentialContainmentMissingError,
    GateReleaseEvidenceBundle,
    GateReleaseOutcome,
    verify_and_release_quarantined_gate,
)
from proofrail.egress.service import (
    ControlledEgressProxyService,
    DispatchRequest,
    DispatchResponse,
)
from proofrail.execution.worker_identity import validate_worker_instance_id
from proofrail.identity.permissions import Permission
from proofrail.infrastructure.database.session import (
    get_proxy_session_factory,
    set_session_tenant_context,
)

logger = get_logger(__name__)

router = APIRouter(prefix="/egress/v1", tags=["egress-proxy"])


class ReconcileGateRequest(BaseModel):
    """Quarantine reconciliation submission payload."""

    action_id: UUID
    tenant_id: UUID
    evidence_bundle: GateReleaseEvidenceBundle


def _reject_unauthenticated_fallback(principal: AuthenticatedPrincipal) -> None:
    """Fail closed on egress endpoints if dev fallback principal was injected without credentials."""
    if principal.principal_id == "dev-fallback-user":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Controlled egress proxy strictly requires explicit cryptographic authentication (no fallback principal allowed).",
        )


def _resolve_worker_instance_id(
    header_instance_id: str | None = None,
    payload_instance_id: str | None = None,
) -> str:
    """Resolve and validate the unique worker process instance identity (P0-01).

    Rejects conflicting header vs body worker_instance_id values to prevent impersonation.
    """
    hdr_val = (
        header_instance_id.strip() if header_instance_id and header_instance_id.strip() else None
    )
    body_val = (
        payload_instance_id.strip() if payload_instance_id and payload_instance_id.strip() else None
    )

    if hdr_val and body_val and hdr_val != body_val:
        raise WorkerNotAuthorizedForActionError(
            f"Conflicting worker instance identity: header '{hdr_val}' does not match request body '{body_val}'."
        )

    candidate = hdr_val or body_val
    if not candidate:
        raise WorkerInstanceIdentityError(
            "Worker instance identity is required. Provide 'X-Worker-Instance-ID' header or 'worker_instance_id' parameter."
        )

    return validate_worker_instance_id(candidate)


def get_credential_authority() -> DurableCredentialAuthority:
    """Dependency providing authoritative DurableCredentialAuthority."""
    return default_credential_authority


def get_evidence_authority() -> EvidenceAuthorityRegistry:
    """Dependency providing independent EvidenceAuthorityRegistry."""
    return default_evidence_authority


def get_egress_service(
    credential_authority: DurableCredentialAuthority = Depends(get_credential_authority),
) -> ControlledEgressProxyService:
    """Dependency providing ControlledEgressProxyService."""
    return ControlledEgressProxyService(
        registry=default_registry, credential_authority=credential_authority
    )


@router.post(
    "/dispatch",
    response_model=DispatchResponse,
    status_code=status.HTTP_200_OK,
    summary="Dispatch Outbound Mutation Through Controlled Egress Proxy",
)
async def dispatch_outbound_mutation(
    request: DispatchRequest,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_DISPATCH)),
    tenant_id: UUID = Depends(require_tenant_id),
    x_worker_instance_id: Annotated[str | None, Header(alias="X-Worker-Instance-ID")] = None,
    x_tenant_id: Annotated[str | None, Header(alias="X-Tenant-ID")] = None,
    service: ControlledEgressProxyService = Depends(get_egress_service),
) -> DispatchResponse:
    """Authenticate and transmit an outbound mutation across the physical proxy boundary (P0-01)."""
    _reject_unauthenticated_fallback(principal)

    # 1. Enforce agent-only execution dispatch (human users cannot directly dispatch physical mutations)
    if principal.principal_type != "agent":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Egress dispatch strictly requires authenticated worker agent credential (caller type: '{principal.principal_type}').",
        )

    # 2. Strict tenant binding: X-Tenant-ID and request body tenant_id are NEVER trusted for auth
    if x_tenant_id and x_tenant_id.strip() != str(tenant_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="X-Tenant-ID header does not match authenticated tenant.",
        )
    if request.tenant_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Request tenant_id '{request.tenant_id}' does not match authenticated tenant '{tenant_id}'.",
        )

    # 3. Resolve and validate worker instance identity
    try:
        instance_id = _resolve_worker_instance_id(
            header_instance_id=x_worker_instance_id,
            payload_instance_id=request.worker_instance_id,
        )
    except WorkerNotAuthorizedForActionError as err:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(err)) from err

    # 4. Bind authenticated worker agent identity, tenant, instance, and environment strictly
    bound_request = request.model_copy(
        update={
            "tenant_id": tenant_id,
            "worker_id": principal.principal_id,
            "worker_instance_id": instance_id,
        }
    )

    try:
        return await service.dispatch(
            bound_request,
            expected_environment_id=principal.environment_id,
            require_worker_id=True,
        )
    except (WorkerNotAuthorizedForActionError, WorkerLeaseExpiredError) as err:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(err)) from err
    except (
        StaleFencingTokenError,
        DispatchGateAdmissionRejectedError,
        ActiveTransmissionInProgressError,
    ) as err:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(err)) from err
    except DispatchGateRevokedError as err:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail=str(err)) from err
    except ActionQuarantinedAmbiguousError as err:
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail=str(err)) from err
    except (UnregisteredEndpointError, SSRFProtectionError, DisallowedRedirectError) as err:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(err)) from err
    except PayloadDigestMismatchError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err)) from err
    except PayloadTooLargeError as err:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail=str(err)
        ) from err
    except EgressAmbiguousOutcomeError as err:
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=str(err)) from err
    except (CredentialAuthorityUnavailableError, ExternalAdapterVerificationError) as err:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(err)
        ) from err
    except (
        CredentialExpiredError,
        AuthenticationError,
        TenantIsolationError,
        AuthorizationError,
    ) as err:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(err)) from err
    except Exception as exc:
        logger.exception("Unexpected error during egress dispatch: %s", exc)
        detail = (
            "Egress dispatch internal failure."
            if get_settings().environment in ("staging", "production")
            else f"Egress dispatch internal failure: {exc}"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail,
        ) from exc


@router.post(
    "/reconcile-gate",
    response_model=GateReleaseOutcome,
    status_code=status.HTTP_200_OK,
    summary="Release Quarantined Gate Via Authoritative 4-Part Evidence Bundle",
)
async def reconcile_quarantined_gate(
    payload: ReconcileGateRequest,
    principal: AuthenticatedPrincipal = Depends(require_permission(Permission.ACTIONS_RECOVER)),
    tenant_id: UUID = Depends(require_tenant_id),
    credential_authority: DurableCredentialAuthority = Depends(get_credential_authority),
    evidence_authority: EvidenceAuthorityRegistry = Depends(get_evidence_authority),
) -> GateReleaseOutcome:
    """Validate authoritative 4-part evidence bundle and release a quarantined dispatch gate (P0-02)."""
    _reject_unauthenticated_fallback(principal)

    # 1. Enforce human-operator-only authorization
    if principal.principal_type != "user":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Quarantine gate reconciliation strictly requires authenticated human operator authentication.",
        )

    # 2. Enforce admin or security_lead role in authenticated tenant
    effective_role = principal.get_role_for_tenant(tenant_id)
    if effective_role not in ("admin", "security_lead"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Quarantine release requires 'admin' or 'security_lead' role (principal holds '{effective_role}').",
        )

    # 3. Enforce tenant & action isolation across request and evidence bundle
    if payload.tenant_id != tenant_id or payload.evidence_bundle.tenant_id != tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Payload tenant '{payload.tenant_id}' does not match authenticated tenant '{tenant_id}'.",
        )
    if payload.action_id != payload.evidence_bundle.action_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Request action_id does not match evidence_bundle.action_id.",
        )

    # 4. Bind authenticated operator identity & role directly to transactional audit evidence
    audit = payload.evidence_bundle.transactional_audit
    if audit.operator_or_system_id != principal.principal_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Evidence bundle operator '{audit.operator_or_system_id}' does not match "
                f"authenticated operator '{principal.principal_id}'."
            ),
        )
    if audit.operator_role != effective_role:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Evidence bundle operator_role '{audit.operator_role}' does not match "
                f"authenticated role '{effective_role}'."
            ),
        )

    session_factory = get_proxy_session_factory()
    async with session_factory() as session:
        await set_session_tenant_context(session, tenant_id)
        try:
            outcome = await verify_and_release_quarantined_gate(
                session=session,
                action_id=payload.action_id,
                tenant_id=tenant_id,
                bundle=payload.evidence_bundle,
                credential_authority=credential_authority,
                evidence_authority=evidence_authority,
            )
            await session.commit()
            return outcome
        except (CredentialAuthorityUnavailableError, ExternalAdapterVerificationError) as err:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(err)
            ) from err
        except (ProxyNetworkEnvironmentNotIsolatedError, CredentialContainmentMissingError) as err:
            await session.rollback()
            raise HTTPException(
                status_code=status.HTTP_412_PRECONDITION_FAILED, detail=str(err)
            ) from err
        except TargetReconciliationStateMismatchError as err:
            await session.rollback()
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(err)) from err
        except UnauthorizedQuarantineReleaseError as err:
            await session.rollback()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(err)) from err
        except Exception as exc:
            await session.rollback()
            logger.exception("Unexpected error during gate reconciliation: %s", exc)
            detail = (
                "Gate reconciliation internal failure."
                if get_settings().environment in ("staging", "production")
                else f"Gate reconciliation failure: {exc}"
            )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=detail,
            ) from exc


@router.get("/health", status_code=status.HTTP_200_OK)
async def health_check() -> dict[str, str]:
    """Health check endpoint for the controlled egress proxy service."""
    return {"status": "HEALTHY", "service": "proofrail-egress-proxy"}


@asynccontextmanager
async def _proxy_lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    from proofrail.core.logging import configure_logging
    from proofrail.egress.capabilities import initialize_egress_runtime
    from proofrail.infrastructure.database.session import (
        close_database_engine,
        get_proxy_engine,
    )
    from proofrail.infrastructure.redis.client import close_redis_client, get_redis_client

    settings = get_settings()
    configure_logging(level=settings.log_level, environment=settings.environment)
    _ = get_proxy_engine()
    _ = get_redis_client()
    await initialize_egress_runtime(settings)
    try:
        yield
    finally:
        await close_database_engine()
        await close_redis_client()


def create_proxy_app() -> FastAPI:
    """Create dedicated physical standalone Controlled Egress Proxy ASGI application (P0-24)."""
    from proofrail.api.routes.health import router as health_router
    from proofrail.core.errors import ProofrailError, proofrail_error_handler
    from proofrail.observability.metrics import router as metrics_router

    proxy_app = FastAPI(
        title="PROOFRAIL Controlled Egress Proxy",
        version="0.1.0",
        lifespan=_proxy_lifespan,
    )
    proxy_app.add_exception_handler(ProofrailError, proofrail_error_handler)  # type: ignore[arg-type]
    proxy_app.include_router(health_router)
    proxy_app.include_router(metrics_router)
    proxy_app.include_router(router)
    return proxy_app


app = create_proxy_app()
