"""PROOFRAIL API Middlewares.

Injects request correlation IDs, resolves authenticated principals, validates tenant
memberships, and binds contextvars for logging and Row-Level Security enforcement.
"""

from uuid import UUID, uuid4

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from proofrail.core.config import get_settings
from proofrail.core.context import (
    AuthenticatedPrincipal,
    clear_context,
    set_authenticated_principal,
    set_correlation_id,
    set_current_tenant_id,
)
from proofrail.core.logging import get_logger

logger = get_logger(__name__)


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Binds correlation ID and authentication-derived tenant context to contextvars."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        clear_context()
        settings = get_settings()

        # 1. Resolve or generate Correlation ID
        correlation_id = request.headers.get("X-Correlation-ID") or request.headers.get(
            "X-Request-ID"
        )
        if not correlation_id:
            correlation_id = str(uuid4())
        set_correlation_id(correlation_id)

        # 2. Authentication-Derived Principal Resolution
        # NOTE: Full cryptographic authentication (JWT, mTLS, SPIFFE) is scheduled for Milestone 1.
        # In Milestone 0, tenant context must NEVER be blindly trusted from client-controlled headers.
        principal: AuthenticatedPrincipal | None = None
        tenant_header = request.headers.get("X-Tenant-ID")
        has_credentials = bool(
            request.headers.get("X-API-Key") or request.headers.get("Authorization")
        )

        # In testing/development, a simulated principal can be provided via header or default
        # ONLY if no actual authentication credentials (API key or Bearer token) are supplied.
        if settings.environment in ("development", "testing") and not has_credentials:
            # Check for simulated authenticated principal header (used in tests)
            principal_header = request.headers.get("X-Authenticated-Principal")
            if principal_header:
                try:
                    # Format: principal_id:primary_tenant_id:authorized_tenant_1,authorized_tenant_2
                    parts = principal_header.split(":")
                    p_id = parts[0]
                    p_tenant = UUID(parts[1])
                    auth_tenants = (
                        {UUID(t) for t in parts[2].split(",")}
                        if len(parts) > 2 and parts[2]
                        else {p_tenant}
                    )
                    p_role = parts[3] if len(parts) > 3 and parts[3] else "admin"
                    principal = AuthenticatedPrincipal(
                        principal_id=p_id,
                        principal_type="user",
                        primary_tenant_id=p_tenant,
                        authorized_tenants=auth_tenants,
                        role=p_role,
                    )
                except Exception as err:
                    logger.warning("Malformed X-Authenticated-Principal header: %s", str(err))

            # If no explicit principal header was passed in dev/testing, use development tenant if available
            elif settings.default_tenant_id or tenant_header:
                dev_tenant = settings.default_tenant_id
                if tenant_header:
                    try:
                        dev_tenant = UUID(tenant_header)
                    except ValueError:
                        pass
                if dev_tenant:
                    principal = AuthenticatedPrincipal(
                        principal_id="dev-operator",
                        principal_type="user",
                        primary_tenant_id=dev_tenant,
                        authorized_tenants={dev_tenant}
                        | ({settings.default_tenant_id} if settings.default_tenant_id else set()),
                        role="admin",
                        tenant_roles={dev_tenant: "admin"},
                    )

        if principal is not None:
            set_authenticated_principal(principal)

            # Determine target tenant context
            target_tenant_id = principal.primary_tenant_id
            if tenant_header:
                try:
                    requested_tenant = UUID(tenant_header)
                    # SECURITY: Verify that principal is an authorized member of the requested tenant
                    if principal.is_authorized_for_tenant(requested_tenant):
                        target_tenant_id = requested_tenant
                    else:
                        logger.warning(
                            "SECURITY ALERT: Principal %s attempted unauthorized access to tenant %s",
                            principal.principal_id,
                            tenant_header,
                        )
                        # Reject unauthorized tenant selection
                        target_tenant_id = None  # type: ignore[assignment]
                except ValueError:
                    logger.warning("Invalid UUID in X-Tenant-ID header: %s", tenant_header)

            if target_tenant_id:
                set_current_tenant_id(target_tenant_id)
        else:
            # In production without an authenticated principal:
            # Client-supplied X-Tenant-ID is REJECTED and ignored.
            if tenant_header:
                logger.warning(
                    "SECURITY: Rejected unauthenticated X-Tenant-ID header [%s] in environment [%s]",
                    tenant_header,
                    settings.environment,
                )

        try:
            if (
                request.method in ("POST", "PUT", "PATCH", "DELETE")
                and request.cookies.get("proofrail_session")
                and not request.headers.get("Authorization")
                and not request.headers.get("X-API-Key")
            ):
                has_csrf = bool(
                    request.headers.get("X-Requested-With")
                    or request.headers.get("X-Tenant-ID")
                    or "application/json" in request.headers.get("Content-Type", "").lower()
                )
                if not has_csrf:
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": "CSRF_PROTECTION",
                            "detail": "Cookie-authenticated mutating requests require X-Requested-With / X-Tenant-ID / application/json.",
                        },
                    )
            response = await call_next(request)
            response.headers["X-Correlation-ID"] = correlation_id
            if principal and principal.primary_tenant_id:
                response.headers["X-Tenant-ID"] = str(principal.primary_tenant_id)
            return response
        finally:
            clear_context()
