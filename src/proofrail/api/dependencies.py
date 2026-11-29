"""PROOFRAIL FastAPI common route and security dependencies."""

import inspect
from collections.abc import Callable
from dataclasses import replace
from typing import Any
from uuid import UUID

import redis.asyncio as aioredis
from fastapi import Cookie, Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.config import Settings, get_settings
from proofrail.core.context import (
    AuthenticatedPrincipal,
    get_authenticated_principal,
    set_authenticated_principal,
    set_current_tenant_id,
)
from proofrail.core.errors import (
    AuthenticationError,
    AuthorizationError,
    TenantIsolationError,
)
from proofrail.identity.permissions import (
    Permission,
    Role,
    check_permission,
)
from proofrail.identity.service import (
    authenticate_agent_api_key,
    authenticate_human_token,
    revalidate_tenant_membership,
)
from proofrail.infrastructure.database.session import get_auth_db_session, get_db_session
from proofrail.infrastructure.redis.client import get_redis_client


def get_application_settings() -> Settings:
    """Retrieve singleton settings dependency."""
    return get_settings()


async def get_redis() -> aioredis.Redis:
    """Retrieve async Redis client dependency."""
    return get_redis_client()


def _resolve_requested_tenant(
    principal: AuthenticatedPrincipal,
    request: Request | None,
) -> UUID:
    """Resolve active tenant ID strictly within the authenticated principal's memberships."""
    target_tenant = principal.primary_tenant_id
    if request is not None and "X-Tenant-ID" in request.headers:
        raw_header = request.headers["X-Tenant-ID"].strip()
        try:
            req_uuid = UUID(raw_header)
        except ValueError as err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Malformed X-Tenant-ID header: {raw_header}",
            ) from err
        if not principal.is_authorized_for_tenant(req_uuid):
            raise TenantIsolationError(
                f"Principal {principal.principal_id} is not authorized for requested tenant {req_uuid}"
            )
        target_tenant = req_uuid
    return target_tenant


def require_authenticated_principal(
    request: Request = None,  # type: ignore[assignment]
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
    proofrail_session: str | None = Cookie(default=None, alias="proofrail_session"),
    settings: Settings = Depends(get_application_settings),
    db: AsyncSession = Depends(get_auth_db_session),
    redis: aioredis.Redis = Depends(get_redis),
) -> Any:
    """Authenticate incoming request using Agent API Key, Human JWT Bearer, or HttpOnly cookie.

    Fails closed in production environments when credentials are missing, invalid,
    expired, or revoked.
    """
    # 0. Synchronous check for direct calls without HTTP request context (M0 compatibility)
    is_direct_sync_call = (
        request is None
        and (x_api_key is None or not isinstance(x_api_key, str))
        and (authorization is None or not isinstance(authorization, str))
        and (proofrail_session is None or not isinstance(proofrail_session, str))
    )
    if is_direct_sync_call:
        principal = get_authenticated_principal()
        if principal is not None:
            return principal
        if settings.environment in ("development", "testing") and settings.default_tenant_id:
            return AuthenticatedPrincipal(
                principal_id="dev-fallback-user",
                principal_type="user",
                primary_tenant_id=settings.default_tenant_id,
                authorized_tenants={settings.default_tenant_id},
            )
        raise TenantIsolationError(
            "Authentication required: Milestone 0 foundation fails closed in production without a validated principal"
        )

    async def _resolve() -> AuthenticatedPrincipal:
        # 1. Check if principal was already authenticated and attached to context
        existing_principal = get_authenticated_principal()
        if existing_principal is not None:
            return existing_principal

        client_ip = request.client.host if request and request.client else "unknown"

        # 2. Check X-API-Key header (Agent API key)
        if x_api_key:
            principal = await authenticate_agent_api_key(
                raw_key=x_api_key,
                db_session=db,
                redis_client=redis,
                client_ip=client_ip,
            )
            target_tenant = _resolve_requested_tenant(principal, request)
            set_authenticated_principal(principal)
            set_current_tenant_id(target_tenant)
            return principal

        # 3. Check Authorization header or HttpOnly session cookie
        bearer_or_cookie_token: str | None = None
        using_cookie = False
        if authorization:
            if not authorization.startswith("Bearer "):
                raise AuthenticationError("Invalid Authorization header scheme: Bearer expected")
            bearer_or_cookie_token = authorization[7:].strip()
            if not bearer_or_cookie_token:
                raise AuthenticationError("Authorization Bearer token is empty")
        elif proofrail_session and isinstance(proofrail_session, str):
            bearer_or_cookie_token = proofrail_session.strip()
            using_cookie = True

        if bearer_or_cookie_token:
            if (
                using_cookie
                and request is not None
                and request.method in ("POST", "PUT", "PATCH", "DELETE")
            ):
                has_csrf_hdr = bool(
                    request.headers.get("X-Requested-With")
                    or request.headers.get("X-Tenant-ID")
                    or "application/json" in request.headers.get("Content-Type", "").lower()
                )
                if not has_csrf_hdr:
                    raise AuthorizationError(
                        "Cookie-authenticated mutating requests require X-Requested-With / X-Tenant-ID header."
                    )

            if bearer_or_cookie_token.startswith("pr_") and not using_cookie:
                principal = await authenticate_agent_api_key(
                    raw_key=bearer_or_cookie_token,
                    db_session=db,
                    redis_client=redis,
                    client_ip=client_ip,
                )
                target_tenant = _resolve_requested_tenant(principal, request)
            else:
                principal = await authenticate_human_token(
                    token=bearer_or_cookie_token,
                    secret_key=settings.secret_key,
                    redis_client=redis,
                )

                target_tenant = _resolve_requested_tenant(principal, request)

                user_uuid = UUID(principal.principal_id)
                effective_role, _status = await revalidate_tenant_membership(
                    user_id=user_uuid,
                    tenant_id=target_tenant,
                    db_session=db,
                    redis_client=redis,
                )
                updated_tenant_roles = dict(principal.tenant_roles)
                updated_tenant_roles[target_tenant] = effective_role
                principal = replace(
                    principal,
                    role=effective_role,
                    tenant_roles=updated_tenant_roles,
                )

            set_authenticated_principal(principal)
            set_current_tenant_id(target_tenant)
            return principal

        # 4. Check for simulated principal in development or testing ONLY
        if settings.environment in ("development", "testing"):
            if settings.default_tenant_id:
                dev_principal = AuthenticatedPrincipal(
                    principal_id="dev-fallback-user",
                    principal_type="user",
                    primary_tenant_id=settings.default_tenant_id,
                    authorized_tenants={settings.default_tenant_id},
                    role="admin",
                )
                set_authenticated_principal(dev_principal)
                return dev_principal

        # In production and staging, fail closed immediately
        raise AuthenticationError(
            "Authentication required: missing or empty API key or Bearer token"
        )

    return _resolve()


inspect.markcoroutinefunction(require_authenticated_principal)


def require_tenant_id(
    x_tenant_id: str | None = Header(default=None, alias="X-Tenant-ID"),
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> UUID:
    """Validate and enforce presence of an authenticated tenant ID in the request context.

    Tenant context is derived strictly from the authenticated principal.
    Rejects client-controlled X-Tenant-ID unless the principal is a verified member of that tenant.
    """
    if x_tenant_id:
        try:
            requested_uuid = UUID(x_tenant_id)
        except ValueError as err:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Malformed X-Tenant-ID header: {x_tenant_id}",
            ) from err

        if not principal.is_authorized_for_tenant(requested_uuid):
            raise TenantIsolationError(
                f"Principal {principal.principal_id} is not authorized for requested tenant {x_tenant_id}"
            )

        set_current_tenant_id(requested_uuid)
        return requested_uuid

    derived_tenant = principal.primary_tenant_id
    set_current_tenant_id(derived_tenant)
    return derived_tenant


def require_permission(
    permission: str | Permission,
    target_environment_id: UUID | None = None,
) -> Callable[..., Any]:
    """Dependency factory enforcing that the authenticated principal possesses the required permission.

    Supports optional environment scoping: if target_environment_id is passed or an X-Environment-ID
    header is present on the incoming request, permission evaluation validates that the principal
    is authorized for that specific environment.
    """

    async def _permission_dependency(
        principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
        tenant_id: UUID = Depends(require_tenant_id),
        x_environment_id: str | None = Header(default=None, alias="X-Environment-ID"),
    ) -> AuthenticatedPrincipal:
        resolved_env_id: UUID | None = target_environment_id
        if resolved_env_id is None and x_environment_id:
            try:
                resolved_env_id = UUID(x_environment_id.strip())
            except ValueError as err:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Malformed X-Environment-ID header: {x_environment_id}",
                ) from err

        if not check_permission(
            principal,
            permission,
            target_tenant_id=tenant_id,
            target_environment_id=resolved_env_id,
        ):
            env_msg = f" for environment {resolved_env_id}" if resolved_env_id else ""
            raise AuthorizationError(
                f"Principal {principal.principal_id} lacks required permission: {permission}{env_msg}"
            )
        return principal

    return _permission_dependency


def require_role(
    *allowed_roles: str | Role,
) -> Callable[..., Any]:
    """Dependency factory enforcing that the authenticated human user holds one of the specified roles in the requested tenant."""
    expected_roles = {r.value if isinstance(r, Role) else r for r in allowed_roles}

    async def _role_dependency(
        principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
        tenant_id: UUID = Depends(require_tenant_id),
    ) -> AuthenticatedPrincipal:
        if principal.principal_type != "user":
            raise AuthorizationError("Operation strictly requires human operator authentication")
        active_role = principal.get_role_for_tenant(tenant_id)
        if not active_role or active_role not in expected_roles:
            raise AuthorizationError(
                f"Principal role '{active_role}' in tenant {tenant_id} does not satisfy required roles: {sorted(expected_roles)}"
            )
        return principal

    return _role_dependency


__all__ = [
    "get_application_settings",
    "require_authenticated_principal",
    "require_tenant_id",
    "require_permission",
    "require_role",
    "get_db_session",
    "get_redis",
    "AsyncSession",
]
