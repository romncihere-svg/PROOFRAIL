"""Authentication API routes for human operators."""

from typing import Any

import redis.asyncio as aioredis
from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.api.dependencies import (
    get_application_settings,
    get_redis,
    require_authenticated_principal,
)
from proofrail.core.config import Settings
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.identity.crypto import create_access_token
from proofrail.identity.schemas import (
    InvitationAcceptRequest,
    InvitationAcceptResponse,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
    PrincipalResponse,
    UserRegisterRequest,
)
from proofrail.identity.service import (
    accept_invitation,
    authenticate_human_credentials,
    revoke_session_token,
)
from proofrail.infrastructure.database.models.identity import Tenant
from proofrail.infrastructure.database.session import get_auth_db_session

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    status_code=status.HTTP_403_FORBIDDEN,
    summary="Public self-registration (Disabled)",
)
async def register_user(
    _payload: UserRegisterRequest,
) -> Any:
    """Public unauthenticated registration is strictly prohibited.

    Users cannot supply arbitrary tenant identifiers or roles anonymously.
    New accounts must be established by accepting an administrator-issued
    cryptographic invitation via POST /auth/invitations/accept, or by direct
    administrator provisioning via POST /identity/memberships.
    """
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            "Public self-registration without a verified invitation is prohibited. "
            "Users must claim an invitation via POST /auth/invitations/accept "
            "or be provisioned by an authorized tenant administrator."
        ),
    )


@router.post(
    "/invitations/accept",
    response_model=InvitationAcceptResponse,
    status_code=status.HTTP_200_OK,
    summary="Accept an invitation and establish account",
)
async def claim_invitation(
    payload: InvitationAcceptRequest,
    db: AsyncSession = Depends(get_auth_db_session),
    redis: aioredis.Redis = Depends(get_redis),
) -> Any:
    """Claim a single-use cryptographically random invitation token.

    Validates expiration, revocation, single-use race conditions, and binds
    the new user to the specific tenant and role authorized by the administrator.
    """
    user, membership = await accept_invitation(
        invitation_token=payload.invitation_token,
        full_name=payload.full_name,
        password=payload.password,
        db_session=db,
        redis_client=redis,
    )
    return InvitationAcceptResponse(
        user_id=user.id,
        tenant_id=membership.tenant_id,
        email=user.email,
        role=membership.role,
        status="accepted",
    )


@router.post(
    "/login",
    response_model=LoginResponse,
    summary="Human operator login",
)
async def login(
    payload: LoginRequest,
    response: Response,
    db: AsyncSession = Depends(get_auth_db_session),
    redis: aioredis.Redis = Depends(get_redis),
    settings: Settings = Depends(get_application_settings),
) -> Any:
    """Authenticate email and password using Argon2id via dedicated SECURITY DEFINER lookup.

    Sets an HttpOnly/SameSite=Strict session cookie (`proofrail_session`) and returns
    short-lived session metadata for browser and CLI clients.
    """
    user, authorized_tenants = await authenticate_human_credentials(
        email=payload.email,
        password=payload.password,
        db_session=db,
        redis_client=redis,
        tenant_id=payload.tenant_id,
    )

    active_tenant_id = payload.tenant_id or user.tenant_id
    tenant_roles_map = getattr(user, "_tenant_roles", {str(user.tenant_id): user.role})
    active_role = tenant_roles_map.get(str(active_tenant_id), user.role)

    # Find organization_id from active tenant
    tenant_stmt = select(Tenant.organization_id).where(Tenant.id == active_tenant_id)
    tenant_res = await db.execute(tenant_stmt)
    org_id = tenant_res.scalar_one_or_none()

    token, _jti, expiry = create_access_token(
        user_id=user.id,
        email=user.email,
        role=active_role,
        tenant_id=active_tenant_id,
        organization_id=org_id,
        authorized_tenants=authorized_tenants,
        secret_key=settings.secret_key,
        tenant_roles=tenant_roles_map,
    )

    response.set_cookie(
        key="proofrail_session",
        value=token,
        httponly=True,
        samesite="strict",
        secure=settings.environment in ("staging", "production"),
        max_age=settings.jwt_expiration_minutes * 60,
        path="/",
    )

    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_at=expiry,
        user_id=user.id,
        email=user.email,
        role=active_role,
        tenant_id=active_tenant_id,
        authorized_tenants=authorized_tenants,
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="Terminate human session",
)
async def logout(
    response: Response,
    authorization: str | None = Header(default=None, alias="Authorization"),
    proofrail_session: str | None = Cookie(default=None, alias="proofrail_session"),
    redis: aioredis.Redis = Depends(get_redis),
    settings: Settings = Depends(get_application_settings),
    _principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> Any:
    """Invalidate active session token (Bearer header or HttpOnly cookie) in Redis."""
    token: str | None = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:].strip()
    elif proofrail_session:
        token = proofrail_session.strip()
    if token:
        await revoke_session_token(token, settings.secret_key, redis)

    response.delete_cookie(key="proofrail_session", path="/")
    return LogoutResponse()


@router.get(
    "/me",
    response_model=PrincipalResponse,
    summary="Current authenticated identity",
)
async def get_current_user_profile(
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> Any:
    """Retrieve identity, tenant membership, and permissions of the active principal."""
    return PrincipalResponse(
        principal_id=principal.principal_id,
        principal_type=principal.principal_type,
        primary_tenant_id=principal.primary_tenant_id,
        authorized_tenants=list(principal.authorized_tenants),
        email=principal.email,
        role=principal.role,
        environment_id=principal.environment_id,
        organization_id=principal.organization_id,
        permissions=sorted(principal.permissions),
    )
