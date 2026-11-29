"""Identity, Agent, and Membership Management API routes."""

from typing import Any
from uuid import UUID

import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.api.dependencies import (
    get_db_session,
    get_redis,
    require_authenticated_principal,
    require_permission,
    require_role,
    require_tenant_id,
)
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import AuthorizationError
from proofrail.identity.permissions import (
    AGENT_PROHIBITED_PERMISSIONS,
    ROLE_PERMISSIONS,
    Permission,
    Role,
)
from proofrail.identity.schemas import (
    AgentCreateRequest,
    AgentResponse,
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ApiKeyMetadataResponse,
    ApiKeyRevokeResponse,
    ApiKeyRotateResponse,
    InvitationCreateRequest,
    InvitationCreateResponse,
    MembershipAssignRequest,
    MembershipResponse,
    MembershipUpdateRequest,
    PermissionInspectResponse,
)
from proofrail.identity.service import (
    assign_tenant_membership,
    create_agent,
    create_agent_api_key,
    create_invitation,
    deactivate_user_globally,
    revoke_agent_api_key,
    revoke_invitation,
    revoke_tenant_user_membership,
    rotate_agent_api_key,
    update_membership_status,
)
from proofrail.infrastructure.database.models.identity import (
    Agent,
    ApiKey,
    Environment,
    Tenant,
    TenantMembership,
)

router = APIRouter(prefix="/identity", tags=["Identity & Credentials"])


# ---------------------------------------------------------------------------
# Agent Provisioning & Management
# ---------------------------------------------------------------------------


@router.post(
    "/agents",
    response_model=AgentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new AI Agent identity",
)
async def register_agent(
    payload: AgentCreateRequest,
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    _perm: AuthenticatedPrincipal = Depends(require_permission(Permission.AGENTS_CREATE)),
) -> Any:
    """Provision a new AI Agent for the active tenant. Restricted to human administrators."""
    await db.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    # Check if identity_urn is already registered
    existing_stmt = select(Agent).where(Agent.identity_urn == payload.identity_urn)
    existing_res = await db.execute(existing_stmt)
    if existing_res.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Agent with identity URN '{payload.identity_urn}' already exists",
        )

    # Validate environment if provided
    if payload.environment_id:
        env_stmt = select(Environment).where(
            Environment.id == payload.environment_id,
            Environment.tenant_id == tenant_id,
        )
        env_res = await db.execute(env_stmt)
        if env_res.scalar_one_or_none() is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Environment {payload.environment_id} not found under tenant {tenant_id}",
            )

    # Disallow agents from acquiring human-only permissions
    prohibited = set(payload.permissions) & AGENT_PROHIBITED_PERMISSIONS
    if prohibited:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Agents cannot be assigned human administrative permissions: {sorted(prohibited)}",
        )

    agent = await create_agent(
        name=payload.name,
        tenant_id=tenant_id,
        identity_urn=payload.identity_urn,
        framework=payload.framework,
        permissions=payload.permissions,
        db_session=db,
        environment_id=payload.environment_id,
        caller_principal=_perm,
    )
    await db.commit()
    return agent


@router.get(
    "/agents",
    response_model=list[AgentResponse],
    summary="List agents for active tenant",
)
async def list_agents(
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    _perm: AuthenticatedPrincipal = Depends(require_permission(Permission.AGENTS_READ)),
) -> Any:
    """List all AI agents registered under the active tenant."""
    stmt = select(Agent).where(Agent.tenant_id == tenant_id).order_by(Agent.created_at.desc())
    res = await db.execute(stmt)
    return res.scalars().all()


@router.get(
    "/agents/{agent_id}",
    response_model=AgentResponse,
    summary="Get AI agent details",
)
async def get_agent(
    agent_id: UUID,
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    _perm: AuthenticatedPrincipal = Depends(require_permission(Permission.AGENTS_READ)),
) -> Any:
    """Retrieve details for a specific AI agent."""
    stmt = select(Agent).where(Agent.id == agent_id, Agent.tenant_id == tenant_id)
    res = await db.execute(stmt)
    agent = res.scalar_one_or_none()
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent {agent_id} not found in active tenant",
        )
    return agent


# ---------------------------------------------------------------------------
# API Key Lifecycle (Creation, Listing, Rotation, Revocation)
# ---------------------------------------------------------------------------


@router.post(
    "/agents/{agent_id}/api-keys",
    response_model=ApiKeyCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue API key for an agent",
)
async def create_api_key(
    agent_id: UUID,
    payload: ApiKeyCreateRequest,
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    _perm: AuthenticatedPrincipal = Depends(require_permission(Permission.APIKEYS_CREATE)),
) -> Any:
    """Issue a new API key for an agent. Returns plaintext raw key ONCE."""
    # Verify agent belongs to active tenant
    agent_stmt = select(Agent).where(Agent.id == agent_id, Agent.tenant_id == tenant_id)
    agent_res = await db.execute(agent_stmt)
    agent = agent_res.scalar_one_or_none()
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent {agent_id} not found in active tenant",
        )

    # Scopes must not include human-only permissions
    requested_scopes = payload.scopes or agent.permissions
    prohibited = set(requested_scopes) & AGENT_PROHIBITED_PERMISSIONS
    if prohibited:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"API key cannot be granted human administrative permissions: {sorted(prohibited)}",
        )

    api_key, raw_secret = await create_agent_api_key(
        agent_id=agent.id,
        name=payload.name,
        scopes=requested_scopes,
        db_session=db,
        environment_id=payload.environment_id or agent.environment_id,
        expires_in_days=payload.expires_in_days,
        caller_principal=_perm,
    )
    await db.commit()

    return ApiKeyCreateResponse(
        id=api_key.id,
        tenant_id=api_key.tenant_id,
        agent_id=api_key.agent_id,
        environment_id=api_key.environment_id,
        key_prefix=api_key.key_prefix,
        name=api_key.name,
        scopes=api_key.scopes,
        raw_key=raw_secret,
        expires_at=api_key.expires_at,
        created_at=api_key.created_at,
    )


@router.get(
    "/agents/{agent_id}/api-keys",
    response_model=list[ApiKeyMetadataResponse],
    summary="List API keys for an agent",
)
async def list_agent_api_keys(
    agent_id: UUID,
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    _perm: AuthenticatedPrincipal = Depends(require_permission(Permission.APIKEYS_READ)),
) -> Any:
    """List metadata for all API keys belonging to an agent. Secrets are never exposed."""
    stmt = (
        select(ApiKey)
        .where(ApiKey.agent_id == agent_id, ApiKey.tenant_id == tenant_id)
        .order_by(ApiKey.created_at.desc())
    )
    res = await db.execute(stmt)
    return res.scalars().all()


@router.post(
    "/api-keys/{key_id}/rotate",
    response_model=ApiKeyRotateResponse,
    summary="Rotate an existing API key",
)
async def rotate_api_key(
    key_id: UUID,
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    _perm: AuthenticatedPrincipal = Depends(require_permission(Permission.APIKEYS_ROTATE)),
) -> Any:
    """Rotate an API key: creates a new active key and marks the old key revoked/superseded."""
    # Verify key belongs to active tenant
    key_stmt = select(ApiKey).where(ApiKey.id == key_id, ApiKey.tenant_id == tenant_id)
    key_res = await db.execute(key_stmt)
    old_key = key_res.scalar_one_or_none()
    if old_key is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"API key {key_id} not found in active tenant",
        )

    new_key, raw_new_key = await rotate_agent_api_key(
        key_id=key_id,
        db_session=db,
        caller_principal=_perm,
    )
    await db.commit()

    new_key_dto = ApiKeyCreateResponse(
        id=new_key.id,
        tenant_id=new_key.tenant_id,
        agent_id=new_key.agent_id,
        environment_id=new_key.environment_id,
        key_prefix=new_key.key_prefix,
        name=new_key.name,
        scopes=new_key.scopes,
        raw_key=raw_new_key,
        expires_at=new_key.expires_at,
        created_at=new_key.created_at,
    )

    return ApiKeyRotateResponse(
        new_key=new_key_dto,
        superseded_key_id=old_key.id,
    )


@router.delete(
    "/api-keys/{key_id}",
    response_model=ApiKeyRevokeResponse,
    summary="Revoke an API key",
)
async def revoke_api_key(
    key_id: UUID,
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    _perm: AuthenticatedPrincipal = Depends(require_permission(Permission.APIKEYS_REVOKE)),
) -> Any:
    """Immediately revoke an API key."""
    key_stmt = select(ApiKey).where(ApiKey.id == key_id, ApiKey.tenant_id == tenant_id)
    key_res = await db.execute(key_stmt)
    key = key_res.scalar_one_or_none()
    if key is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"API key {key_id} not found in active tenant",
        )

    revoked = await revoke_agent_api_key(key_id=key_id, db_session=db, caller_principal=_perm)
    await db.commit()
    return ApiKeyRevokeResponse(
        id=revoked.id,
        is_active=revoked.is_active,
        revoked_at=revoked.revoked_at,
    )


# ---------------------------------------------------------------------------
# Invitation & Membership Management
# ---------------------------------------------------------------------------


@router.post(
    "/invitations",
    response_model=InvitationCreateResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue a new user invitation",
)
async def create_user_invitation(
    payload: InvitationCreateRequest,
    tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    principal: AuthenticatedPrincipal = Depends(require_role(Role.ADMIN, Role.ORG_ADMIN)),
) -> Any:
    """Issue a cryptographically random, expiring invitation token. Restricted to administrators."""
    target_tid = payload.tenant_id or tenant_id
    if target_tid != tenant_id:
        caller_role = principal.get_role_for_tenant(tenant_id) or principal.role
        if caller_role != Role.ORG_ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-tenant invitation creation forbidden: requires org_admin privilege within the same organization",
            )
        await db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(target_tid)},
        )
        t_stmt = select(Tenant).where(Tenant.id == target_tid)
        t_res = await db.execute(t_stmt)
        target_tenant = t_res.scalar_one_or_none()
        if not target_tenant or target_tenant.organization_id != principal.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Target tenant {target_tid} does not belong to authorized organization {principal.organization_id}",
            )

    invitation, raw_token = await create_invitation(
        tenant_id=target_tid,
        email=payload.email,
        role=payload.role,
        invited_by_user_id=UUID(principal.principal_id),
        db_session=db,
        expires_in_days=payload.expires_in_days,
        caller_principal=principal,
    )
    return InvitationCreateResponse(
        id=invitation.id,
        tenant_id=invitation.tenant_id,
        email=invitation.email,
        role=invitation.role,
        invitation_token=raw_token,
        expires_at=invitation.expires_at,
        created_at=invitation.created_at,
    )


@router.post(
    "/invitations/{invitation_id}/revoke",
    summary="Revoke an invitation",
)
async def revoke_user_invitation(
    invitation_id: UUID,
    active_tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    principal: AuthenticatedPrincipal = Depends(require_role(Role.ADMIN, Role.ORG_ADMIN)),
) -> Any:
    """Revoke an active invitation before it is claimed or expired."""
    invitation = await revoke_invitation(
        invitation_id=invitation_id,
        db_session=db,
        caller_principal=principal,
        active_tenant_id=active_tenant_id,
    )
    return {
        "status": "revoked",
        "invitation_id": invitation.id,
        "is_revoked": invitation.is_revoked,
    }


@router.get(
    "/memberships",
    response_model=list[MembershipResponse],
    summary="List tenant memberships for current user",
)
async def list_user_memberships(
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
    db: AsyncSession = Depends(get_db_session),
) -> Any:
    """List all authorized tenant memberships and roles for the authenticated human user."""
    if principal.principal_type != "user":
        raise AuthorizationError("Memberships are applicable only to human user principals")

    user_uuid = UUID(principal.principal_id)
    authorized_tenants = list(principal.authorized_tenants or [principal.primary_tenant_id])
    results: list[MembershipResponse] = []

    for tid in authorized_tenants:
        await db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(tid)},
        )
        mem_stmt = (
            select(
                TenantMembership.id.label("membership_id"),
                TenantMembership.tenant_id,
                Tenant.name.label("tenant_name"),
                Tenant.slug.label("tenant_slug"),
                Tenant.organization_id,
                TenantMembership.role,
                TenantMembership.status,
            )
            .join(Tenant, Tenant.id == TenantMembership.tenant_id)
            .where(
                TenantMembership.user_id == user_uuid,
                TenantMembership.tenant_id == tid,
            )
        )
        mem_res = await db.execute(mem_stmt)
        for r in mem_res.mappings().all():
            results.append(
                MembershipResponse(
                    membership_id=r["membership_id"],
                    tenant_id=r["tenant_id"],
                    tenant_name=r["tenant_name"],
                    tenant_slug=r["tenant_slug"],
                    organization_id=r["organization_id"],
                    role=r["role"],
                    status=r["status"],
                    is_active=(r["status"] == "active"),
                )
            )

    return results


@router.post(
    "/memberships",
    response_model=MembershipResponse,
    summary="Assign or update tenant membership",
)
async def assign_membership_route(
    payload: MembershipAssignRequest,
    _tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    redis: aioredis.Redis = Depends(get_redis),
    _role: AuthenticatedPrincipal = Depends(require_role(Role.ADMIN, Role.ORG_ADMIN)),
) -> Any:
    """Provision or update a human user's membership and role in a tenant. Requires admin privileges."""
    target_tid = payload.tenant_id
    if target_tid != _tenant_id:
        caller_role = _role.get_role_for_tenant(_tenant_id) or _role.role
        if caller_role != Role.ORG_ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-tenant membership provisioning forbidden: requires org_admin privilege within the same organization",
            )
        await db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(target_tid)},
        )
        t_stmt = select(Tenant).where(Tenant.id == target_tid)
        t_res = await db.execute(t_stmt)
        target_tenant = t_res.scalar_one_or_none()
        if not target_tenant or target_tenant.organization_id != _role.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Target tenant {target_tid} does not belong to authorized organization {_role.organization_id}",
            )

    membership = await assign_tenant_membership(
        email=payload.email,
        tenant_id=payload.tenant_id,
        role=payload.role,
        db_session=db,
        redis_client=redis,
        full_name=payload.full_name,
        password=payload.password,
        caller_principal=_role,
    )

    tenant_stmt = select(Tenant).where(Tenant.id == payload.tenant_id)
    tenant_res = await db.execute(tenant_stmt)
    tenant = tenant_res.scalar_one()

    return MembershipResponse(
        membership_id=membership.id,
        tenant_id=tenant.id,
        tenant_name=tenant.name,
        tenant_slug=tenant.slug,
        organization_id=tenant.organization_id,
        role=membership.role,
        status=membership.status,
        is_active=(membership.status == "active"),
    )


@router.patch(
    "/memberships/{user_id}/{target_tenant_id}",
    response_model=MembershipResponse,
    summary="Update user tenant membership status or role",
)
async def update_membership_route(
    user_id: UUID,
    target_tenant_id: UUID,
    payload: MembershipUpdateRequest,
    _active_tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    redis: aioredis.Redis = Depends(get_redis),
    _role: AuthenticatedPrincipal = Depends(require_role(Role.ADMIN, Role.ORG_ADMIN)),
) -> Any:
    """Update role or status (active, suspended, revoked) of a user's membership. Requires admin privileges."""
    if target_tenant_id != _active_tenant_id:
        caller_role = _role.get_role_for_tenant(_active_tenant_id) or _role.role
        if caller_role != Role.ORG_ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-tenant membership update forbidden: requires org_admin privilege within the same organization",
            )
        await db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(target_tenant_id)},
        )
        t_stmt = select(Tenant).where(Tenant.id == target_tenant_id)
        t_res = await db.execute(t_stmt)
        target_tenant = t_res.scalar_one_or_none()
        if not target_tenant or target_tenant.organization_id != _role.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Target tenant {target_tenant_id} does not belong to authorized organization {_role.organization_id}",
            )

    membership = await update_membership_status(
        user_id=user_id,
        tenant_id=target_tenant_id,
        db_session=db,
        redis_client=redis,
        role=payload.role,
        status=payload.status,
        caller_principal=_role,
    )

    tenant_stmt = select(Tenant).where(Tenant.id == target_tenant_id)
    tenant_res = await db.execute(tenant_stmt)
    tenant = tenant_res.scalar_one()

    return MembershipResponse(
        membership_id=membership.id,
        tenant_id=tenant.id,
        tenant_name=tenant.name,
        tenant_slug=tenant.slug,
        organization_id=tenant.organization_id,
        role=membership.role,
        status=membership.status,
        is_active=(membership.status == "active"),
    )


@router.post(
    "/users/{user_id}/deactivate",
    summary="Deactivate user account or revoke tenant membership",
)
async def deactivate_user_route(
    user_id: UUID,
    active_tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    redis: aioredis.Redis = Depends(get_redis),
    principal: AuthenticatedPrincipal = Depends(require_role(Role.ADMIN, Role.ORG_ADMIN)),
) -> Any:
    """Deactivate user account (globally for org_admin) or revoke tenant membership (for tenant admin)."""
    caller_role = principal.get_role_for_tenant(active_tenant_id) or principal.role
    if caller_role == Role.ORG_ADMIN:
        user = await deactivate_user_globally(
            user_id=user_id,
            db_session=db,
            redis_client=redis,
            caller_principal=principal,
        )
        return {
            "status": "deactivated",
            "scope": "global",
            "user_id": user.id,
            "is_active": user.is_active,
        }
    else:
        membership = await revoke_tenant_user_membership(
            user_id=user_id,
            tenant_id=active_tenant_id,
            db_session=db,
            redis_client=redis,
            caller_principal=principal,
        )
        return {
            "status": "membership_revoked",
            "scope": "tenant",
            "user_id": user_id,
            "tenant_id": active_tenant_id,
            "membership_status": membership.status,
            "is_active": True,
        }


@router.post(
    "/users/{user_id}/deactivate-global",
    summary="Deactivate user account globally across all tenants",
)
async def deactivate_user_global_route(
    user_id: UUID,
    _active_tenant_id: UUID = Depends(require_tenant_id),
    db: AsyncSession = Depends(get_db_session),
    redis: aioredis.Redis = Depends(get_redis),
    principal: AuthenticatedPrincipal = Depends(require_role(Role.ORG_ADMIN)),
) -> Any:
    """Deactivate a human user account globally across all tenants. Restricted to organization administrators."""
    user = await deactivate_user_globally(
        user_id=user_id,
        db_session=db,
        redis_client=redis,
        caller_principal=principal,
    )
    return {
        "status": "deactivated",
        "scope": "global",
        "user_id": user.id,
        "is_active": user.is_active,
    }


# ---------------------------------------------------------------------------
# Permission Inspection
# ---------------------------------------------------------------------------


@router.get(
    "/permissions",
    response_model=PermissionInspectResponse,
    summary="Inspect effective permissions for current principal",
)
async def inspect_permissions(
    tenant_id: UUID = Depends(require_tenant_id),
    principal: AuthenticatedPrincipal = Depends(require_authenticated_principal),
) -> Any:
    """Inspect the effective permissions, role capabilities, and prohibited actions for the current principal."""
    if principal.principal_type == "agent":
        effective = sorted(principal.permissions)
        prohibited = sorted(AGENT_PROHIBITED_PERMISSIONS)
        role_name = None
    else:
        role_name = principal.get_role_for_tenant(tenant_id)
        role_perms = ROLE_PERMISSIONS.get(role_name, frozenset()) if role_name else frozenset()
        effective = sorted(role_perms)
        prohibited = []

    return PermissionInspectResponse(
        principal_id=principal.principal_id,
        principal_type=principal.principal_type,
        role=role_name,
        effective_permissions=effective,
        prohibited_permissions=prohibited,
    )
