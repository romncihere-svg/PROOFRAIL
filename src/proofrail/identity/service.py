"""PROOFRAIL Identity and Authentication Services.

Implements database-backed and Redis-backed authentication pipelines for
AI agents (API keys) and human operators (Argon2id + JWT tokens) with
dedicated SECURITY DEFINER lookup procedures, multi-tenant memberships,
cryptographic invitations, and stale-session eviction.
"""

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import jwt
import redis.asyncio as aioredis
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import (
    AuthenticationError,
    AuthenticationServiceUnavailableError,
    AuthorizationError,
    RateLimitExceededError,
)
from proofrail.core.logging import get_logger
from proofrail.identity.crypto import (
    decode_access_token,
    extract_api_key_prefix,
    generate_admin_auth_token,
    generate_agent_api_key,
    generate_invitation_token,
    hash_invitation_token,
    hash_password,
    verify_api_key,
    verify_password,
)
from proofrail.identity.permissions import Role
from proofrail.infrastructure.database.models.identity import (
    Agent,
    ApiKey,
    Environment,
    Tenant,
    TenantMembership,
    User,
    UserInvitation,
)

logger = get_logger(__name__)

# Security constants
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_DURATION_MINUTES = 15
KEY_RATE_LIMIT_MAX_FAILURES = 10
KEY_RATE_LIMIT_WINDOW_SECONDS = 60
MEMBERSHIP_CACHE_TTL_SECONDS = 30


# ---------------------------------------------------------------------------
# AI Agent API Key Authentication
# ---------------------------------------------------------------------------


async def authenticate_agent_api_key(
    raw_key: str,
    db_session: AsyncSession,
    redis_client: aioredis.Redis,
    client_ip: str = "unknown",
) -> AuthenticatedPrincipal:
    """Authenticate an AI Agent request via API key.

    Enforces:
    1. Formatting and public prefix extraction.
    2. Redis-backed failure rate limiting per prefix/IP.
    3. Dedicated PostgreSQL SECURITY DEFINER lookup function (no caller-settable RLS bypass).
    4. Revocation and expiration verification.
    5. Active agent and tenant lifecycle check.
    6. Constant-time hash verification.
    7. Non-logging of secret material.
    """
    prefix = extract_api_key_prefix(raw_key)
    if not prefix:
        raise AuthenticationError("Malformed API key format: expected pr_{env}_{id}_{secret}")

    # Check failure rate limit in Redis (fail closed on Redis unavailability)
    rl_key = f"auth:ratelimit:agent:{prefix}:{client_ip}"
    try:
        failed_attempts_str = await redis_client.get(rl_key)
    except Exception as exc:
        logger.error("Redis failure rate-limit check unavailable during agent auth: %s", exc)
        raise AuthenticationServiceUnavailableError(
            "Authentication service unavailable: unable to verify API key rate limits"
        ) from exc
    if failed_attempts_str and int(failed_attempts_str) >= KEY_RATE_LIMIT_MAX_FAILURES:
        raise RateLimitExceededError("Too many failed API key authentication attempts. Throttled.")

    # Dedicated PostgreSQL SECURITY DEFINER lookup function
    fn_stmt = text("""
        SELECT id, tenant_id, agent_id, environment_id, key_prefix, key_hash,
               scopes, is_active, expires_at, revoked_at, agent_is_active, tenant_status
        FROM identity.lookup_api_key_by_prefix(:prefix)
    """)
    result = await db_session.execute(fn_stmt, {"prefix": prefix})
    key_row = result.mappings().first()

    if key_row is None:
        try:
            await redis_client.incr(rl_key)
            await redis_client.expire(rl_key, KEY_RATE_LIMIT_WINDOW_SECONDS)
        except Exception as exc:
            logger.warning("Redis failure increment failed during missing key check: %s", exc)
        raise AuthenticationError("Invalid API key")

    # Bind discovered tenant context to database session
    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(key_row["tenant_id"])},
    )

    # Verify lifecycle status: revocation
    if not key_row["is_active"] or key_row["revoked_at"] is not None:
        raise AuthenticationError("API key has been revoked")

    # Verify lifecycle status: expiration
    if key_row["expires_at"] is not None and key_row["expires_at"] < datetime.now(UTC):
        raise AuthenticationError("API key has expired")

    # Constant-time secret verification
    if not verify_api_key(raw_key, key_row["key_hash"]):
        try:
            await redis_client.incr(rl_key)
            await redis_client.expire(rl_key, KEY_RATE_LIMIT_WINDOW_SECONDS)
        except Exception as exc:
            logger.warning("Redis failure increment failed during secret check: %s", exc)
        raise AuthenticationError("Invalid API key secret")

    # Check associated agent status
    if not key_row["agent_is_active"]:
        raise AuthenticationError("Associated agent identity is deactivated")

    # Check tenant status
    if key_row["tenant_status"] != "active":
        raise AuthenticationError("Tenant account is not active")

    # Clear rate limit and update last used via SECURITY DEFINER function
    try:
        await redis_client.delete(rl_key)
    except Exception as exc:
        logger.warning("Redis rate-limit clear failed after valid agent auth: %s", exc)
    await db_session.execute(
        text("SELECT identity.record_api_key_last_used(:kid)"),
        {"kid": key_row["id"]},
    )
    await db_session.commit()

    agent_id = key_row["agent_id"]
    scopes_raw = key_row["scopes"]
    scopes_set = set(scopes_raw) if isinstance(scopes_raw, list) else set()

    return AuthenticatedPrincipal(
        principal_id=str(agent_id) if agent_id else str(key_row["id"]),
        principal_type="agent",
        primary_tenant_id=key_row["tenant_id"],
        authorized_tenants={key_row["tenant_id"]},
        permissions=scopes_set,
        environment_id=key_row["environment_id"],
    )


# ---------------------------------------------------------------------------
# Human Operator Authentication & Token Handling
# ---------------------------------------------------------------------------


async def authenticate_human_token(
    token: str,
    secret_key: str,
    redis_client: aioredis.Redis,
) -> AuthenticatedPrincipal:
    """Validate a human operator's JWT access token against cryptographic signature and revocation blacklist.

    Enforces fail-closed token revocation security:
    1. Signature must be cryptographically valid against secret_key.
    2. Expiration must not be in the past.
    3. Token must contain a valid, non-empty JTI claim; tokens without JTI are rejected.
    4. Revocation store (Redis) must be reachable and return confirmation of non-revocation.
    5. If Redis is unavailable, times out, or raises any error, authentication fails closed immediately.
    6. Revoked tokens are strictly rejected.
    7. Identity and tenant claims must be valid and conformant.
    """
    try:
        payload = decode_access_token(token, secret_key)
    except jwt.ExpiredSignatureError as err:
        raise AuthenticationError("Session token has expired") from err
    except jwt.InvalidSignatureError as err:
        raise AuthenticationError("Invalid session token signature") from err
    except jwt.MissingRequiredClaimError as err:
        raise AuthenticationError(f"Missing required claim in session token: {str(err)}") from err
    except jwt.PyJWTError as err:
        raise AuthenticationError(f"Invalid session token: {str(err)}") from err

    jti = payload.get("jti")
    if not jti or not isinstance(jti, str) or not jti.strip():
        raise AuthenticationError("Session token lacks valid jti claim for revocation check")

    if redis_client is None:
        raise AuthenticationServiceUnavailableError(
            "Authentication service unavailable: revocation store is unavailable"
        )

    blacklist_key = f"auth:blacklist:token:{jti.strip()}"
    try:
        is_revoked = await redis_client.get(blacklist_key)
    except (TimeoutError, aioredis.ConnectionError, aioredis.TimeoutError) as err:
        logger.error(
            "Redis connection/timeout error during token revocation check for jti %s: %s",
            jti,
            type(err).__name__,
        )
        raise AuthenticationServiceUnavailableError(
            "Authentication service unavailable: unable to verify token revocation status"
        ) from err
    except aioredis.RedisError as err:
        logger.error(
            "Redis command error during token revocation check for jti %s: %s",
            jti,
            type(err).__name__,
        )
        raise AuthenticationServiceUnavailableError(
            "Authentication service unavailable: unable to verify token revocation status"
        ) from err
    except Exception as err:
        logger.error(
            "Unexpected error during token revocation check for jti %s: %s",
            jti,
            type(err).__name__,
        )
        raise AuthenticationServiceUnavailableError(
            "Authentication service unavailable: unable to verify token revocation status"
        ) from err

    # Reject whenever Redis contains any non-None revocation marker (including b"", "", b"revoked", etc.)
    if is_revoked is not None:
        raise AuthenticationError("Session token has been revoked")

    user_id = payload.get("sub")
    tenant_id_raw = payload.get("tenant_id")
    if not user_id or not tenant_id_raw:
        raise AuthenticationError("Session token missing required identity claims")

    try:
        primary_tenant = UUID(str(tenant_id_raw))
    except (ValueError, TypeError) as err:
        raise AuthenticationError(f"Malformed tenant ID in session token: {tenant_id_raw}") from err

    auth_tenants = {UUID(t) for t in payload.get("auth_tenants", [])} | {primary_tenant}
    org_id = UUID(payload["org_id"]) if payload.get("org_id") else None

    raw_tenant_roles = payload.get("tenant_roles", {})
    tenant_roles: dict[UUID, str] = {}
    if isinstance(raw_tenant_roles, dict):
        for tid_str, r in raw_tenant_roles.items():
            try:
                tenant_roles[UUID(tid_str)] = r
            except (ValueError, TypeError):
                pass
    if primary_tenant not in tenant_roles and payload.get("role"):
        tenant_roles[primary_tenant] = payload["role"]

    return AuthenticatedPrincipal(
        principal_id=str(user_id),
        principal_type="user",
        primary_tenant_id=primary_tenant,
        authorized_tenants=auth_tenants,
        email=payload.get("email"),
        role=payload.get("role"),
        tenant_roles=tenant_roles,
        organization_id=org_id,
    )


async def authenticate_human_credentials(
    email: str,
    password: str,
    db_session: AsyncSession,
    redis_client: aioredis.Redis,
    tenant_id: UUID | None = None,
    client_ip: str = "unknown",
) -> tuple[User, list[UUID]]:
    """Authenticate human user email and Argon2id password via dedicated SECURITY DEFINER lookup.

    Enforces:
    1. Mandatory tenant_id to prevent cross-tenant user existence enumeration.
    2. Brute-force protection via database procedure and optional Redis rate-limiting.
    3. Zero caller-settable RLS bypass variables.
    4. Argon2id RFC 9106 constant-time verification.
    5. Real tenant membership retrieval from identity.tenant_memberships.
    """
    if tenant_id is None:
        raise AuthenticationError("Tenant ID is required for authentication")

    rl_key = f"auth:ratelimit:login:{email}:{client_ip}"
    if redis_client:
        try:
            failed_val = await redis_client.get(rl_key)
            if failed_val and int(failed_val) >= MAX_LOGIN_ATTEMPTS:
                raise RateLimitExceededError(
                    "Account locked temporarily due to consecutive failed logins. Try again in 15 minutes."
                )
        except (RateLimitExceededError, AuthenticationError):
            raise
        except Exception as err:
            logger.warning("Redis check failed during login rate-limit check: %s", str(err))

    # Dedicated PostgreSQL SECURITY DEFINER lookup function with mandatory tenant_id
    fn_stmt = text("""
        SELECT id, tenant_id, email, full_name, role, password_hash,
               failed_login_attempts, locked_until, is_active, tenant_status
        FROM identity.lookup_user_for_auth(:email, :tid)
    """)
    res = await db_session.execute(fn_stmt, {"email": email, "tid": tenant_id})
    user_row = res.mappings().first()

    if user_row is None:
        if redis_client:
            try:
                await redis_client.incr(rl_key)
                await redis_client.expire(rl_key, LOCKOUT_DURATION_MINUTES * 60)
            except Exception:
                pass
        raise AuthenticationError("Invalid email or password")

    # Bind discovered tenant context
    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(user_row["tenant_id"])},
    )

    now = datetime.now(UTC)
    if user_row["locked_until"] and user_row["locked_until"] > now:
        raise RateLimitExceededError(
            f"Account is locked until {user_row['locked_until'].isoformat()} UTC"
        )

    if not user_row["is_active"]:
        raise AuthenticationError("User account is deactivated")

    if user_row["tenant_status"] != "active":
        raise AuthenticationError("Tenant account is not active")

    # Verify password with Argon2id
    if not verify_password(password, user_row["password_hash"]):
        # Dedicated SECURITY DEFINER procedure computes lockout internally
        await db_session.execute(
            text("SELECT identity.record_user_login_attempt(:uid, :tid, false)"),
            {"uid": user_row["id"], "tid": user_row["tenant_id"]},
        )
        await db_session.commit()
        if redis_client:
            try:
                await redis_client.incr(rl_key)
                await redis_client.expire(rl_key, LOCKOUT_DURATION_MINUTES * 60)
            except Exception:
                pass
        raise AuthenticationError("Invalid email or password")

    # Reset failure tracking on success via dedicated SECURITY DEFINER procedure
    await db_session.execute(
        text("SELECT identity.record_user_login_attempt(:uid, :tid, true)"),
        {"uid": user_row["id"], "tid": user_row["tenant_id"]},
    )
    await db_session.commit()
    if redis_client:
        try:
            await redis_client.delete(rl_key)
        except Exception:
            pass

    # Query active tenant memberships via dedicated SECURITY DEFINER function
    m_stmt = text("""
        SELECT membership_id, tenant_id, tenant_name, tenant_slug, organization_id, role, status
        FROM identity.lookup_user_memberships(:uid)
    """)
    m_res = await db_session.execute(m_stmt, {"uid": user_row["id"]})
    memberships = m_res.mappings().all()
    authorized_tenants = [m["tenant_id"] for m in memberships if m.get("status") == "active"]
    if not authorized_tenants:
        authorized_tenants = [user_row["tenant_id"]]

    tenant_roles_map = {
        str(m["tenant_id"]): m["role"] for m in memberships if m.get("status") == "active"
    }
    if str(user_row["tenant_id"]) not in tenant_roles_map and user_row.get("role"):
        tenant_roles_map[str(user_row["tenant_id"])] = user_row["role"]

    # Load User model under active tenant context
    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(user_row["tenant_id"])},
    )
    u_stmt = select(User).where(User.id == user_row["id"])
    u_res = await db_session.execute(u_stmt)
    user = u_res.scalar_one()
    object.__setattr__(user, "_tenant_roles", tenant_roles_map)

    return user, authorized_tenants


# ---------------------------------------------------------------------------
# Authoritative Session Revalidation & Eviction
# ---------------------------------------------------------------------------


async def revalidate_tenant_membership(
    user_id: UUID,
    tenant_id: UUID,
    db_session: AsyncSession,
    redis_client: aioredis.Redis | None = None,
) -> tuple[str, str]:
    """Revalidate that a user account is active and holds an active membership in the target tenant.

    Performs authoritative database lookup via identity.lookup_user_membership on every protected request.
    Enforces zero-latency revocation:
    - User account deactivation immediately rejects any session token.
    - Membership revocation or suspension immediately rejects authorization.
    - Role changes take effect immediately for subsequent requests.
    - Operates reliably even if Redis invalidation fails or Redis is down.

    Returns:
        tuple[role, status]: The effective tenant role and membership status.

    Raises:
        AuthenticationError: If user account is deactivated or missing.
        AuthorizationError: If membership does not exist, is suspended, or is revoked.
    """
    # Authoritative check directly against PostgreSQL via SECURITY DEFINER function
    fn_stmt = text("""
        SELECT membership_id, tenant_id, role, status, user_is_active
        FROM identity.lookup_user_membership(:uid, :tid)
    """)
    res = await db_session.execute(fn_stmt, {"uid": user_id, "tid": tenant_id})
    row = res.mappings().first()

    if row is None:
        raise AuthorizationError(f"User {user_id} has no membership in tenant {tenant_id}")

    if not row["user_is_active"]:
        raise AuthenticationError("User account is deactivated")

    if row["status"] != "active":
        raise AuthorizationError(f"Tenant membership is {row['status']}")

    effective_role = row["role"]
    membership_status = row["status"]

    # Best-effort Redis sync if client is available
    if redis_client:
        try:
            cache_key = f"auth:membership:{user_id}:{tenant_id}"
            await redis_client.setex(
                cache_key,
                MEMBERSHIP_CACHE_TTL_SECONDS,
                f"{effective_role}:{membership_status}:true",
            )
        except Exception:
            pass

    return effective_role, membership_status


async def invalidate_user_membership_cache(
    user_id: UUID,
    tenant_id: UUID | None,
    redis_client: aioredis.Redis,
) -> None:
    """Evict membership and session cache entries in Redis immediately upon user/membership changes."""
    if tenant_id:
        await redis_client.delete(f"auth:membership:{user_id}:{tenant_id}")
    else:
        # Pattern-based eviction for all tenants
        keys = await redis_client.keys(f"auth:membership:{user_id}:*")
        if keys:
            await redis_client.delete(*keys)


async def revoke_session_token(
    token: str,
    secret_key: str,
    redis_client: aioredis.Redis,
) -> None:
    """Revoke a JWT token by adding its unique JTI to the Redis blacklist until its expiry."""
    try:
        payload = decode_access_token(token, secret_key)
        jti = payload.get("jti")
        exp = payload.get("exp")
        if jti and exp:
            now = int(datetime.now(UTC).timestamp())
            ttl = max(1, exp - now)
            await redis_client.setex(f"auth:blacklist:token:{jti}", ttl, "revoked")
    except Exception as err:
        logger.warning("Could not blacklist token: %s", str(err))


# ---------------------------------------------------------------------------
# Cryptographic Invitation Workflow
# ---------------------------------------------------------------------------
# Cross-Tenant Authorization Decision Helper
# ---------------------------------------------------------------------------

INTERNAL_BOOTSTRAP_TOKEN = "proofrail_internal_bootstrap_trusted_token"


async def enforce_target_tenant_authorization(
    caller_principal: AuthenticatedPrincipal,
    target_tenant_id: UUID,
    db_session: AsyncSession,
    required_role: str | Role = Role.ADMIN,
) -> None:
    """Validate that caller_principal is authorized to perform administrative actions on target_tenant_id.

    Enforces strict cross-tenant isolation and organization boundary rules (Fail-Closed):
    1. If caller_principal is absent/None, fail closed immediately with AuthorizationError.
    2. Agents are strictly prohibited from performing administrative operations.
    3. If caller has an authorized membership in target_tenant_id:
       - Caller's effective role for target_tenant_id must satisfy required_role.
    4. If caller does NOT have an authorized membership in target_tenant_id:
       - Caller must hold org_admin role.
       - Caller must belong to an organization (organization_id is not None).
       - target_tenant_id must exist and belong to the exact same organization_id.
    5. In all other cases, fail closed with AuthorizationError.
    """
    if caller_principal is None:
        raise AuthorizationError(
            "Authentication required: administrative operations require an authenticated principal"
        )

    if caller_principal.principal_type == "agent":
        raise AuthorizationError("AI Agents cannot perform administrative operations")

    expected_role_str = required_role.value if isinstance(required_role, Role) else required_role

    # Check if caller has membership in target_tenant_id
    if caller_principal.is_authorized_for_tenant(target_tenant_id):
        role_in_tenant = caller_principal.get_role_for_tenant(target_tenant_id)
        if role_in_tenant == Role.ORG_ADMIN.value:
            return
        if role_in_tenant == expected_role_str or (
            expected_role_str == Role.ADMIN.value
            and role_in_tenant in (Role.ADMIN.value, Role.ORG_ADMIN.value)
        ):
            return
        raise AuthorizationError(
            f"Principal role '{role_in_tenant}' in tenant {target_tenant_id} does not satisfy required role '{expected_role_str}'"
        )

    # Caller is NOT a member of target_tenant_id: check organization administrator privileges
    caller_global_role = caller_principal.role
    if caller_global_role != Role.ORG_ADMIN.value:
        raise AuthorizationError(
            f"Principal is not authorized for target tenant {target_tenant_id} "
            f"(cross-tenant administrative actions require org_admin)"
        )

    if not caller_principal.organization_id:
        raise AuthorizationError(
            "Organization administrator principal has no assigned organization_id"
        )

    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(target_tenant_id)},
    )
    t_stmt = select(Tenant).where(Tenant.id == target_tenant_id)
    t_res = await db_session.execute(t_stmt)
    target_tenant = t_res.scalar_one_or_none()
    if target_tenant is None:
        raise AuthorizationError(f"Target tenant {target_tenant_id} does not exist")

    if target_tenant.organization_id != caller_principal.organization_id:
        raise AuthorizationError(
            f"Target tenant {target_tenant_id} belongs to organization {target_tenant.organization_id}, "
            f"not caller's organization {caller_principal.organization_id}"
        )


async def create_invitation(
    tenant_id: UUID,
    email: str,
    role: str,
    invited_by_user_id: UUID,
    db_session: AsyncSession,
    caller_principal: AuthenticatedPrincipal,
    expires_in_days: int = 7,
) -> tuple[UserInvitation, str]:
    """Issue a cryptographically secure, single-use, expiring user invitation."""
    await enforce_target_tenant_authorization(
        caller_principal, tenant_id, db_session, required_role=Role.ADMIN
    )

    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )

    # Ensure tenant exists
    tenant_stmt = select(Tenant).where(Tenant.id == tenant_id)
    tenant_res = await db_session.execute(tenant_stmt)
    if tenant_res.scalar_one_or_none() is None:
        raise ValueError(f"Tenant {tenant_id} not found")

    raw_token, token_hash = generate_invitation_token()
    now = datetime.now(UTC)
    expires_at = now + timedelta(days=expires_in_days)
    inv_id = uuid4()

    operation_params = {
        "tenant_id": tenant_id,
        "invited_by_user_id": invited_by_user_id,
        "email": email,
        "role": role,
        "token_hash": token_hash,
        "expires_at": expires_at,
        "invitation_id": inv_id,
    }
    auth_token = generate_admin_auth_token(
        caller_principal,
        "create_invitation",
        operation_params=operation_params,
        target_tenant_id=tenant_id,
    )
    stmt = text("""
        SELECT id, tenant_id, email, role, expires_at, is_claimed, claimed_at,
               claimed_by_user_id, is_revoked, revoked_at, revoked_by_user_id,
               invited_by_user_id, created_at
        FROM identity.admin_create_invitation(
            :tid, :by_uid, :email, :role, :token_hash, :auth_token, :inv_id, :expires_at
        )
    """)
    res = await db_session.execute(
        stmt,
        {
            "tid": tenant_id,
            "by_uid": invited_by_user_id,
            "email": email,
            "role": role,
            "token_hash": token_hash,
            "auth_token": auth_token,
            "inv_id": inv_id,
            "expires_at": expires_at,
        },
    )
    row = res.mappings().first()
    if row is None:
        raise ValueError("Failed to create invitation via controlled procedure")

    await db_session.commit()

    invitation = UserInvitation(
        id=row["id"],
        tenant_id=row["tenant_id"],
        email=row["email"],
        role=row["role"],
        invitation_token_hash=token_hash,
        expires_at=row["expires_at"],
        is_claimed=row["is_claimed"],
        claimed_at=row["claimed_at"],
        claimed_by_user_id=row["claimed_by_user_id"],
        is_revoked=row["is_revoked"],
        revoked_at=row["revoked_at"],
        revoked_by_user_id=row["revoked_by_user_id"],
        invited_by_user_id=row["invited_by_user_id"],
        created_at=row["created_at"],
    )

    return invitation, raw_token


async def revoke_invitation(
    invitation_id: UUID,
    db_session: AsyncSession,
    caller_principal: AuthenticatedPrincipal,
    active_tenant_id: UUID | None = None,
) -> UserInvitation:
    """Revoke an outstanding user invitation via controlled database procedure."""
    if caller_principal is None:
        raise AuthorizationError(
            "Authentication required: administrative operations require an authenticated principal"
        )

    target_tid = active_tenant_id or caller_principal.primary_tenant_id
    if target_tid:
        await db_session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(target_tid)},
        )

    inv_stmt = select(UserInvitation).where(UserInvitation.id == invitation_id)
    inv_res = await db_session.execute(inv_stmt)
    invitation = inv_res.scalar_one_or_none()
    if invitation is None:
        raise ValueError(f"Invitation {invitation_id} not found")

    await enforce_target_tenant_authorization(
        caller_principal, invitation.tenant_id, db_session, required_role=Role.ADMIN
    )

    operation_params = {
        "invitation_id": invitation_id,
        "tenant_id": invitation.tenant_id,
    }
    auth_token = generate_admin_auth_token(
        caller_principal,
        "revoke_invitation",
        operation_params=operation_params,
        target_tenant_id=invitation.tenant_id,
    )
    stmt = text("SELECT identity.admin_revoke_invitation(:iid, :tid, :auth_token)")
    await db_session.execute(
        stmt,
        {
            "iid": invitation_id,
            "tid": invitation.tenant_id,
            "auth_token": auth_token,
        },
    )
    await db_session.commit()
    db_session.expunge(invitation)
    invitation.is_revoked = True
    return invitation


async def accept_invitation(
    invitation_token: str,
    full_name: str,
    password: str,
    db_session: AsyncSession,
    redis_client: aioredis.Redis,
) -> tuple[User, TenantMembership]:
    """Claim a single-use invitation token, provision/link user, and establish active tenant membership."""
    token_hash = hash_invitation_token(invitation_token)
    fn_stmt = text("""
        SELECT id, tenant_id, email, role, expires_at, is_claimed, is_revoked
        FROM identity.lookup_invitation_by_token_hash(:hash)
    """)
    res = await db_session.execute(fn_stmt, {"hash": token_hash})
    inv_row = res.mappings().first()

    if inv_row is None:
        raise AuthenticationError("Invalid invitation token")

    if inv_row["is_revoked"]:
        raise AuthenticationError("Invitation has been revoked")

    if inv_row["is_claimed"]:
        raise AuthenticationError("Invitation has already been claimed")

    if inv_row["expires_at"] < datetime.now(UTC):
        raise AuthenticationError("Invitation has expired")

    tenant_id: UUID = inv_row["tenant_id"]
    email: str = inv_row["email"]
    pwd_hash = hash_password(password)

    # Check if user already exists
    u_stmt = select(User.id).where(User.email == email)
    u_res = await db_session.execute(u_stmt)
    existing_uid = u_res.scalar_one_or_none()
    effective_uid = existing_uid or uuid4()

    # Atomically claim invitation, provision/update user, and establish membership via SECURITY DEFINER function
    claim_stmt = text("""
        SELECT identity.claim_user_invitation(
            :hash, :uid, :email, :tid, :name, :pwd
        )
    """)
    claim_res = await db_session.execute(
        claim_stmt,
        {
            "hash": token_hash,
            "uid": effective_uid,
            "email": email,
            "tid": tenant_id,
            "name": full_name,
            "pwd": pwd_hash,
        },
    )
    claimed = claim_res.scalar_one()
    if not claimed:
        await db_session.rollback()
        raise AuthenticationError("Invitation was already claimed or expired during processing")

    await db_session.commit()

    # Load User and TenantMembership models under tenant context
    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    user_stmt = select(User).where(User.id == effective_uid)
    user = (await db_session.execute(user_stmt)).scalar_one()

    mem_fn = text("SELECT tenant_id, role, status FROM identity.lookup_user_membership(:uid, :tid)")
    mem_res = await db_session.execute(mem_fn, {"uid": effective_uid, "tid": tenant_id})
    mem_row = mem_res.mappings().first()
    if mem_row:
        membership = TenantMembership(
            user_id=effective_uid,
            tenant_id=tenant_id,
            role=mem_row["role"],
            status=mem_row["status"],
        )
    else:
        membership = TenantMembership(
            user_id=effective_uid,
            tenant_id=tenant_id,
            role=inv_row["role"],
            status="active",
        )

    await invalidate_user_membership_cache(effective_uid, tenant_id, redis_client)
    return user, membership


# ---------------------------------------------------------------------------
# Membership Management
# ---------------------------------------------------------------------------


async def assign_tenant_membership(
    email: str,
    tenant_id: UUID,
    role: str,
    db_session: AsyncSession,
    redis_client: aioredis.Redis,
    caller_principal: AuthenticatedPrincipal,
    full_name: str | None = None,
    password: str | None = None,
) -> TenantMembership:
    """Assign or update a user's membership and role in a target tenant via controlled procedure."""
    await enforce_target_tenant_authorization(
        caller_principal, tenant_id, db_session, required_role=Role.ADMIN
    )

    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )

    tenant_stmt = select(Tenant).where(Tenant.id == tenant_id)
    tenant_res = await db_session.execute(tenant_stmt)
    if tenant_res.scalar_one_or_none() is None:
        raise ValueError(f"Target tenant {tenant_id} not found")

    # Check if user already exists to bind deterministic user_id
    u_stmt = select(User.id).where(User.email == email.lower().strip())
    u_res = await db_session.execute(u_stmt)
    existing_uid = u_res.scalar_one_or_none()
    effective_uid = existing_uid or uuid4()
    effective_name = full_name or email.split("@")[0]
    pwd_hash = hash_password(password) if password else None

    operation_params = {
        "tenant_id": tenant_id,
        "email": email,
        "full_name": effective_name,
        "role": role,
        "password_hash": pwd_hash,
        "user_id": effective_uid,
    }
    auth_token = generate_admin_auth_token(
        caller_principal,
        "assign_membership",
        operation_params=operation_params,
        target_tenant_id=tenant_id,
    )
    stmt = text("""
        SELECT user_id, membership_id
        FROM identity.admin_assign_membership(:tid, :email, :name, :role, :auth_token, :pwd, :uid)
    """)
    res = await db_session.execute(
        stmt,
        {
            "tid": tenant_id,
            "email": email,
            "name": effective_name,
            "role": role,
            "auth_token": auth_token,
            "pwd": pwd_hash,
            "uid": effective_uid,
        },
    )
    row = res.mappings().first()
    if row is None:
        raise ValueError("Failed to provision membership")

    await db_session.commit()

    mem_stmt = select(TenantMembership).where(TenantMembership.id == row["membership_id"])
    mem_res = await db_session.execute(mem_stmt)
    membership = mem_res.scalar_one()

    await invalidate_user_membership_cache(row["user_id"], tenant_id, redis_client)
    return membership


async def bootstrap_user(
    email: str,
    full_name: str,
    tenant_id: UUID,
    role: str,
    db_session: AsyncSession,
    redis_client: aioredis.Redis,
    password: str | None = None,
    *,
    bootstrap_token: str,
) -> tuple[User, TenantMembership]:
    """Dedicated internal bootstrap interface for provisioning initial users/admins during system setup.

    Requires explicit bootstrap_token matching INTERNAL_BOOTSTRAP_TOKEN.
    """
    if bootstrap_token != INTERNAL_BOOTSTRAP_TOKEN:
        raise AuthorizationError("Invalid internal bootstrap token")

    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )

    u_stmt = select(User.id).where(User.email == email.lower().strip())
    u_res = await db_session.execute(u_stmt)
    existing_uid = u_res.scalar_one_or_none()
    effective_uid = existing_uid or uuid4()
    pwd_hash = hash_password(password) if password else None

    operation_params = {
        "tenant_id": tenant_id,
        "email": email,
        "full_name": full_name,
        "role": role,
        "password_hash": pwd_hash,
        "user_id": effective_uid,
    }
    auth_token = generate_admin_auth_token(
        None,
        "assign_membership",
        operation_params=operation_params,
        target_tenant_id=tenant_id,
    )
    stmt = text("""
        SELECT user_id, membership_id
        FROM identity.admin_assign_membership(:tid, :email, :name, :role, :auth_token, :pwd, :uid)
    """)
    res = await db_session.execute(
        stmt,
        {
            "tid": tenant_id,
            "email": email,
            "name": full_name,
            "role": role,
            "auth_token": auth_token,
            "pwd": pwd_hash,
            "uid": effective_uid,
        },
    )
    row = res.mappings().first()
    if row is None:
        raise ValueError("Failed to bootstrap user")

    await db_session.commit()

    user_stmt = select(User).where(User.id == row["user_id"])
    user = (await db_session.execute(user_stmt)).scalar_one()

    mem_stmt = select(TenantMembership).where(TenantMembership.id == row["membership_id"])
    membership = (await db_session.execute(mem_stmt)).scalar_one()

    await invalidate_user_membership_cache(row["user_id"], tenant_id, redis_client)
    return user, membership


async def update_membership_status(
    user_id: UUID,
    tenant_id: UUID,
    db_session: AsyncSession,
    redis_client: aioredis.Redis,
    caller_principal: AuthenticatedPrincipal,
    role: str | None = None,
    status: str | None = None,
) -> TenantMembership:
    """Update role or status (active/suspended/revoked) of a tenant membership via controlled procedure."""
    await enforce_target_tenant_authorization(
        caller_principal, tenant_id, db_session, required_role=Role.ADMIN
    )

    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )

    mem_stmt = select(TenantMembership).where(
        TenantMembership.user_id == user_id,
        TenantMembership.tenant_id == tenant_id,
    )
    mem_res = await db_session.execute(mem_stmt)
    membership = mem_res.scalar_one_or_none()
    if membership is None:
        raise ValueError(f"Membership for user {user_id} in tenant {tenant_id} not found")

    operation_params = {
        "tenant_id": tenant_id,
        "user_id": user_id,
        "role": role,
        "status": status,
    }
    auth_token = generate_admin_auth_token(
        caller_principal,
        "update_membership_status",
        operation_params=operation_params,
        target_tenant_id=tenant_id,
    )
    stmt = text("""
        SELECT identity.admin_update_membership_status(:tid, :uid, :role, :status, :auth_token)
    """)
    await db_session.execute(
        stmt,
        {
            "tid": tenant_id,
            "uid": user_id,
            "role": role,
            "status": status,
            "auth_token": auth_token,
        },
    )
    await db_session.commit()

    db_session.expunge(membership)
    if status is not None:
        membership.status = status
    if role is not None:
        membership.role = role
    await invalidate_user_membership_cache(user_id, tenant_id, redis_client)
    return membership


async def revoke_tenant_user_membership(
    user_id: UUID,
    tenant_id: UUID,
    db_session: AsyncSession,
    redis_client: aioredis.Redis,
    caller_principal: AuthenticatedPrincipal,
) -> TenantMembership:
    """Revoke a user's membership in a specific tenant (tenant administrator operation).

    The user's global account (User.is_active) remains intact, allowing them to continue
    accessing other unrelated tenants. Only the membership for tenant_id is set to 'revoked'.
    """
    return await update_membership_status(
        user_id=user_id,
        tenant_id=tenant_id,
        db_session=db_session,
        redis_client=redis_client,
        caller_principal=caller_principal,
        status="revoked",
    )


async def deactivate_user_globally(
    user_id: UUID,
    db_session: AsyncSession,
    redis_client: aioredis.Redis,
    caller_principal: AuthenticatedPrincipal,
) -> User:
    """Deactivate a human user account globally across all tenants (organization administrator operation).

    Strictly restricted to organization administrators within their authorized organization boundary.
    Resolves member tenants directly within caller's organization boundary without unrestricted cross-tenant functions.
    Sets User.is_active = False and evicts all cached session and membership data via controlled procedure.
    """
    if caller_principal is None:
        raise AuthorizationError(
            "Authentication required: global user deactivation requires an authenticated principal"
        )
    if caller_principal.role != Role.ORG_ADMIN.value:
        raise AuthorizationError("Global user deactivation strictly requires org_admin privilege")
    if not caller_principal.organization_id:
        raise AuthorizationError(
            "Organization administrator principal has no assigned organization_id"
        )

    user_stmt = select(User).where(User.id == user_id)
    user_res = await db_session.execute(user_stmt)
    user = user_res.scalar_one_or_none()
    if user is None:
        raise AuthorizationError(f"Target user {user_id} not found in authorized tenant scopes")

    operation_params = {
        "user_id": user_id,
        "org_id": caller_principal.organization_id,
    }
    auth_token = generate_admin_auth_token(
        caller_principal,
        "deactivate_user_account",
        operation_params=operation_params,
        target_org_id=caller_principal.organization_id,
    )
    stmt = text("SELECT identity.admin_deactivate_user_account(:uid, :oid, :auth_token)")
    await db_session.execute(
        stmt,
        {
            "uid": user_id,
            "oid": caller_principal.organization_id,
            "auth_token": auth_token,
        },
    )
    await db_session.commit()
    db_session.expunge(user)
    user.is_active = False

    await invalidate_user_membership_cache(user_id, None, redis_client)
    return user


async def deactivate_user(
    user_id: UUID,
    db_session: AsyncSession,
    redis_client: aioredis.Redis,
    caller_principal: AuthenticatedPrincipal,
) -> User:
    """Deactivate a human user account, invalidating all sessions and memberships immediately."""
    return await deactivate_user_globally(
        user_id=user_id,
        db_session=db_session,
        redis_client=redis_client,
        caller_principal=caller_principal,
    )


# ---------------------------------------------------------------------------
# Agent and API Key Provisioning
# ---------------------------------------------------------------------------


async def create_agent(
    name: str,
    tenant_id: UUID,
    identity_urn: str,
    framework: str,
    permissions: list[str],
    db_session: AsyncSession,
    caller_principal: AuthenticatedPrincipal,
    environment_id: UUID | None = None,
) -> Agent:
    """Provision a new AI Agent identity via controlled procedure."""
    await enforce_target_tenant_authorization(
        caller_principal, tenant_id, db_session, required_role=Role.ADMIN
    )

    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(tenant_id)},
    )
    agent_id = uuid4()
    perms_json = permissions or []
    operation_params = {
        "agent_id": agent_id,
        "tenant_id": tenant_id,
        "environment_id": environment_id,
        "name": name,
        "identity_urn": identity_urn,
        "framework": framework or "custom",
        "permissions": perms_json,
    }
    auth_token = generate_admin_auth_token(
        caller_principal,
        "create_agent",
        operation_params=operation_params,
        target_tenant_id=tenant_id,
    )
    stmt = text("""
        SELECT id, tenant_id, environment_id, name, framework, identity_urn,
               permissions, is_active, created_at, updated_at
        FROM identity.admin_create_agent(
            :aid, :tid, :eid, :name, :urn, :framework, CAST(:perms AS jsonb), :auth_token
        )
    """)
    res = await db_session.execute(
        stmt,
        {
            "aid": agent_id,
            "tid": tenant_id,
            "eid": environment_id,
            "name": name,
            "urn": identity_urn,
            "framework": framework,
            "perms": json.dumps(permissions or []),
            "auth_token": auth_token,
        },
    )
    row = res.mappings().first()
    if row is None:
        raise ValueError("Failed to create agent via controlled procedure")

    await db_session.flush()

    agent = Agent(
        id=row["id"],
        tenant_id=row["tenant_id"],
        environment_id=row["environment_id"],
        name=row["name"],
        framework=row["framework"],
        identity_urn=row["identity_urn"],
        permissions=row["permissions"],
        is_active=row["is_active"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )
    return agent


async def create_agent_api_key(
    agent_id: UUID,
    name: str,
    scopes: list[str],
    db_session: AsyncSession,
    caller_principal: AuthenticatedPrincipal,
    environment_id: UUID | None = None,
    expires_in_days: int | None = 90,
) -> tuple[ApiKey, str]:
    """Create a new API key for an agent. Returns (ApiKey, raw_secret_displayed_once)."""
    if caller_principal is None:
        raise AuthorizationError(
            "Authentication required: administrative operations require an authenticated principal"
        )

    agent_stmt = select(Agent).where(Agent.id == agent_id)
    agent_res = await db_session.execute(agent_stmt)
    agent = agent_res.scalar_one_or_none()
    if agent is None:
        raise ValueError(f"Agent {agent_id} not found")

    await enforce_target_tenant_authorization(
        caller_principal, agent.tenant_id, db_session, required_role=Role.ADMIN
    )

    is_prod = False
    if environment_id:
        env_stmt = select(Environment).where(
            Environment.id == environment_id,
            Environment.tenant_id == agent.tenant_id,
        )
        env_res = await db_session.execute(env_stmt)
        env = env_res.scalar_one_or_none()
        if env and env.is_production:
            is_prod = True

    raw_key, prefix, key_hash = generate_agent_api_key(is_production=is_prod)
    now = datetime.now(UTC)
    expires_at = now + timedelta(days=expires_in_days) if expires_in_days else None

    key_id = uuid4()
    scopes_json = scopes or agent.permissions or []
    operation_params = {
        "key_id": key_id,
        "agent_id": agent.id,
        "tenant_id": agent.tenant_id,
        "environment_id": environment_id or agent.environment_id,
        "name": name,
        "key_prefix": prefix,
        "key_hash": key_hash,
        "scopes": scopes_json,
        "expires_at": expires_at,
    }
    auth_token = generate_admin_auth_token(
        caller_principal,
        "create_agent_api_key",
        operation_params=operation_params,
        target_tenant_id=agent.tenant_id,
    )
    stmt = text("""
        SELECT id, tenant_id, agent_id, environment_id, key_prefix, name,
               scopes, is_active, expires_at, revoked_at, superseded_by_id,
               last_used_at, created_at
        FROM identity.admin_create_agent_api_key(
            :kid, :aid, :tid, :eid, :name, :pfx, :khash, CAST(:scopes AS jsonb), :exp, :auth_token
        )
    """)
    res = await db_session.execute(
        stmt,
        {
            "kid": key_id,
            "aid": agent.id,
            "tid": agent.tenant_id,
            "eid": environment_id or agent.environment_id,
            "name": name,
            "pfx": prefix,
            "khash": key_hash,
            "scopes": json.dumps(scopes or agent.permissions or []),
            "exp": expires_at,
            "auth_token": auth_token,
        },
    )
    row = res.mappings().first()
    if row is None:
        raise ValueError("Failed to create agent API key via controlled procedure")

    await db_session.flush()

    api_key = ApiKey(
        id=row["id"],
        tenant_id=row["tenant_id"],
        agent_id=row["agent_id"],
        environment_id=row["environment_id"],
        key_prefix=row["key_prefix"],
        key_hash=key_hash,
        name=row["name"],
        scopes=row["scopes"],
        is_active=row["is_active"],
        expires_at=row["expires_at"],
        revoked_at=row["revoked_at"],
        superseded_by_id=row["superseded_by_id"],
        last_used_at=row["last_used_at"],
        created_at=row["created_at"],
    )

    return api_key, raw_key


async def bootstrap_agent_api_key(
    agent_id: UUID,
    name: str,
    scopes: list[str],
    db_session: AsyncSession,
    environment_id: UUID | None = None,
    expires_in_days: int | None = 90,
    *,
    bootstrap_token: str,
) -> tuple[ApiKey, str]:
    """Dedicated internal bootstrap interface for provisioning initial Agent API keys during system setup.

    Requires explicit bootstrap_token matching INTERNAL_BOOTSTRAP_TOKEN.
    """
    if bootstrap_token != INTERNAL_BOOTSTRAP_TOKEN:
        raise AuthorizationError("Invalid internal bootstrap token")

    agent_stmt = select(Agent).where(Agent.id == agent_id)
    agent_res = await db_session.execute(agent_stmt)
    agent = agent_res.scalar_one_or_none()
    if agent is None:
        raise ValueError(f"Agent {agent_id} not found")

    await db_session.execute(
        text("SELECT set_config('app.current_tenant_id', :tid, true)"),
        {"tid": str(agent.tenant_id)},
    )

    is_prod = False
    if environment_id:
        env_stmt = select(Environment).where(
            Environment.id == environment_id,
            Environment.tenant_id == agent.tenant_id,
        )
        env_res = await db_session.execute(env_stmt)
        env = env_res.scalar_one_or_none()
        if env and env.is_production:
            is_prod = True

    raw_key, prefix, key_hash = generate_agent_api_key(is_production=is_prod)
    now = datetime.now(UTC)
    expires_at = now + timedelta(days=expires_in_days) if expires_in_days else None

    key_id = uuid4()
    scopes_json = scopes or agent.permissions or []
    operation_params = {
        "key_id": key_id,
        "agent_id": agent.id,
        "tenant_id": agent.tenant_id,
        "environment_id": environment_id or agent.environment_id,
        "name": name,
        "key_prefix": prefix,
        "key_hash": key_hash,
        "scopes": scopes_json,
        "expires_at": expires_at,
    }
    auth_token = generate_admin_auth_token(
        None,
        "create_agent_api_key",
        operation_params=operation_params,
        target_tenant_id=agent.tenant_id,
    )
    stmt = text("""
        SELECT id, tenant_id, agent_id, environment_id, key_prefix, name,
               scopes, is_active, expires_at, revoked_at, superseded_by_id,
               last_used_at, created_at
        FROM identity.admin_create_agent_api_key(
            :kid, :aid, :tid, :eid, :name, :pfx, :khash, CAST(:scopes AS jsonb), :exp, :auth_token
        )
    """)
    res = await db_session.execute(
        stmt,
        {
            "kid": key_id,
            "aid": agent.id,
            "tid": agent.tenant_id,
            "eid": environment_id or agent.environment_id,
            "name": name,
            "pfx": prefix,
            "khash": key_hash,
            "scopes": json.dumps(scopes or agent.permissions or []),
            "exp": expires_at,
            "auth_token": auth_token,
        },
    )
    row = res.mappings().first()
    if row is None:
        raise ValueError("Failed to bootstrap agent API key via controlled procedure")

    await db_session.flush()

    api_key = ApiKey(
        id=row["id"],
        tenant_id=row["tenant_id"],
        agent_id=row["agent_id"],
        environment_id=row["environment_id"],
        key_prefix=row["key_prefix"],
        key_hash=key_hash,
        name=row["name"],
        scopes=row["scopes"],
        is_active=row["is_active"],
        expires_at=row["expires_at"],
        revoked_at=row["revoked_at"],
        superseded_by_id=row["superseded_by_id"],
        last_used_at=row["last_used_at"],
        created_at=row["created_at"],
    )

    return api_key, raw_key


async def rotate_agent_api_key(
    key_id: UUID,
    db_session: AsyncSession,
    caller_principal: AuthenticatedPrincipal,
    expires_in_days: int | None = 90,
) -> tuple[ApiKey, str]:
    """Rotate an existing API key, creating a new key and marking the old key superseded."""
    if caller_principal is None:
        raise AuthorizationError(
            "Authentication required: administrative operations require an authenticated principal"
        )

    if caller_principal.primary_tenant_id:
        await db_session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(caller_principal.primary_tenant_id)},
        )

    key_stmt = select(ApiKey).where(ApiKey.id == key_id)
    key_res = await db_session.execute(key_stmt)
    old_key = key_res.scalar_one_or_none()
    if old_key is None:
        raise ValueError(f"API key {key_id} not found")

    await enforce_target_tenant_authorization(
        caller_principal, old_key.tenant_id, db_session, required_role=Role.ADMIN
    )

    if not old_key.agent_id:
        raise ValueError("Cannot rotate an orphan API key without an associated agent")

    # Create replacement key
    new_key, raw_new_key = await create_agent_api_key(
        agent_id=old_key.agent_id,
        name=f"{old_key.name} (Rotated)",
        scopes=old_key.scopes,
        db_session=db_session,
        caller_principal=caller_principal,
        environment_id=old_key.environment_id,
        expires_in_days=expires_in_days,
    )

    # Mark old key superseded and revoked via controlled procedure
    operation_params = {
        "key_id": old_key.id,
        "tenant_id": old_key.tenant_id,
        "superseded_by_id": new_key.id,
    }
    auth_token = generate_admin_auth_token(
        caller_principal,
        "revoke_api_key",
        operation_params=operation_params,
        target_tenant_id=old_key.tenant_id,
    )
    stmt = text("SELECT identity.admin_revoke_api_key(:kid, :tid, :auth_token, :sup_id)")
    await db_session.execute(
        stmt,
        {
            "kid": old_key.id,
            "tid": old_key.tenant_id,
            "auth_token": auth_token,
            "sup_id": new_key.id,
        },
    )
    await db_session.commit()

    return new_key, raw_new_key


async def revoke_agent_api_key(
    key_id: UUID,
    db_session: AsyncSession,
    caller_principal: AuthenticatedPrincipal,
) -> ApiKey:
    """Immediately revoke an API key via controlled database procedure."""
    if caller_principal is None:
        raise AuthorizationError(
            "Authentication required: administrative operations require an authenticated principal"
        )

    if caller_principal.primary_tenant_id:
        await db_session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": str(caller_principal.primary_tenant_id)},
        )

    key_stmt = select(ApiKey).where(ApiKey.id == key_id)
    key_res = await db_session.execute(key_stmt)
    key = key_res.scalar_one_or_none()
    if key is None:
        raise ValueError(f"API key {key_id} not found")

    await enforce_target_tenant_authorization(
        caller_principal, key.tenant_id, db_session, required_role=Role.ADMIN
    )

    operation_params = {
        "key_id": key_id,
        "tenant_id": key.tenant_id,
        "superseded_by_id": None,
    }
    auth_token = generate_admin_auth_token(
        caller_principal,
        "revoke_api_key",
        operation_params=operation_params,
        target_tenant_id=key.tenant_id,
    )
    stmt = text("SELECT identity.admin_revoke_api_key(:kid, :tid, :auth_token, NULL)")
    await db_session.execute(stmt, {"kid": key_id, "tid": key.tenant_id, "auth_token": auth_token})
    await db_session.commit()
    db_session.expunge(key)
    key.is_active = False
    return key
