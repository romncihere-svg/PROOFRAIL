"""PROOFRAIL Cryptographic and Authentication Engine.

Implements Argon2id password hashing, constant-time API key verification,
JWT session token generation, and secure key lifecycle helpers.
"""

import hashlib
import hmac
import json
import secrets
import string
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

# RFC 9106 recommended parameters for Argon2id (Option 2: t=3, m=64MB, p=4, h=32)
_ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MB
    parallelism=4,
    hash_len=32,
)


def hash_password(password: str) -> str:
    """Hash a plaintext human password using Argon2id."""
    if not password:
        raise ValueError("Password cannot be empty")
    return _ph.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Verify a human password against an Argon2id hash in constant time."""
    if not password or not password_hash:
        return False
    try:
        return _ph.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def generate_agent_api_key(
    is_production: bool = False,
) -> tuple[str, str, str]:
    """Generate a cryptographically random Agent API key.

    Returns:
        tuple[raw_key, key_prefix, key_hash]:
            raw_key: Complete secret to be displayed once to the caller.
            key_prefix: Unique public lookup prefix (16 chars).
            key_hash: Hexadecimal SHA-256 hash for secure storage.
    """
    env_tag = "live" if is_production else "test"
    short_chars = string.ascii_letters + string.digits
    short_id = "".join(secrets.choice(short_chars) for _ in range(8))
    key_prefix = f"pr_{env_tag}_{short_id}"

    secret_entropy = secrets.token_urlsafe(32)
    raw_key = f"{key_prefix}_{secret_entropy}"
    key_hash = hash_api_key(raw_key)

    return raw_key, key_prefix, key_hash


def hash_api_key(raw_key: str) -> str:
    """Compute the SHA-256 hex digest of a raw API key secret."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_api_key(raw_key: str, stored_hash: str) -> bool:
    """Constant-time verification of an API key against its stored hash."""
    if not raw_key or not stored_hash:
        return False
    computed_hash = hash_api_key(raw_key)
    return hmac.compare_digest(computed_hash, stored_hash)


def extract_api_key_prefix(raw_key: str) -> str | None:
    """Extract public lookup prefix from a formatted API key."""
    parts = raw_key.split("_")
    # Expected format: pr_{live|test}_{short_id}_{secret}
    if len(parts) >= 4 and parts[0] == "pr" and parts[1] in ("live", "test"):
        return f"{parts[0]}_{parts[1]}_{parts[2]}"
    return None


def create_access_token(
    user_id: UUID,
    email: str,
    role: str,
    tenant_id: UUID,
    organization_id: UUID | None,
    authorized_tenants: list[UUID],
    secret_key: str,
    expires_delta: timedelta | None = None,
    tenant_roles: dict[str, str] | None = None,
) -> tuple[str, str, datetime]:
    """Create a signed JWT session token for human authentication.

    Returns:
        tuple[token, jti, expires_at]
    """
    now = datetime.now(UTC)
    expiry = now + (expires_delta or timedelta(minutes=60))
    jti = str(uuid4())

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "role": role,
        "tenant_id": str(tenant_id),
        "org_id": str(organization_id) if organization_id else None,
        "auth_tenants": [str(t) for t in authorized_tenants],
        "tenant_roles": tenant_roles or {str(tenant_id): role},
        "principal_type": "user",
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expiry.timestamp()),
    }

    token = jwt.encode(payload, secret_key, algorithm="HS256")
    return token, jti, expiry


def decode_access_token(token: str, secret_key: str) -> dict[str, Any]:
    """Decode and validate a signed JWT session token."""
    return jwt.decode(
        token,
        secret_key,
        algorithms=["HS256"],
        options={"require": ["sub", "tenant_id", "exp", "jti"]},
    )


def generate_invitation_token() -> tuple[str, str]:
    """Generate a cryptographically random, high-entropy user invitation token.

    Returns:
        tuple[raw_token, token_hash]:
            raw_token: Secret delivery token presented once to invitee (e.g. pr_inv_...).
            token_hash: SHA-256 digest stored for single-use lookup.
    """
    token_entropy = secrets.token_urlsafe(36)
    raw_token = f"pr_inv_{token_entropy}"
    token_hash = hash_invitation_token(raw_token)
    return raw_token, token_hash


# Explicit set of UUID-valued parameters across all administrative operations
UUID_FIELDS: frozenset[str] = frozenset(
    {
        "agent_id",
        "environment_id",
        "invitation_id",
        "invited_by_user_id",
        "key_id",
        "org_id",
        "superseded_by_id",
        "tenant_id",
        "user_id",
    }
)


def _canonical_json(obj: Any) -> str:
    """Canonical JSON serialization matching PostgreSQL jsonb text representation.

    PostgreSQL jsonb orders object keys first by byte length, then lexicographically.
    Whitespace is standardized with ', ' between elements and ': ' between key and value.
    """
    if isinstance(obj, dict):
        sorted_keys = sorted(
            obj.keys(), key=lambda k: (len(str(k).encode("utf-8")), str(k).encode("utf-8"))
        )
        items = [
            f"{json.dumps(str(k), ensure_ascii=False)}: {_canonical_json(obj[k])}"
            for k in sorted_keys
        ]
        return "{" + ", ".join(items) + "}"
    if isinstance(obj, list):
        items = [_canonical_json(item) for item in obj]
        return "[" + ", ".join(items) + "]"
    return json.dumps(obj, ensure_ascii=False)


def hash_invitation_token(raw_token: str) -> str:
    """Compute the SHA-256 digest of a raw invitation token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def compute_operation_digest(action: str, params: dict[str, Any] | None = None) -> str:
    """Compute deterministic canonical operation digest over security-sensitive parameters.

    Formats alphabetically sorted key-value pairs separated by '|', normalizing
    UUIDs to lowercase, emails to lowercase stripped, timestamps to whole-second ISO-8601 UTC ('Z'),
    booleans to lowercase 'true'/'false', numbers to canonical strings, and JSON structures
    to sorted, whitespace-normalized strings matching PostgreSQL canonical jsonb format.
    """
    parts = [f"action={action}"]
    if params:
        for k in sorted(params.keys()):
            val = params[k]
            if val is None:
                v_str = ""
            elif isinstance(val, UUID):
                v_str = str(val).lower()
            elif isinstance(val, bool):
                v_str = "true" if val else "false"
            elif isinstance(val, (int, float)):
                v_str = str(val)
            elif isinstance(val, datetime):
                v_str = val.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
            elif isinstance(val, (list, dict)):
                v_str = _canonical_json(val)
            else:
                v_str = str(val).strip()
                if k == "email":
                    v_str = v_str.lower()
                elif k in UUID_FIELDS:
                    v_str = v_str.lower()
            parts.append(f"{k}={v_str}")
    canonical = "|".join(parts)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sign_admin_auth_payload(payload: str, secret_key: str) -> str:
    """Compute HMAC-SHA256 signature for internal authorization token payload."""
    return hmac.new(secret_key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_admin_auth_token(
    caller_principal: Any | None,
    action: str,
    operation_params: dict[str, Any] | None = None,
    target_tenant_id: UUID | None = None,
    target_org_id: UUID | None = None,
    secret_key: str | None = None,
    key_id: str | None = None,
    valid_seconds: int = 60,
) -> str:
    """Generate a short-lived cryptographically signed authorization assertion for database verification.

    Payload format: v2:key_id:caller_id:role:org_id:tenant_id:action:target_tenant_id:target_org_id:exp:nonce:digest
    Signature: HMAC-SHA256(payload, secret_key)
    Token format: {payload}.{signature}
    """
    if valid_seconds <= 0:
        raise ValueError(f"valid_seconds must be positive and non-zero (got {valid_seconds})")
    if valid_seconds > 60:
        raise ValueError(
            f"valid_seconds cannot exceed maximum allowed lifetime of 60 seconds (got {valid_seconds})"
        )

    from proofrail.core.config import get_settings

    cfg = get_settings()
    if secret_key is None:
        secret_key = cfg.internal_auth_secret
    if key_id is None:
        key_id = cfg.internal_auth_key_id

    if caller_principal is None:
        caller_id = "00000000-0000-0000-0000-000000000000"
        role = "bootstrap"
        org_id = ""
        tenant_id = ""
    else:
        caller_id = str(
            getattr(
                caller_principal,
                "principal_id",
                getattr(caller_principal, "id", "00000000-0000-0000-0000-000000000000"),
            )
        )
        role = getattr(caller_principal, "role", "admin")
        org_id = (
            str(caller_principal.organization_id)
            if getattr(caller_principal, "organization_id", None)
            else ""
        )
        tenant_id = (
            str(caller_principal.primary_tenant_id)
            if getattr(caller_principal, "primary_tenant_id", None)
            else ""
        )

    target_tid = str(target_tenant_id).lower() if target_tenant_id else ""
    target_oid = str(target_org_id).lower() if target_org_id else ""

    now_epoch = int(datetime.now(UTC).timestamp())
    exp_epoch = now_epoch + valid_seconds
    nonce = secrets.token_hex(16)
    digest = compute_operation_digest(action, operation_params)

    payload = (
        f"v2:{key_id}:{caller_id}:{role}:{org_id}:{tenant_id}:{action}:"
        f"{target_tid}:{target_oid}:{exp_epoch}:{nonce}:{digest}"
    )
    sig = sign_admin_auth_payload(payload, secret_key)
    return f"{payload}.{sig}"
