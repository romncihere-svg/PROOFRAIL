"""PROOFRAIL Internal Authorization Secret Management.

Provides cryptographically random secret generation, secure database provisioning,
and active key rotation for internal authorization assertions.
"""

from __future__ import annotations

import secrets
from typing import Any
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession


def generate_auth_secret(byte_entropy: int = 32) -> str:
    """Generate a cryptographically secure, high-entropy authorization secret."""
    return secrets.token_hex(byte_entropy)


def generate_key_id(prefix: str = "key") -> str:
    """Generate a unique key identifier for secret rotation."""
    return f"{prefix}_{uuid4().hex[:12]}"


async def provision_internal_auth_secret(
    target: AsyncSession | AsyncConnection,
    key_id: str,
    secret: str,
    is_active: bool = True,
) -> None:
    """Provision an internal authorization secret into the database using migration/maintenance connection.

    Never accessible to runtime application role (proofrail_app) or authentication role (proofrail_auth).
    """
    if not key_id or not key_id.strip():
        raise ValueError("key_id cannot be empty")
    if not secret or len(secret) < 32:
        raise ValueError("secret must be at least 32 characters of high-entropy data")

    stmt = text("""
        INSERT INTO identity.internal_auth_secrets (key_id, secret, is_active, created_at)
        VALUES (:kid, :sec, :act, clock_timestamp())
        ON CONFLICT (key_id) DO UPDATE
        SET secret = EXCLUDED.secret,
            is_active = EXCLUDED.is_active,
            retired_at = CASE WHEN EXCLUDED.is_active THEN NULL ELSE clock_timestamp() END
    """)
    await target.execute(stmt, {"kid": key_id.strip(), "sec": secret.strip(), "act": is_active})


async def rotate_internal_auth_secret(
    target: AsyncSession | AsyncConnection,
    new_key_id: str,
    new_secret: str,
    retire_old_key_id: str | None = None,
    retire_all_other_keys: bool = False,
) -> None:
    """Rotate the active authorization secret.

    Supports graceful overlap: if neither retire_old_key_id nor retire_all_other_keys
    is specified, existing keys remain valid during the rotation deployment window.
    If retire_all_other_keys is True, all existing active keys other than new_key_id
    are deactivated atomically.
    If retire_old_key_id is specified, that key is explicitly retired and invalidated immediately.
    """
    # 1. Provision new active key
    await provision_internal_auth_secret(target, new_key_id, new_secret, is_active=True)

    # 2. Retire other keys if requested
    if retire_all_other_keys:
        stmt = text("""
            UPDATE identity.internal_auth_secrets
            SET is_active = false,
                retired_at = clock_timestamp()
            WHERE key_id != :new_kid AND is_active = true
        """)
        await target.execute(stmt, {"new_kid": new_key_id.strip()})
    elif retire_old_key_id:
        stmt = text("""
            UPDATE identity.internal_auth_secrets
            SET is_active = false,
                retired_at = clock_timestamp()
            WHERE key_id = :old_kid AND is_active = true
        """)
        await target.execute(stmt, {"old_kid": retire_old_key_id.strip()})


async def list_internal_auth_keys(
    target: AsyncSession | AsyncConnection,
) -> list[dict[str, Any]]:
    """Retrieve metadata for all internal authorization keys without exposing secret bytes."""
    stmt = text("""
        SELECT key_id, is_active, created_at, retired_at
        FROM identity.internal_auth_secrets
        ORDER BY created_at DESC
    """)
    res = await target.execute(stmt)
    return [
        {
            "key_id": str(row[0]),
            "is_active": bool(row[1]),
            "created_at": row[2].isoformat() if row[2] else None,
            "retired_at": row[3].isoformat() if row[3] else None,
        }
        for row in res.fetchall()
    ]


async def get_active_auth_key_ids(target: AsyncSession | AsyncConnection) -> list[str]:
    """Retrieve list of currently active authorization key IDs (for administrative/deployment audits)."""
    stmt = text("""
        SELECT key_id FROM identity.internal_auth_secrets
        WHERE is_active = true
        ORDER BY created_at DESC
    """)
    res = await target.execute(stmt)
    return [str(row[0]) for row in res.fetchall()]
