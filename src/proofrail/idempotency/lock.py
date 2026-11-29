"""Tier-1 Redis Atomic Fast-Locking, Fencing Lua Scripts & Ingress Freeze Gate (ADR 0005 / API Spec)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import redis.asyncio as aioredis

from proofrail.core.config import get_settings
from proofrail.core.errors import ProofrailError
from proofrail.core.logging import get_logger

logger = get_logger(__name__)

_INGRESS_FREEZE_REDIS_KEY = "proofrail:system:ingress_frozen"

_ACQUIRE_LOCK_LUA = """
local lock_key = KEYS[1]
local counter_key = KEYS[2]
local client_token = ARGV[1]
local ttl_ms = tonumber(ARGV[2])

if redis.call("set", lock_key, client_token, "NX", "PX", ttl_ms) then
    local token = redis.call("incr", counter_key)
    return {1, token}
else
    return {0, 0}
end
"""

_RENEW_LOCK_LUA = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("pexpire", KEYS[1], tonumber(ARGV[2]))
else
    return 0
end
"""

_RELEASE_LOCK_LUA = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
else
    return 0
end
"""


class IngressFreezeError(ProofrailError):
    """Raised when API ingress is frozen during controlled failover or counter re-seeding (HTTP 503)."""

    def __init__(self, reason: str | None = None) -> None:
        detail = reason or (
            "Platform is undergoing controlled primary failover and fencing counter synchronization. "
            "Ingress traffic is frozen. Retry after 10 seconds."
        )
        super().__init__(
            message=detail,
            code="INGRESS_FROZEN",
            status_code=503,
            detail=detail,
        )


@dataclass(frozen=True)
class Tier1LockLease:
    """Result of an atomic Tier-1 Redis fast-lock acquisition."""

    lock_key: str
    owner_token: str
    fencing_seq: int
    ttl_ms: int


class RedisFastLock:
    """Atomic Redis Lua Tier-1 fast-lock preventing thundering-herd DB contention."""

    def __init__(self, redis_client: aioredis.Redis, default_ttl_ms: int = 15000) -> None:
        self.redis = redis_client
        self.default_ttl_ms = default_ttl_ms

    @staticmethod
    def key_for(tenant_id: UUID | str, key_scope: str) -> str:
        """Build tenant-namespaced Redis lock key."""
        return f"lock:idem:{tenant_id}:{key_scope}"

    async def acquire(
        self,
        tenant_id: UUID | str,
        key_scope: str,
        ttl_ms: int | None = None,
    ) -> Tier1LockLease | None:
        """Atomically acquire Tier-1 lock; returns None if already held by an active caller."""
        lock_key = self.key_for(tenant_id, key_scope)
        counter_key = f"lock:idem:seq:{tenant_id}"
        owner_token = secrets.token_hex(16)
        effective_ttl = ttl_ms or self.default_ttl_ms

        try:
            res: Any = await self.redis.eval(
                _ACQUIRE_LOCK_LUA,
                2,
                lock_key,
                counter_key,
                owner_token,
                str(effective_ttl),
            )
        except Exception as exc:
            # Tier-1 Redis is an optimization over Tier-2 PostgreSQL UNIQUE/FOR UPDATE.
            # On Redis outage, fall through to authoritative PostgreSQL idempotency rather than false 409.
            logger.warning("Redis Tier-1 fast-lock unavailable; delegating to PostgreSQL: %s", exc)
            return Tier1LockLease(
                lock_key=lock_key,
                owner_token=owner_token,
                fencing_seq=0,
                ttl_ms=effective_ttl,
            )

        acquired = int(res[0]) == 1 if isinstance(res, (list, tuple)) and res else False
        if not acquired:
            return None
        return Tier1LockLease(
            lock_key=lock_key,
            owner_token=owner_token,
            fencing_seq=int(res[1]),
            ttl_ms=effective_ttl,
        )

    async def renew(self, lease: Tier1LockLease, ttl_ms: int | None = None) -> bool:
        """Extend an active lock TTL strictly if caller still owns the token."""
        effective_ttl = ttl_ms or lease.ttl_ms
        try:
            res: Any = await self.redis.eval(
                _RENEW_LOCK_LUA,
                1,
                lease.lock_key,
                lease.owner_token,
                str(effective_ttl),
            )
            return int(res) == 1
        except Exception as exc:
            logger.warning("Failed to renew Redis Tier-1 lock %s: %s", lease.lock_key, exc)
            return False

    async def release(self, lease: Tier1LockLease) -> bool:
        """Atomically release Tier-1 lock only when owner_token matches."""
        try:
            res: Any = await self.redis.eval(
                _RELEASE_LOCK_LUA,
                1,
                lease.lock_key,
                lease.owner_token,
            )
            return int(res) == 1
        except Exception as exc:
            logger.warning("Failed to release Redis Tier-1 lock %s: %s", lease.lock_key, exc)
            return False


async def is_ingress_frozen(redis_client: aioredis.Redis | None = None) -> tuple[bool, str | None]:
    """Check whether API ingress is frozen via Settings or Redis HA failover state."""
    settings = get_settings()
    if settings.ingress_frozen:
        return True, "Static configuration INGRESS_FROZEN enabled."

    if redis_client is None:
        return False, None
    try:
        val = await redis_client.get(_INGRESS_FREEZE_REDIS_KEY)
        if val is not None:
            reason = val.decode("utf-8") if isinstance(val, bytes) else str(val)
            return True, reason or "Controlled failover ingress freeze active."
    except Exception as exc:
        logger.warning("Unable to query Redis ingress freeze key: %s", exc)
    return False, None


async def set_ingress_frozen(
    redis_client: aioredis.Redis,
    *,
    frozen: bool,
    reason: str = "Controlled primary failover Gate 1 ingress freeze",
) -> None:
    """Enable or lift cluster-wide HTTP 503 ingress freeze flag in Redis."""
    if frozen:
        await redis_client.set(_INGRESS_FREEZE_REDIS_KEY, reason)
    else:
        await redis_client.delete(_INGRESS_FREEZE_REDIS_KEY)
