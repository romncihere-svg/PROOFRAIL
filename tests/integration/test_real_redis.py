"""Real Redis integration tests validating async connectivity, persistence, and health probes."""

import pytest

from proofrail.infrastructure.redis.client import (
    check_redis_health,
    close_redis_client,
    get_redis_client,
)

pytestmark = pytest.mark.asyncio


async def test_real_redis_operations() -> None:
    """Verify live Redis commands using the application client pool."""
    client = get_redis_client()

    # 1. Ping
    pong = await client.ping()
    assert pong is True

    # 2. Key-Value Write and Read
    test_key = "proofrail:test:integration_key"
    test_val = "fencing_token_42"
    await client.set(test_key, test_val, ex=10)

    read_val = await client.get(test_key)
    assert read_val == test_val

    # 3. Key TTL Verification
    ttl = await client.ttl(test_key)
    assert 0 < ttl <= 10

    # 4. Clean deletion
    del_count = await client.delete(test_key)
    assert del_count == 1

    # Cleanup client
    await close_redis_client()


async def test_real_redis_health_probe() -> None:
    """Verify check_redis_health() returns True and None against a running Redis instance."""
    is_healthy, error = await check_redis_health()
    assert is_healthy is True
    assert error is None
    await close_redis_client()
