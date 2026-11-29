"""Integration tests for Redis client connection pool and health checks."""

from unittest.mock import AsyncMock, patch

import pytest

from proofrail.infrastructure.redis.client import (
    check_redis_health,
    close_redis_client,
    get_redis_client,
    get_redis_pool,
)


@pytest.mark.asyncio
async def test_redis_client_initialization_and_cleanup() -> None:
    """Verify Redis pool and client lifecycle."""
    pool = get_redis_pool()
    assert pool is not None

    client = get_redis_client()
    assert client is not None

    await close_redis_client()


@pytest.mark.asyncio
async def test_redis_health_check_success() -> None:
    """Verify check_redis_health returns True on successful ping."""
    with patch("redis.asyncio.Redis.ping", new_callable=AsyncMock) as mock_ping:
        mock_ping.return_value = True
        is_healthy, error = await check_redis_health()
        assert is_healthy is True
        assert error is None


@pytest.mark.asyncio
async def test_redis_health_check_failure() -> None:
    """Verify check_redis_health returns False and error string on exception."""
    with patch("redis.asyncio.Redis.ping", new_callable=AsyncMock) as mock_ping:
        mock_ping.side_effect = ConnectionRefusedError("Connection refused")
        is_healthy, error = await check_redis_health()
        assert is_healthy is False
        assert "Connection refused" in str(error)
