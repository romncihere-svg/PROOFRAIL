"""Integration tests for FastAPI health and readiness endpoints."""

from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_healthz_endpoint(client: AsyncClient) -> None:
    """Verify Kubernetes liveness probe returns HTTP 200 UP."""
    response = await client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "UP"}
    assert "X-Correlation-ID" in response.headers


@pytest.mark.asyncio
async def test_livez_endpoint(client: AsyncClient) -> None:
    """Verify Kubernetes livez alias returns HTTP 200 UP."""
    response = await client.get("/livez")
    assert response.status_code == 200
    assert response.json() == {"status": "UP"}


@pytest.mark.asyncio
async def test_version_endpoint(client: AsyncClient) -> None:
    """Verify platform version and environment metadata endpoint."""
    response = await client.get("/version")
    assert response.status_code == 200
    data = response.json()
    assert data["version"] == "0.1.0"
    assert data["environment"] == "testing"
    assert data["service"] == "proofrail-core"


@pytest.mark.asyncio
async def test_readyz_healthy(client: AsyncClient) -> None:
    """Verify readiness probe returns HTTP 200 when database and redis are healthy."""
    with (
        patch(
            "proofrail.api.routes.health.check_database_health", new_callable=AsyncMock
        ) as mock_db,
        patch(
            "proofrail.api.routes.health.check_redis_health", new_callable=AsyncMock
        ) as mock_redis,
    ):
        mock_db.return_value = (True, None)
        mock_redis.return_value = (True, None)

        response = await client.get("/readyz")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "UP"
        assert data["components"]["database"]["status"] == "UP"
        assert data["components"]["redis"]["status"] == "UP"


@pytest.mark.asyncio
async def test_readyz_database_down(client: AsyncClient) -> None:
    """Verify readiness probe returns HTTP 503 when database is unavailable."""
    with (
        patch(
            "proofrail.api.routes.health.check_database_health", new_callable=AsyncMock
        ) as mock_db,
        patch(
            "proofrail.api.routes.health.check_redis_health", new_callable=AsyncMock
        ) as mock_redis,
    ):
        mock_db.return_value = (False, "Connection refused: postgres:5432")
        mock_redis.return_value = (True, None)

        response = await client.get("/readyz")
        assert response.status_code == 503
        data = response.json()
        assert data["status"] == "DOWN"
        assert data["components"]["database"]["status"] == "DOWN"
        assert "Connection refused" in data["components"]["database"]["error"]
        assert data["components"]["redis"]["status"] == "UP"


@pytest.mark.asyncio
async def test_readyz_redis_down(client: AsyncClient) -> None:
    """Verify readiness probe returns HTTP 503 when Redis is unavailable."""
    with (
        patch(
            "proofrail.api.routes.health.check_database_health", new_callable=AsyncMock
        ) as mock_db,
        patch(
            "proofrail.api.routes.health.check_redis_health", new_callable=AsyncMock
        ) as mock_redis,
    ):
        mock_db.return_value = (True, None)
        mock_redis.return_value = (False, "Redis connection timeout")

        response = await client.get("/readyz")
        assert response.status_code == 503
        data = response.json()
        assert data["status"] == "DOWN"
        assert data["components"]["database"]["status"] == "UP"
        assert data["components"]["redis"]["status"] == "DOWN"
