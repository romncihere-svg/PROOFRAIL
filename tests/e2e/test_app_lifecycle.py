"""End-to-end tests for FastAPI application lifecycle executing true lifespan hooks."""

import pytest
from httpx import ASGITransport, AsyncClient

import proofrail.infrastructure.database.session as db_session_module
import proofrail.infrastructure.redis.client as redis_client_module
from proofrail.main import create_app

pytestmark = pytest.mark.asyncio


async def test_full_application_lifespan() -> None:
    """Verify application startup executes, services initialize, requests succeed, and shutdown cleans up."""
    app = create_app()

    # Pre-condition
    await db_session_module.close_database_engine()
    await redis_client_module.close_redis_client()

    # Execute true application lifespan
    async with app.router.lifespan_context(app):
        assert db_session_module._async_engine is not None
        assert redis_client_module._redis_pool is not None

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            response = await client.get("/healthz")
            assert response.status_code == 200
            assert response.json() == {"status": "UP"}

            response = await client.get("/version")
            assert response.status_code == 200
            assert response.json()["service"] == "proofrail-core"

    # Post-condition
    assert db_session_module._async_engine is None
    assert redis_client_module._redis_pool is None
