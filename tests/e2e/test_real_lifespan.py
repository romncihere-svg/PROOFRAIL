"""End-to-End integration test for FastAPI lifespan against real PostgreSQL and Redis dependencies.

Explicitly verifies:
1. Lifespan startup triggers database engine and Redis pool initialization.
2. Live Kubernetes readiness probe (/readyz) confirms health against running services.
3. Lifespan shutdown disposes database engine and closes Redis connections.
4. Lifespan cleanup executes properly even if an error is raised during application run.
"""

import pytest
from httpx import ASGITransport, AsyncClient

import proofrail.infrastructure.database.session as db_session_module
import proofrail.infrastructure.redis.client as redis_client_module
from proofrail.main import create_app

pytestmark = pytest.mark.asyncio


async def test_real_application_lifespan_startup_readiness_shutdown() -> None:
    """Verify true lifespan startup, live readiness probes, and graceful resource disposal."""
    app = create_app()

    # Pre-condition: ensure clean slate
    await db_session_module.close_database_engine()
    await redis_client_module.close_redis_client()
    assert db_session_module._async_engine is None
    assert redis_client_module._redis_pool is None

    # 1. Execute actual application lifespan startup sequence
    async with app.router.lifespan_context(app):
        # Verify startup initialized database engine and Redis connection pool
        assert db_session_module._async_engine is not None, (
            "Database engine must be initialized during lifespan startup"
        )
        assert redis_client_module._redis_pool is not None, (
            "Redis pool must be initialized during lifespan startup"
        )

        # Execute live HTTP requests within running lifespan
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            # Liveness probe
            res_live = await client.get("/livez")
            assert res_live.status_code == 200
            assert res_live.json() == {"status": "UP"}

            # Readiness probe against real live PostgreSQL and Redis services
            res_ready = await client.get("/readyz")
            assert res_ready.status_code == 200
            body = res_ready.json()
            assert body["status"] == "UP"
            assert body["components"]["database"]["status"] == "UP"
            assert body["components"]["database"]["error"] is None
            assert body["components"]["redis"]["status"] == "UP"
            assert body["components"]["redis"]["error"] is None

            # Version endpoint
            res_ver = await client.get("/version")
            assert res_ver.status_code == 200
            assert res_ver.json()["version"] == "0.1.0"

    # 2. Verify shutdown sequence disposed resources
    assert db_session_module._async_engine is None, (
        "Database engine must be disposed after lifespan shutdown"
    )
    assert redis_client_module._redis_client is None, (
        "Redis client must be disposed after lifespan shutdown"
    )
    assert redis_client_module._redis_pool is None, (
        "Redis pool must be disposed after lifespan shutdown"
    )


async def test_real_lifespan_cleanup_on_test_failure() -> None:
    """Verify lifespan shutdown cleanup executes even if an unhandled exception occurs in request handling."""
    app = create_app()

    # Pre-condition
    await db_session_module.close_database_engine()
    await redis_client_module.close_redis_client()

    with pytest.raises(RuntimeError, match="Simulated crash during execution"):
        async with app.router.lifespan_context(app):
            assert db_session_module._async_engine is not None
            assert redis_client_module._redis_pool is not None
            # Simulate failure during running state
            raise RuntimeError("Simulated crash during execution")

    # Verify shutdown guarantees cleanup occurred despite exception
    assert db_session_module._async_engine is None, "Database engine must be cleaned up on failure"
    assert redis_client_module._redis_client is None, "Redis client must be cleaned up on failure"
    assert redis_client_module._redis_pool is None, "Redis pool must be cleaned up on failure"
