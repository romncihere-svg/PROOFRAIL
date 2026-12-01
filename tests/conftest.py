"""Pytest configuration, environment fixtures, and async test client setup."""

import os
from collections.abc import AsyncGenerator, Generator

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

# Set testing environment variables before importing application
os.environ["ENVIRONMENT"] = "testing"
os.environ["DEBUG"] = "true"
os.environ["LOG_LEVEL"] = "DEBUG"
os.environ["DATABASE_NAME"] = "proofrail_test"
os.environ["ENFORCE_TENANT_ISOLATION"] = "true"
os.environ["DEFAULT_TENANT_ID"] = "00000000-0000-0000-0000-000000000001"

from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import create_async_engine

from proofrail.core.config import get_settings
from proofrail.identity.secrets import provision_internal_auth_secret
from proofrail.main import create_app


@pytest.fixture(scope="session", autouse=True)
def ensure_test_auth_secret_provisioned() -> None:
    """Ensure proofrail_test database has the active internal authorization secret provisioned."""
    import asyncio

    from sqlalchemy import text

    async def _provision() -> None:
        settings = get_settings()
        # Ensure proofrail_recovery and proofrail_dispatcher roles exist and have database connect privileges
        try:
            admin_url = URL.create(
                "postgresql+asyncpg",
                username=os.environ.get("POSTGRES_ADMIN_USER", "postgres"),
                password=os.environ["POSTGRES_ADMIN_PASSWORD"],
                host=settings.database_host,
                port=settings.database_port,
                database=settings.database_name,
            ).render_as_string(hide_password=False)
            admin_engine = create_async_engine(admin_url, echo=False)
            async with admin_engine.begin() as admin_conn:
                await admin_conn.execute(
                    text(
                        """
                        DO $$
                        BEGIN
                            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_recovery') THEN
                                CREATE ROLE proofrail_recovery WITH
                                    LOGIN
                                    NOSUPERUSER
                                    NOCREATEDB
                                    NOCREATEROLE
                                    NOINHERIT
                                    NOREPLICATION
                                    NOBYPASSRLS
                                    PASSWORD 'proofrail_recovery_dev_pw';
                            END IF;
                            IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_dispatcher') THEN
                                CREATE ROLE proofrail_dispatcher WITH
                                    LOGIN
                                    NOSUPERUSER
                                    NOCREATEDB
                                    NOCREATEROLE
                                    NOINHERIT
                                    NOREPLICATION
                                    NOBYPASSRLS
                                    PASSWORD 'proofrail_dispatcher_dev_pw';
                            END IF;
                        END $$;
                        """
                    )
                )
                await admin_conn.execute(
                    text(
                        f"GRANT CONNECT ON DATABASE {settings.database_name} TO proofrail_recovery, proofrail_dispatcher"
                    )
                )
            await admin_engine.dispose()
        except Exception:
            pass

        url = settings.migration_database_url.replace(
            "postgresql+psycopg://", "postgresql+asyncpg://"
        )
        if "postgresql://" in url and "+asyncpg" not in url:
            url = url.replace("postgresql://", "postgresql+asyncpg://")
        engine = create_async_engine(url, echo=False)
        try:
            async with engine.begin() as conn:
                await provision_internal_auth_secret(
                    conn,
                    key_id=settings.internal_auth_key_id,
                    secret=settings.internal_auth_secret,
                    is_active=True,
                )
                res = await conn.execute(
                    text(
                        "SELECT is_active FROM identity.internal_auth_secrets WHERE key_id = :kid"
                    ),
                    {"kid": settings.internal_auth_key_id},
                )
                row = res.fetchone()
                if row is None:
                    raise RuntimeError(
                        f"Failed to provision internal auth secret: key_id '{settings.internal_auth_key_id}' not found"
                    )
                if not row[0]:
                    raise RuntimeError(
                        f"Internal auth secret for key_id '{settings.internal_auth_key_id}' is not active"
                    )
        finally:
            await engine.dispose()

        # Clean up any lingering dispatching actions from prior test runs
        try:
            clean_url = URL.create(
                "postgresql+asyncpg",
                username=os.environ.get("POSTGRES_ADMIN_USER", "postgres"),
                password=os.environ["POSTGRES_ADMIN_PASSWORD"],
                host=settings.database_host,
                port=settings.database_port,
                database=settings.database_name,
            ).render_as_string(hide_password=False)
            clean_engine = create_async_engine(clean_url, echo=False)
            async with clean_engine.begin() as clean_conn:
                await clean_conn.execute(
                    text(
                        "UPDATE execution.actions SET status = 'UNKNOWN', worker_id = NULL, lease_expires_at = NULL WHERE status = 'DISPATCHING'"
                    )
                )
                await clean_conn.execute(
                    text(
                        "UPDATE execution.dispatch_outbox SET status = 'AMBIGUOUS' WHERE status = 'DISPATCHING'"
                    )
                )
                await clean_conn.execute(
                    text(
                        "UPDATE execution.fencing_coordination SET cursor_tenant_id = NULL, current_token = 0 WHERE counter_name = 'lease_recovery_cursor'"
                    )
                )
            await clean_engine.dispose()
        except Exception:
            pass

    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    loop.run_until_complete(_provision())


@pytest.fixture(autouse=True)
def reset_settings_cache() -> Generator[None, None, None]:
    """Clear cached settings before each test."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def app() -> FastAPI:
    """Create a fresh FastAPI test application instance."""
    return create_app()


@pytest.fixture
async def client(app: FastAPI, request: pytest.FixtureRequest) -> AsyncGenerator[AsyncClient, None]:
    """Provide an asynchronous HTTP client bound to the FastAPI application."""
    transport = ASGITransport(app=app)
    default_headers: dict[str, str] = {}
    test_file = str(request.node.fspath).replace("\\", "/")
    if not test_file.endswith("test_worker_instance_identity.py"):
        default_headers["X-Worker-Instance-ID"] = "wrk-inst-test-suite"

    async with AsyncClient(
        transport=transport, base_url="http://testserver", headers=default_headers
    ) as test_client:
        yield test_client
