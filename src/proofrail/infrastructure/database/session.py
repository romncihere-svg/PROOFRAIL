"""PROOFRAIL SQLAlchemy 2.x asynchronous database engine, session factory, and tenant isolation."""

from collections.abc import AsyncGenerator
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from proofrail.core.config import get_settings
from proofrail.core.context import get_current_tenant_id
from proofrail.core.errors import TenantIsolationError
from proofrail.core.logging import get_logger

logger = get_logger(__name__)

_async_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None
_auth_async_engine: AsyncEngine | None = None
_auth_session_factory: async_sessionmaker[AsyncSession] | None = None
_recovery_async_engine: AsyncEngine | None = None
_recovery_session_factory: async_sessionmaker[AsyncSession] | None = None
_dispatcher_async_engine: AsyncEngine | None = None
_dispatcher_session_factory: async_sessionmaker[AsyncSession] | None = None
_proxy_async_engine: AsyncEngine | None = None
_proxy_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    """Retrieve or initialize the singleton AsyncEngine."""
    global _async_engine
    if _async_engine is None:
        settings = get_settings()
        connect_args = {}
        if "postgresql" in settings.async_database_url:
            # Server settings for PostgreSQL connections
            connect_args = {
                "server_settings": {
                    "application_name": "proofrail_api",
                }
            }

        _async_engine = create_async_engine(
            settings.async_database_url,
            pool_size=settings.database_pool_size,
            max_overflow=settings.database_max_overflow,
            pool_timeout=settings.database_pool_timeout,
            pool_recycle=settings.database_pool_recycle,
            echo=settings.database_echo,
            connect_args=connect_args,
        )
        logger.info("Initialized AsyncEngine for database: %s", settings.database_name)
    return _async_engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Retrieve or initialize the singleton session factory."""
    global _session_factory
    if _session_factory is None:
        engine = get_engine()
        _session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _session_factory


def get_auth_engine() -> AsyncEngine:
    """Retrieve or initialize the dedicated pre-authentication AsyncEngine (proofrail_auth role)."""
    global _auth_async_engine
    if _auth_async_engine is None:
        settings = get_settings()
        connect_args = {}
        if "postgresql" in settings.auth_database_url:
            connect_args = {
                "server_settings": {
                    "application_name": "proofrail_auth",
                }
            }

        _auth_async_engine = create_async_engine(
            settings.auth_database_url,
            pool_size=settings.database_pool_size,
            max_overflow=settings.database_max_overflow,
            pool_timeout=settings.database_pool_timeout,
            pool_recycle=settings.database_pool_recycle,
            echo=settings.database_echo,
            connect_args=connect_args,
        )
        logger.info(
            "Initialized Auth AsyncEngine for database: %s (role: proofrail_auth)",
            settings.database_name,
        )
    return _auth_async_engine


def get_auth_session_factory() -> async_sessionmaker[AsyncSession]:
    """Retrieve or initialize the dedicated pre-authentication session factory."""
    global _auth_session_factory
    if _auth_session_factory is None:
        engine = get_auth_engine()
        _auth_session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _auth_session_factory


def get_recovery_engine() -> AsyncEngine:
    """Retrieve or initialize the dedicated recovery AsyncEngine (proofrail_recovery role)."""
    global _recovery_async_engine
    if _recovery_async_engine is None:
        settings = get_settings()
        connect_args = {}
        if "postgresql" in settings.recovery_database_url:
            connect_args = {
                "server_settings": {
                    "application_name": "proofrail_recovery",
                }
            }

        _recovery_async_engine = create_async_engine(
            settings.recovery_database_url,
            pool_size=settings.database_pool_size,
            max_overflow=settings.database_max_overflow,
            pool_timeout=settings.database_pool_timeout,
            pool_recycle=settings.database_pool_recycle,
            echo=settings.database_echo,
            connect_args=connect_args,
        )
        logger.info(
            "Initialized Recovery AsyncEngine for database: %s (role: proofrail_recovery)",
            settings.database_name,
        )
    return _recovery_async_engine


def get_recovery_session_factory() -> async_sessionmaker[AsyncSession]:
    """Retrieve or initialize the dedicated recovery session factory."""
    global _recovery_session_factory
    if _recovery_session_factory is None:
        engine = get_recovery_engine()
        _recovery_session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _recovery_session_factory


def get_dispatcher_engine() -> AsyncEngine:
    """Retrieve or initialize the dedicated dispatcher AsyncEngine (proofrail_dispatcher role)."""
    global _dispatcher_async_engine
    if _dispatcher_async_engine is None:
        settings = get_settings()
        connect_args = {}
        if "postgresql" in settings.dispatcher_database_url:
            connect_args = {
                "server_settings": {
                    "application_name": "proofrail_dispatcher",
                }
            }

        _dispatcher_async_engine = create_async_engine(
            settings.dispatcher_database_url,
            pool_size=settings.database_pool_size,
            max_overflow=settings.database_max_overflow,
            pool_timeout=settings.database_pool_timeout,
            pool_recycle=settings.database_pool_recycle,
            echo=settings.database_echo,
            connect_args=connect_args,
        )
        logger.info(
            "Initialized Dispatcher AsyncEngine for database: %s (role: proofrail_dispatcher)",
            settings.database_name,
        )
    return _dispatcher_async_engine


def get_dispatcher_session_factory() -> async_sessionmaker[AsyncSession]:
    """Retrieve or initialize the dedicated dispatcher session factory."""
    global _dispatcher_session_factory
    if _dispatcher_session_factory is None:
        engine = get_dispatcher_engine()
        _dispatcher_session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _dispatcher_session_factory


def get_proxy_engine() -> AsyncEngine:
    """Retrieve or initialize the dedicated controlled egress proxy AsyncEngine (proofrail_proxy role)."""
    global _proxy_async_engine
    if _proxy_async_engine is None:
        settings = get_settings()
        connect_args = {}
        if "postgresql" in settings.proxy_database_url:
            connect_args = {
                "server_settings": {
                    "application_name": "proofrail_proxy",
                }
            }

        _proxy_async_engine = create_async_engine(
            settings.proxy_database_url,
            pool_size=settings.database_pool_size,
            max_overflow=settings.database_max_overflow,
            pool_timeout=settings.database_pool_timeout,
            pool_recycle=settings.database_pool_recycle,
            echo=settings.database_echo,
            connect_args=connect_args,
        )
        logger.info(
            "Initialized Controlled Egress Proxy AsyncEngine for database: %s (role: proofrail_proxy)",
            settings.database_name,
        )
    return _proxy_async_engine


def get_proxy_session_factory() -> async_sessionmaker[AsyncSession]:
    """Retrieve or initialize the dedicated controlled egress proxy session factory."""
    global _proxy_session_factory
    if _proxy_session_factory is None:
        engine = get_proxy_engine()
        _proxy_session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _proxy_session_factory


async def validate_proxy_connection_role(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> str:
    """Validate that the egress proxy connection pool authenticates as proofrail_proxy.

    Fails closed immediately if the PostgreSQL session_user is not proofrail_proxy.
    """
    factory = session_factory or get_proxy_session_factory()
    async with factory() as session:
        res = await session.execute(text("SELECT session_user"))
        session_user = res.scalar()
        if session_user != "proofrail_proxy":
            raise RuntimeError(
                f"Controlled egress proxy connection pool authenticated as '{session_user}', "
                f"expected strictly 'proofrail_proxy'. Failing closed."
            )
        return str(session_user)


async def validate_dispatcher_connection_role(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> str:
    """Validate that the dispatcher connection pool authenticates as proofrail_dispatcher.

    Fails closed immediately if the PostgreSQL session_user is not proofrail_dispatcher.
    """
    factory = session_factory or get_dispatcher_session_factory()
    async with factory() as session:
        res = await session.execute(text("SELECT session_user"))
        session_user = res.scalar()
        if session_user != "proofrail_dispatcher":
            raise RuntimeError(
                f"Dispatcher connection pool authenticated as '{session_user}', "
                f"expected strictly 'proofrail_dispatcher'. Failing closed."
            )
        return str(session_user)


async def validate_recovery_connection_role(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> str:
    """Validate that the recovery connection pool authenticates as proofrail_recovery.

    Fails closed immediately if the PostgreSQL session_user is not proofrail_recovery.
    """
    factory = session_factory or get_recovery_session_factory()
    async with factory() as session:
        res = await session.execute(text("SELECT session_user"))
        session_user = res.scalar()
        if session_user != "proofrail_recovery":
            raise RuntimeError(
                f"Recovery connection pool authenticated as '{session_user}', "
                f"expected strictly 'proofrail_recovery'. Failing closed."
            )
        return str(session_user)


async def validate_runtime_connection_role(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> str:
    """Validate that the runtime connection pool authenticates as proofrail_app.

    Fails closed immediately if the PostgreSQL session_user is not proofrail_app.
    """
    factory = session_factory or get_session_factory()
    async with factory() as session:
        res = await session.execute(text("SELECT session_user"))
        session_user = res.scalar()
        if session_user != "proofrail_app":
            raise RuntimeError(
                f"Runtime connection pool authenticated as '{session_user}', "
                f"expected strictly 'proofrail_app'. Failing closed."
            )
        return str(session_user)


async def close_database_engine() -> None:
    """Gracefully dispose database connection pools."""
    global \
        _async_engine, \
        _session_factory, \
        _auth_async_engine, \
        _auth_session_factory, \
        _recovery_async_engine, \
        _recovery_session_factory, \
        _dispatcher_async_engine, \
        _dispatcher_session_factory, \
        _proxy_async_engine, \
        _proxy_session_factory
    if _async_engine is not None:
        logger.info("Disposing runtime database connection pool...")
        await _async_engine.dispose()
        _async_engine = None
        _session_factory = None
        logger.info("Runtime database connection pool disposed.")
    if _auth_async_engine is not None:
        logger.info("Disposing auth database connection pool...")
        await _auth_async_engine.dispose()
        _auth_async_engine = None
        _auth_session_factory = None
        logger.info("Auth database connection pool disposed.")
    if _recovery_async_engine is not None:
        logger.info("Disposing recovery database connection pool...")
        await _recovery_async_engine.dispose()
        _recovery_async_engine = None
        _recovery_session_factory = None
        logger.info("Recovery database connection pool disposed.")
    if _dispatcher_async_engine is not None:
        logger.info("Disposing dispatcher database connection pool...")
        await _dispatcher_async_engine.dispose()
        _dispatcher_async_engine = None
        _dispatcher_session_factory = None
        logger.info("Dispatcher database connection pool disposed.")
    if _proxy_async_engine is not None:
        logger.info("Disposing proxy database connection pool...")
        await _proxy_async_engine.dispose()
        _proxy_async_engine = None
        _proxy_session_factory = None
        logger.info("Proxy database connection pool disposed.")


async def set_session_tenant_context(session: AsyncSession, tenant_id: UUID) -> None:
    """Set the PostgreSQL transaction-local session variable for Row Level Security (RLS).

    Uses is_local=true so the setting is strictly bound to the active transaction
    and CANNOT leak across connection pool re-use.
    """
    bind = session.bind
    if bind and hasattr(bind, "dialect") and bind.dialect.name == "postgresql":
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tenant_id, true)"),
            {"tenant_id": str(tenant_id)},
        )


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding a managed tenant-isolated AsyncSession."""
    settings = get_settings()
    session_factory = get_session_factory()
    tenant_id = get_current_tenant_id()

    if settings.enforce_tenant_isolation and tenant_id is None:
        # In production environments, missing tenant context fails closed immediately
        if settings.environment not in ("development", "testing"):
            raise TenantIsolationError(
                "Production security violation: Cannot acquire database session without authenticated tenant context"
            )
        # Development / testing fallback
        if settings.default_tenant_id:
            tenant_id = settings.default_tenant_id
        else:
            raise TenantIsolationError("No tenant context identified for database operation")

    async with session_factory() as session:
        try:
            if tenant_id is not None:
                await set_session_tenant_context(session, tenant_id)
            yield session
            await session.commit()
        except Exception as exc:
            await session.rollback()
            logger.warning("Database transaction rolled back due to error: %s", str(exc))
            raise


async def get_auth_db_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding an AsyncSession for pre-authentication credential lookups.

    Uses dedicated authentication role (proofrail_auth) with restricted credential-verification
    privileges, completely separate from the general application runtime role (proofrail_app).
    """
    session_factory = get_auth_session_factory()
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception as exc:
            await session.rollback()
            logger.warning("Auth database transaction rolled back due to error: %s", str(exc))
            raise


async def check_database_health() -> tuple[bool, str | None]:
    """Execute a simple query to verify database connectivity."""
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True, None
    except Exception as exc:
        logger.error("Database health check failed: %s", str(exc))
        return False, str(exc)
