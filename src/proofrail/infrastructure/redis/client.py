"""PROOFRAIL Redis asynchronous connection pool and health check operations."""

import asyncio

import redis.asyncio as aioredis
from redis.asyncio.connection import ConnectionPool

from proofrail.core.config import get_settings
from proofrail.core.logging import get_logger

logger = get_logger(__name__)

_redis_pool: ConnectionPool | None = None
_redis_client: aioredis.Redis | None = None
_redis_loop: asyncio.AbstractEventLoop | None = None


def get_redis_pool() -> ConnectionPool:
    """Retrieve or initialize the singleton Redis connection pool."""
    global _redis_pool, _redis_loop
    try:
        current_loop = asyncio.get_running_loop()
    except RuntimeError:
        current_loop = None

    if _redis_pool is None or (_redis_loop is not None and _redis_loop != current_loop):
        settings = get_settings()
        _redis_pool = ConnectionPool.from_url(
            settings.resolved_redis_url,
            max_connections=settings.redis_max_connections,
            socket_timeout=settings.redis_socket_timeout,
            health_check_interval=settings.redis_health_check_interval,
            decode_responses=True,
            protocol=2,
        )
        _redis_loop = current_loop
        logger.info(
            "Initialized Redis connection pool for %s:%d", settings.redis_host, settings.redis_port
        )
    return _redis_pool


def get_redis_client() -> aioredis.Redis:
    """Retrieve or initialize the singleton async Redis client."""
    global _redis_client, _redis_loop
    try:
        current_loop = asyncio.get_running_loop()
    except RuntimeError:
        current_loop = None

    if _redis_client is None or (_redis_loop is not None and _redis_loop != current_loop):
        pool = get_redis_pool()
        _redis_client = aioredis.Redis(connection_pool=pool)
    return _redis_client


async def close_redis_client() -> None:
    """Gracefully close Redis client and connection pool."""
    global _redis_client, _redis_pool, _redis_loop
    if _redis_client is not None:
        logger.info("Closing Redis client...")
        try:
            await _redis_client.aclose()
        except Exception:
            pass
        _redis_client = None
    if _redis_pool is not None:
        try:
            await _redis_pool.aclose()
        except Exception:
            pass
        _redis_pool = None
        logger.info("Redis connection pool closed.")
    _redis_loop = None


async def check_redis_health() -> tuple[bool, str | None]:
    """Ping Redis to verify availability."""
    try:
        client = get_redis_client()
        pong = await client.ping()
        if pong:
            return True, None
        return False, "Redis ping returned false"
    except Exception as exc:
        logger.error("Redis health check failed: %s", str(exc))
        return False, str(exc)
