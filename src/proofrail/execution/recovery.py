"""PROOFRAIL Worker Lease Recovery Background Subsystem.

Durable, periodic background recovery of actions stranded in DISPATCHING whose worker leases have expired.
Uses authoritative database-backed discovery via execution.discover_expired_lease_tenants()
with persistent round-robin cursor pagination in PostgreSQL (execution.fencing_coordination)
and transaction-level pessimistic locking (FOR UPDATE SKIP LOCKED) to guarantee safe multi-tenant,
multi-instance recovery across restarts and Redis outages without tenant starvation.
Quarantines expired actions to UNKNOWN and outbox entries to AMBIGUOUS to prevent uncoordinated re-dispatch.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import text

from proofrail.core.logging import get_logger
from proofrail.infrastructure.database.session import set_session_tenant_context

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

logger = get_logger(__name__)


def register_active_tenant(tenant_id: UUID | str) -> None:
    """Deprecated no-op retained for backwards compatibility.

    Tenant discovery is now durably performed directly against PostgreSQL via
    execution.discover_expired_lease_tenants().
    """


async def discover_expired_lease_tenants(
    session: AsyncSession,
    limit: int = 100,
) -> list[UUID]:
    """Authoritative database-backed discovery of tenant IDs with expired DISPATCHING leases.

    Calls execution.discover_expired_lease_tenants(limit) which executes under proofrail_migrator
    SECURITY DEFINER context while the dedicated runtime role proofrail_recovery executes it under
    least-privilege (revoked from proofrail_app and PUBLIC).
    Uses persistent round-robin cursor pagination to prevent starvation across sweeps.
    Fails visibly (raises Exception) if database connectivity or query execution fails.
    """
    stmt = text("SELECT tenant_id FROM execution.discover_expired_lease_tenants(:limit)")
    result = await session.execute(stmt, {"limit": limit})
    rows = result.scalars().all()
    return [r if isinstance(r, UUID) else UUID(str(r)) for r in rows]


async def get_discovery_cursor(session: AsyncSession) -> tuple[UUID | None, int]:
    """Retrieve current persistent discovery cursor position and sweep count from database."""
    stmt = text(
        "SELECT cursor_tenant_id, current_token "
        "FROM execution.fencing_coordination "
        "WHERE counter_name = 'lease_recovery_cursor';"
    )
    result = await session.execute(stmt)
    row = result.fetchone()
    if row is None:
        return None, 0
    c_id = UUID(str(row[0])) if row[0] is not None else None
    return c_id, int(row[1])


async def reset_discovery_cursor(session: AsyncSession) -> None:
    """Reset the database recovery discovery cursor for test isolation."""
    stmt = text(
        "UPDATE execution.fencing_coordination "
        "SET cursor_tenant_id = NULL, current_token = 0, updated_at = clock_timestamp() "
        "WHERE counter_name = 'lease_recovery_cursor';"
    )
    await session.execute(stmt)
    await session.commit()


async def run_lease_recovery_sweep(
    session_factory: async_sessionmaker[AsyncSession],
    batch_size: int = 50,
    discovery_limit: int = 100,
    discovery_session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> int:
    """Execute a single multi-tenant recovery sweep across discovered tenants with expired leases.

    1. Discovers active tenants with expired DISPATCHING leases via database query with persistent cursor
       using the dedicated proofrail_recovery runtime role (isolated from ordinary API connections).
       Discovery failures are raised immediately and logged at ERROR level so they are
       never silently treated as successful empty sweeps.
    2. For each discovered tenant, opens a tenant-isolated session using the standard application role
       (proofrail_app), locks candidate actions with FOR UPDATE SKIP LOCKED, quarantines actions to UNKNOWN
       and outbox to AMBIGUOUS, and records durable LEASE_EXPIRED_RECOVERED audit events under forced RLS.
    """
    from proofrail.execution.service import ExecutionService
    from proofrail.infrastructure.database.session import get_recovery_session_factory

    disc_factory = discovery_session_factory or get_recovery_session_factory()

    # 1. Authoritative durable discovery using dedicated recovery role
    async with disc_factory() as disc_session:
        try:
            # Enforce that the recovery session authenticated as proofrail_recovery
            user_check = await disc_session.execute(text("SELECT session_user"))
            actual_user = user_check.scalar()
            if actual_user != "proofrail_recovery":
                raise RuntimeError(
                    f"Recovery connection pool authenticated as '{actual_user}', "
                    f"expected strictly 'proofrail_recovery'. Failing closed."
                )
            tenants = await discover_expired_lease_tenants(disc_session, limit=discovery_limit)
            await disc_session.commit()
        except Exception as exc:
            await disc_session.rollback()
            logger.error("Durable tenant discovery failed: %s", exc, exc_info=True)
            raise

    if not tenants:
        return 0

    total_recovered = 0
    # 2. Tenant-scoped recovery mutations under forced RLS using application role
    for tenant_id in tenants:
        async with session_factory() as session:
            try:
                await set_session_tenant_context(session, tenant_id)
                service = ExecutionService(session)
                recovered = await service.recover_expired_leases(
                    tenant_id=tenant_id,
                    batch_size=batch_size,
                )
                await session.commit()
                total_recovered += len(recovered)
            except Exception as exc:
                await session.rollback()
                logger.error(
                    "Error during lease recovery sweep for tenant %s: %s",
                    tenant_id,
                    exc,
                    exc_info=True,
                )

    return total_recovered


class LeaseRecoveryWorker:
    """Periodic background worker that sweeps and quarantines expired DISPATCHING worker leases."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        interval_seconds: float = 5.0,
        batch_size: int = 50,
        discovery_limit: int = 100,
        discovery_session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self.session_factory = session_factory
        self.discovery_session_factory = discovery_session_factory
        self.interval_seconds = interval_seconds
        self.batch_size = batch_size
        self.discovery_limit = discovery_limit
        self._task: asyncio.Task[None] | None = None
        self._running: bool = False
        self.last_error: Exception | None = None
        self.last_error_at: datetime | None = None
        self.last_sweep_at: datetime | None = None
        self.total_recovered_cumulative: int = 0

    @property
    def is_running(self) -> bool:
        """Check if background worker task is active."""
        return self._running and self._task is not None and not self._task.done()

    def start(self) -> None:
        """Start the background recovery loop."""
        if self.is_running:
            return
        self._running = True
        self._task = asyncio.create_task(
            self._run_loop(),
            name="proofrail-lease-recovery-worker",
        )
        logger.info(
            "Started background lease recovery worker (interval: %.1fs, batch: %d)",
            self.interval_seconds,
            self.batch_size,
        )

    async def stop(self) -> None:
        """Gracefully stop and await background worker termination."""
        self._running = False
        if self._task is not None:
            logger.info("Stopping background lease recovery worker...")
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                logger.warning("Error during recovery worker shutdown: %s", exc)
            self._task = None
            logger.info("Background lease recovery worker stopped.")

    async def run_once(self) -> int:
        """Execute a single sweep synchronously, propagating discovery or execution failures."""
        try:
            count = await run_lease_recovery_sweep(
                self.session_factory,
                self.batch_size,
                self.discovery_limit,
                discovery_session_factory=self.discovery_session_factory,
            )
            self.last_sweep_at = datetime.now(UTC)
            self.last_error = None
            self.total_recovered_cumulative += count
            return count
        except Exception as exc:
            self.last_error = exc
            self.last_error_at = datetime.now(UTC)
            raise

    async def _run_loop(self) -> None:
        while self._running:
            try:
                recovered_count = await run_lease_recovery_sweep(
                    self.session_factory,
                    self.batch_size,
                    self.discovery_limit,
                    discovery_session_factory=self.discovery_session_factory,
                )
                self.last_error = None
                self.last_sweep_at = datetime.now(UTC)
                self.total_recovered_cumulative += recovered_count
                if recovered_count > 0:
                    logger.info(
                        "Lease recovery sweep recovered %d expired actions", recovered_count
                    )
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self.last_error = exc
                self.last_error_at = datetime.now(UTC)
                logger.error("Error during periodic lease recovery sweep: %s", exc, exc_info=True)

            try:
                await asyncio.sleep(self.interval_seconds)
            except asyncio.CancelledError:
                break


_worker_instance: LeaseRecoveryWorker | None = None


def get_lease_recovery_worker(
    session_factory: async_sessionmaker[AsyncSession] | None = None,
    interval_seconds: float = 5.0,
    batch_size: int = 50,
    discovery_limit: int = 100,
    discovery_session_factory: async_sessionmaker[AsyncSession] | None = None,
) -> LeaseRecoveryWorker:
    """Retrieve or initialize the singleton LeaseRecoveryWorker."""
    global _worker_instance
    if _worker_instance is None:
        if session_factory is None:
            from proofrail.infrastructure.database.session import get_session_factory

            session_factory = get_session_factory()
        if discovery_session_factory is None:
            from proofrail.infrastructure.database.session import get_recovery_session_factory

            discovery_session_factory = get_recovery_session_factory()
        _worker_instance = LeaseRecoveryWorker(
            session_factory=session_factory,
            interval_seconds=interval_seconds,
            batch_size=batch_size,
            discovery_limit=discovery_limit,
            discovery_session_factory=discovery_session_factory,
        )
    return _worker_instance


def reset_lease_recovery_worker() -> None:
    """Reset the singleton worker instance for testing."""
    global _worker_instance
    _worker_instance = None
