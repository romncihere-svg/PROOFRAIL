"""4-Gate Controlled Primary Failover & Disaster Recovery Runbook Automation."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from sqlalchemy import text

from proofrail.idempotency.lock import is_ingress_frozen, set_ingress_frozen
from proofrail.infrastructure.database.session import get_session_factory
from proofrail.infrastructure.redis.client import get_redis_client


@dataclass(frozen=True)
class FailoverGateReport:
    gate1_ingress_frozen: bool
    gate2_fencing_cursor_reseeded: int
    gate3_db_healthy: bool
    gate4_ingress_unfrozen: bool


async def execute_four_gate_failover_drill(*, fencing_bump: int = 1000) -> FailoverGateReport:
    """Execute the 4-Gate HA Failover Drill safely against live PostgreSQL + Redis."""
    redis = get_redis_client()
    factory = get_session_factory()

    # Gate 1: Engage HTTP 503 ingress freeze to halt new mutating writes during failover
    await set_ingress_frozen(redis, frozen=True, reason="4-Gate controlled primary failover drill")
    frozen, _ = await is_ingress_frozen(redis)

    # Gate 2: Quiesce & bump monotonic fencing token cursor (+fencing_bump) to fence stale workers
    new_token = 0
    db_healthy = False
    async with factory() as session:
        await session.execute(
            text(
                "UPDATE execution.fencing_coordination "
                "SET current_token = current_token + :bump, last_reseeded_at = clock_timestamp(), updated_at = clock_timestamp() "
                "WHERE counter_name = 'global_action_fencing'"
            ),
            {"bump": fencing_bump},
        )
        res = await session.execute(
            text(
                "SELECT COALESCE(MAX(current_token), 0) FROM execution.fencing_coordination "
                "WHERE counter_name = 'global_action_fencing'"
            )
        )
        new_token = int(res.scalar_one())
        ping = await session.execute(text("SELECT 1"))
        db_healthy = int(ping.scalar_one()) == 1
        await session.commit()

    # Gate 3 & 4: Verify post-failover readiness & lift ingress freeze
    await set_ingress_frozen(redis, frozen=False, reason="Failover Gate 4 complete")
    still_frozen, _ = await is_ingress_frozen(redis)

    return FailoverGateReport(
        gate1_ingress_frozen=frozen,
        gate2_fencing_cursor_reseeded=new_token,
        gate3_db_healthy=db_healthy,
        gate4_ingress_unfrozen=(not still_frozen),
    )


if __name__ == "__main__":
    print(asyncio.run(execute_four_gate_failover_drill()))
