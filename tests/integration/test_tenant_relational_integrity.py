"""Integration tests for tenant-aware composite foreign key relational integrity.

Directly verifies at the PostgreSQL database boundary that:
1. execution.dispatch_outbox rejects inserting rows where tenant_id does not match the referenced action's tenant_id.
2. execution.action_dispatch_gates rejects inserting rows where tenant_id does not match the referenced action's tenant_id.
3. execution.egress_journal rejects inserting rows where tenant_id does not match the referenced action's tenant_id.
4. execution.action_attempts rejects inserting rows where tenant_id does not match the referenced action's tenant_id.
5. approval.approval_requests rejects inserting rows where tenant_id does not match the referenced action's tenant_id.
6. recovery.quarantined_entities rejects inserting rows where tenant_id does not match the referenced action's tenant_id.
7. Valid same-tenant parent-child relationships succeed.
"""

from collections.abc import AsyncGenerator
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from tests.integration.execution_helpers import create_test_execution_hierarchy

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


def _get_test_engine():
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    return create_async_engine(url, echo=False)


async def test_dispatch_outbox_composite_fk_rejects_cross_tenant_reference() -> None:
    """execution.dispatch_outbox rejects cross-tenant action_id reference via fk_dispatch_outbox_tenant_action."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    action_a_id = str(uuid4())
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        # Create action belonging to Tenant A
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                    operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, correlation_id
                ) VALUES (
                    :id, :tid, :env_id, :agent_id, :idem, :inv,
                    gen_random_uuid(), 'test.action', 'target', 'PROPOSED', 'hash', '{}'::jsonb,
                    'digest', '{}'::jsonb, 'corr'
                );
                """
            ),
            {
                "id": action_a_id,
                "tid": tenant_a,
                "env_id": env_a,
                "agent_id": agent_a,
                "idem": f"idem-{uuid4()}",
                "inv": f"inv-{uuid4()}",
            },
        )
        await session.commit()

        # Attempt to insert an outbox item under Tenant B referencing Tenant A's action
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_b},
        )
        with pytest.raises(IntegrityError) as exc_info:
            await session.execute(
                text(
                    """
                    INSERT INTO execution.dispatch_outbox (
                        id, tenant_id, action_id, fencing_token, status
                    ) VALUES (
                        gen_random_uuid(), :tid, :action_id, 0, 'UNAUTHORIZED'
                    );
                    """
                ),
                {"tid": tenant_b, "action_id": action_a_id},
            )
            await session.commit()

        err_msg = str(exc_info.value).lower()
        assert (
            "fk_dispatch_outbox_tenant_action" in err_msg
            or "violates foreign key constraint" in err_msg
        )

        # Verify same-tenant outbox insertion succeeds
        await session.rollback()
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.dispatch_outbox (
                    id, tenant_id, action_id, fencing_token, status
                ) VALUES (
                    gen_random_uuid(), :tid, :action_id, 0, 'UNAUTHORIZED'
                );
                """
            ),
            {"tid": tenant_a, "action_id": action_a_id},
        )
        await session.commit()

    await engine.dispose()


async def test_action_dispatch_gates_composite_fk_rejects_cross_tenant_reference() -> None:
    """execution.action_dispatch_gates rejects cross-tenant action_id reference."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    action_a_id = str(uuid4())
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        # Create action belonging to Tenant A
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                    operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, correlation_id
                ) VALUES (
                    :id, :tid, :env_id, :agent_id, :idem, :inv,
                    gen_random_uuid(), 'test.action', 'target', 'PROPOSED', 'hash', '{}'::jsonb,
                    'digest', '{}'::jsonb, 'corr'
                );
                """
            ),
            {
                "id": action_a_id,
                "tid": tenant_a,
                "env_id": env_a,
                "agent_id": agent_a,
                "idem": f"idem-{uuid4()}",
                "inv": f"inv-{uuid4()}",
            },
        )
        await session.commit()

        # Attempt to insert a gate for Tenant B referencing Tenant A's action
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_b},
        )
        with pytest.raises(IntegrityError) as exc_info:
            await session.execute(
                text(
                    """
                    INSERT INTO execution.action_dispatch_gates (
                        action_id, tenant_id, gate_state, active_fencing_token
                    ) VALUES (
                        :action_id, :tid, 'IDLE', 0
                    );
                    """
                ),
                {"tid": tenant_b, "action_id": action_a_id},
            )
            await session.commit()

        err_msg = str(exc_info.value).lower()
        assert (
            "fk_action_dispatch_gates_tenant_action" in err_msg
            or "violates foreign key constraint" in err_msg
        )

        # Same-tenant gate insertion succeeds
        await session.rollback()
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.action_dispatch_gates (
                    action_id, tenant_id, gate_state, active_fencing_token
                ) VALUES (
                    :action_id, :tid, 'IDLE', 0
                );
                """
            ),
            {"tid": tenant_a, "action_id": action_a_id},
        )
        await session.commit()

    await engine.dispose()


async def test_egress_journal_composite_fk_rejects_cross_tenant_reference() -> None:
    """execution.egress_journal rejects cross-tenant action_id reference."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    action_a_id = str(uuid4())
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        # Create action belonging to Tenant A
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                    operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, correlation_id
                ) VALUES (
                    :id, :tid, :env_id, :agent_id, :idem, :inv,
                    gen_random_uuid(), 'test.action', 'target', 'PROPOSED', 'hash', '{}'::jsonb,
                    'digest', '{}'::jsonb, 'corr'
                );
                """
            ),
            {
                "id": action_a_id,
                "tid": tenant_a,
                "env_id": env_a,
                "agent_id": agent_a,
                "idem": f"idem-{uuid4()}",
                "inv": f"inv-{uuid4()}",
            },
        )
        await session.commit()

        # Attempt to insert egress journal under Tenant B referencing Tenant A's action
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_b},
        )
        with pytest.raises(IntegrityError) as exc_info:
            await session.execute(
                text(
                    """
                    INSERT INTO execution.egress_journal (
                        id, action_id, tenant_id, fencing_token, operation_id,
                        target_endpoint, payload_digest, status, proxy_id
                    ) VALUES (
                        gen_random_uuid(), :action_id, :tid, 1, gen_random_uuid(),
                        'https://api.example.com', 'digest', 'ADMITTED', 'proxy-01'
                    );
                    """
                ),
                {"tid": tenant_b, "action_id": action_a_id},
            )
            await session.commit()

        err_msg = str(exc_info.value).lower()
        assert (
            "fk_egress_journal_tenant_action" in err_msg
            or "violates foreign key constraint" in err_msg
        )

    await engine.dispose()


async def test_action_attempts_composite_fk_rejects_cross_tenant_reference() -> None:
    """execution.action_attempts rejects cross-tenant action_id reference via fk_action_attempts_tenant_action."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    action_a_id = str(uuid4())
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        # Create action belonging to Tenant A
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                    operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, correlation_id
                ) VALUES (
                    :id, :tid, :env_id, :agent_id, :idem, :inv,
                    gen_random_uuid(), 'test.action', 'target', 'PROPOSED', 'hash', '{}'::jsonb,
                    'digest', '{}'::jsonb, 'corr'
                );
                """
            ),
            {
                "id": action_a_id,
                "tid": tenant_a,
                "env_id": env_a,
                "agent_id": agent_a,
                "idem": f"idem-{uuid4()}",
                "inv": f"inv-{uuid4()}",
            },
        )
        await session.commit()

        # Attempt to insert an action attempt under Tenant B referencing Tenant A's action
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_b},
        )
        with pytest.raises(IntegrityError) as exc_info:
            await session.execute(
                text(
                    """
                    INSERT INTO execution.action_attempts (
                        id, tenant_id, action_id, attempt_number, fencing_token, status,
                        wire_payload_digest, latency_ms
                    ) VALUES (
                        gen_random_uuid(), :tid, :action_id, 1, 1, 'SUCCESS',
                        'digest', 50
                    );
                    """
                ),
                {"tid": tenant_b, "action_id": action_a_id},
            )
            await session.commit()

        err_msg = str(exc_info.value).lower()
        assert (
            "fk_action_attempts_tenant_action" in err_msg
            or "violates foreign key constraint" in err_msg
        )

        # Same-tenant attempt insertion succeeds
        await session.rollback()
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.action_attempts (
                    id, tenant_id, action_id, attempt_number, fencing_token, status,
                    wire_payload_digest, latency_ms
                ) VALUES (
                    gen_random_uuid(), :tid, :action_id, 1, 1, 'SUCCESS',
                    'digest', 50
                );
                """
            ),
            {"tid": tenant_a, "action_id": action_a_id},
        )
        await session.commit()

    await engine.dispose()


async def test_approval_requests_composite_fk_rejects_cross_tenant_reference() -> None:
    """approval.approval_requests rejects cross-tenant action_id reference."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    action_a_id = str(uuid4())
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        # Create action under Tenant A
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                    operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, correlation_id
                ) VALUES (
                    :id, :tid, :env_id, :agent_id, :idem, :inv,
                    gen_random_uuid(), 'test.action', 'target', 'PROPOSED', 'hash', '{}'::jsonb,
                    'digest', '{}'::jsonb, 'corr'
                );
                """
            ),
            {
                "id": action_a_id,
                "tid": tenant_a,
                "env_id": env_a,
                "agent_id": agent_a,
                "idem": f"idem-{uuid4()}",
                "inv": f"inv-{uuid4()}",
            },
        )
        await session.commit()

        # Attempt to insert approval request under Tenant B referencing Tenant A's action
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_b},
        )
        with pytest.raises(IntegrityError) as exc_info:
            await session.execute(
                text(
                    """
                    INSERT INTO approval.approval_requests (
                        id, tenant_id, action_id, status, required_approvals,
                        approver_roles, expires_at
                    ) VALUES (
                        gen_random_uuid(), :tid, :action_id, 'PENDING', 1,
                        '["admin"]'::jsonb, now() + interval '1 hour'
                    );
                    """
                ),
                {"tid": tenant_b, "action_id": action_a_id},
            )
            await session.commit()

        err_msg = str(exc_info.value).lower()
        assert (
            "fk_approval_requests_tenant_action" in err_msg
            or "violates foreign key constraint" in err_msg
        )

    await engine.dispose()


async def test_quarantined_entities_composite_fk_rejects_cross_tenant_reference() -> None:
    """recovery.quarantined_entities rejects cross-tenant action_id reference."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    action_a_id = str(uuid4())
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        # Create action under Tenant A
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        await session.execute(
            text(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, environment_id, agent_id, idempotency_key, invocation_id,
                    operation_id, action_type, target_system, status, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, correlation_id
                ) VALUES (
                    :id, :tid, :env_id, :agent_id, :idem, :inv,
                    gen_random_uuid(), 'test.action', 'target', 'PROPOSED', 'hash', '{}'::jsonb,
                    'digest', '{}'::jsonb, 'corr'
                );
                """
            ),
            {
                "id": action_a_id,
                "tid": tenant_a,
                "env_id": env_a,
                "agent_id": agent_a,
                "idem": f"idem-{uuid4()}",
                "inv": f"inv-{uuid4()}",
            },
        )
        await session.commit()

        # Attempt to insert quarantined entity under Tenant B referencing Tenant A's action
        await session.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_b},
        )
        with pytest.raises(IntegrityError) as exc_info:
            await session.execute(
                text(
                    """
                    INSERT INTO recovery.quarantined_entities (
                        id, tenant_id, action_id, entity_urn, quarantine_reason, status
                    ) VALUES (
                        gen_random_uuid(), :tid, :action_id, 'urn:entity:test',
                        'VERIFICATION_TIMED_OUT', 'QUARANTINED'
                    );
                    """
                ),
                {"tid": tenant_b, "action_id": action_a_id},
            )
            await session.commit()

        err_msg = str(exc_info.value).lower()
        assert (
            "fk_quarantined_entities_tenant_action" in err_msg
            or "violates foreign key constraint" in err_msg
        )

    await engine.dispose()
