"""Chaos Engineering Tests against Configurable Multi-Class proofrail-mock-target."""

from __future__ import annotations

from uuid import uuid4

import httpx
import pytest
from httpx import ASGITransport
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.infrastructure.database.models.execution import (
    Action,
    ActionAttempt,
    ActionDispatchGate,
    DispatchOutbox,
)
from proofrail.infrastructure.database.models.recovery import QuarantinedEntity
from proofrail.mock_target import FaultConfig, MockTargetState, create_mock_target_app
from proofrail.recovery.taxonomy import CompensationTier, classify_recovery_tier
from proofrail.verification.probes import ProbeConfig, VerificationMode
from proofrail.verification.service import VerificationService
from tests.integration.execution_helpers import create_test_execution_hierarchy


async def _seed_dispatched_action(
    *,
    expected_outcome: dict[str, object],
    http_status_code: int = 200,
) -> tuple[str, str]:
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")

    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    action_id = uuid4()

    engine = create_async_engine(url, echo=False)
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with factory() as db:
        await db.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        act = Action(
            id=action_id,
            tenant_id=tenant_id,
            environment_id=env_id,
            agent_id=agent_id,
            idempotency_key=f"chaos-{action_id}",
            invocation_id=f"inv-{action_id}",
            operation_id=uuid4(),
            action_type="payments.transfer",
            target_system="mock_bank",
            status="DISPATCHED",
            version=1,
            last_fencing_token=1,
            payload_hash="a" * 64,
            sanitized_payload={"account_id": "acc-1", "amount": 50},
            wire_payload_digest="a" * 64,
            expected_outcome=expected_outcome,
            sanitized_expected_outcome=expected_outcome,
            risk_score=0.5,
            correlation_id=f"corr-{action_id}",
            request_fingerprint="b" * 64,
        )
        db.add(act)
        db.add(
            DispatchOutbox(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action_id,
                fencing_token=1,
                status="PROCESSED",
            )
        )
        db.add(
            ActionDispatchGate(
                action_id=action_id,
                tenant_id=tenant_id,
                gate_state="IDLE",
                active_fencing_token=1,
            )
        )
        db.add(
            ActionAttempt(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action_id,
                attempt_number=1,
                worker_instance_id="worker-chaos-1",
                fencing_token=1,
                status="DISPATCHED",
                http_status_code=http_status_code,
                wire_payload_digest="a" * 64,
                latency_ms=12,
            )
        )
        await db.commit()
    await engine.dispose()
    return tenant_id, str(action_id)


@pytest.mark.asyncio
async def test_chaos_phantom_success_detected_out_of_band() -> None:
    """Mock target returns HTTP 200 on write with phantom_success=True; verifier detects ABSENT resource."""
    mock_state = MockTargetState(faults=FaultConfig(phantom_success=True))
    mock_app = create_mock_target_app(mock_state)
    async with httpx.AsyncClient(
        transport=ASGITransport(app=mock_app), base_url="http://mock-target.local"
    ) as client:
        write_resp = await client.post(
            "/class3/transfers",
            json={"transfer_id": "tx-phantom-1", "account_id": "acc-phantom", "amount": 100.0},
        )
        assert write_resp.status_code == 200
        assert write_resp.json()["status"] == "SETTLED"

        tenant_id, action_id = await _seed_dispatched_action(
            expected_outcome={
                "assertions": [
                    {"target_path": "exists", "operator": "EQUALS", "expected_value": True}
                ]
            }
        )

        settings = get_settings()
        url = settings.async_database_url
        if "proofrail_test" not in url:
            url = url.replace("/proofrail", "/proofrail_test")
        engine = create_async_engine(url, echo=False)
        factory = async_sessionmaker(bind=engine, expire_on_commit=False)
        async with factory() as db:
            await db.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": tenant_id},
            )
            svc = VerificationService(db, http_client=client)
            outcome = await svc.verify_action(
                tenant_id=tenant_id,  # type: ignore[arg-type]
                action_id=action_id,  # type: ignore[arg-type]
                config=ProbeConfig(
                    mode=VerificationMode.DIRECT_QUERY,
                    probe_url="http://mock-target.local/state/tx-phantom-1",
                ),
            )
            await db.commit()
            assert outcome.verification_status == "VERIFICATION_FAILED"
            assert outcome.phantom_success_detected is True
            assert outcome.action_status == "FAILED"
        await engine.dispose()


@pytest.mark.asyncio
async def test_chaos_delayed_consistency_and_verification_timeout_quarantine() -> None:
    """Polling recovers after delayed propagation; timeout strictly quarantines with zero compensation."""
    mock_state = MockTargetState(faults=FaultConfig(delayed_consistency_reads=2))
    mock_app = create_mock_target_app(mock_state)
    async with httpx.AsyncClient(
        transport=ASGITransport(app=mock_app), base_url="http://mock-target.local"
    ) as client:
        # 1. Delayed consistency polling converges on attempt 3
        await client.post(
            "/class2/records",
            json={"resource_id": "res-eventual", "data": {"ok": True}},
            headers={"X-Operation-ID": "op-eventual-1"},
        )
        tid1, aid1 = await _seed_dispatched_action(
            expected_outcome={
                "assertions": [
                    {"target_path": "committed", "operator": "EQUALS", "expected_value": True}
                ]
            }
        )
        settings = get_settings()
        url = settings.async_database_url
        if "proofrail_test" not in url:
            url = url.replace("/proofrail", "/proofrail_test")
        engine = create_async_engine(url, echo=False)
        factory = async_sessionmaker(bind=engine, expire_on_commit=False)
        async with factory() as db:
            await db.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": tid1},
            )
            res = await VerificationService(db, http_client=client).verify_action(
                tenant_id=tid1,  # type: ignore[arg-type]
                action_id=aid1,  # type: ignore[arg-type]
                config=ProbeConfig(
                    mode=VerificationMode.POLLING,
                    probe_url="http://mock-target.local/state/res-eventual",
                    backoff_schedule_seconds=(0.01, 0.01, 0.01),
                    max_attempts=4,
                    deadline_seconds=10.0,
                ),
            )
            await db.commit()
            assert res.verification_status == "VERIFIED_SUCCESS"
            assert res.probe_count == 3

        # 2. Inject verification timeout -> must quarantine WITHOUT auto-compensation
        await client.post("/admin/faults", json={"verification_timeout": True})
        tid2, aid2 = await _seed_dispatched_action(
            expected_outcome={
                "assertions": [
                    {"target_path": "committed", "operator": "EQUALS", "expected_value": True}
                ]
            }
        )
        async with factory() as db:
            await db.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": tid2},
            )
            res2 = await VerificationService(db, http_client=client).verify_action(
                tenant_id=tid2,  # type: ignore[arg-type]
                action_id=aid2,  # type: ignore[arg-type]
                config=ProbeConfig(
                    mode=VerificationMode.DIRECT_QUERY,
                    probe_url="http://mock-target.local/state/res-eventual",
                ),
            )
            assert res2.verification_status == "VERIFICATION_TIMED_OUT"
            assert res2.action_status == "UNKNOWN"
            assert res2.quarantined is True

            q_row = (
                await db.execute(
                    select(QuarantinedEntity).where(QuarantinedEntity.action_id == aid2)
                )
            ).scalar_one()
            assert q_row.quarantine_reason == "VERIFICATION_TIMED_OUT"
            await db.commit()
            assert (
                classify_recovery_tier(
                    trigger_reason="VERIFICATION_TIMED_OUT", reversible=True
                ).tier
                == CompensationTier.QUARANTINE_AND_ISOLATE
            )
        await engine.dispose()
