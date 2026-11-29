"""Unit tests for central fail-closed dispatch authorization gate."""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from proofrail.execution.service import ExecutionService
from proofrail.execution.states import ActionStatus, OutboxStatus
from proofrail.infrastructure.database.models.execution import Action, DispatchOutbox

pytestmark = pytest.mark.asyncio


def _build_mock_db(
    action: Action | None,
    outbox: DispatchOutbox | None = None,
    auth_ref_valid: bool = True,
) -> AsyncMock:
    mock_db = AsyncMock()

    mock_evidence = None
    if action and action.authorization_ref and auth_ref_valid:
        from proofrail.identity.crypto import compute_operation_digest

        params = {
            "action_id": action.id,
            "action_type": action.action_type,
            "request_fingerprint": action.request_fingerprint,
            "target_system": action.target_system,
            "tenant_id": action.tenant_id,
        }
        digest = compute_operation_digest("authorize_action", params)
        mock_evidence = MagicMock()
        mock_evidence.reference = action.authorization_ref
        mock_evidence.tenant_id = action.tenant_id
        mock_evidence.action_id = action.id
        mock_evidence.operation_digest = digest
        mock_evidence.caller_id = uuid4()

    mock_user = MagicMock()
    mock_user.is_active = True
    mock_user.role = "admin"

    async def _mock_execute(stmt, *_args, **_kwargs):
        mock_result = MagicMock()
        stmt_str = str(stmt).lower()
        if "dispatch_outbox" in stmt_str:
            mock_result.scalars.return_value.all.return_value = [outbox] if outbox else []
        elif "authorization_evidence" in stmt_str:
            mock_result.scalar_one_or_none.return_value = mock_evidence
        elif "users" in stmt_str or "tenant_memberships" in stmt_str:
            mock_result.scalar_one_or_none.return_value = mock_user
        else:
            mock_result.scalar_one_or_none.return_value = action
        return mock_result

    mock_db.execute.side_effect = _mock_execute
    return mock_db


async def test_dispatch_gate_action_not_found() -> None:
    """Verify dispatch gate fails closed when action does not exist."""
    mock_db = _build_mock_db(action=None)
    service = ExecutionService(mock_db)
    eligible, reason = await service.verify_dispatch_eligibility(
        tenant_id=uuid4(),
        action_id=uuid4(),
        worker_id="worker-1",
        fencing_token=10,
    )
    assert not eligible
    assert "not found" in reason.lower()


async def test_dispatch_gate_expired_action() -> None:
    """Verify dispatch gate fails closed when action lifetime has expired."""
    t_id = uuid4()
    a_id = uuid4()
    action = Action(
        id=a_id,
        tenant_id=t_id,
        status=ActionStatus.DISPATCHING.value,
        worker_id="worker-1",
        last_fencing_token=5,
        authorization_ref="key:nonce1",
        expires_at=datetime.now(UTC) - timedelta(seconds=10),  # Expired
        lease_expires_at=datetime.now(UTC) + timedelta(seconds=30),
    )
    outbox = DispatchOutbox(
        id=uuid4(),
        tenant_id=t_id,
        action_id=a_id,
        fencing_token=5,
        status=OutboxStatus.DISPATCHING.value,
    )
    mock_db = _build_mock_db(action=action, outbox=outbox)

    service = ExecutionService(mock_db)
    eligible, reason = await service.verify_dispatch_eligibility(
        tenant_id=action.tenant_id,
        action_id=action.id,
        worker_id="worker-1",
        fencing_token=5,
    )
    assert not eligible
    assert "expired" in reason.lower()


async def test_dispatch_gate_ineligible_state() -> None:
    """Verify dispatch gate fails closed when action is in terminal or proposed state."""
    for status in (
        ActionStatus.PROPOSED.value,
        ActionStatus.SUCCEEDED.value,
        ActionStatus.FAILED.value,
    ):
        t_id = uuid4()
        a_id = uuid4()
        action = Action(
            id=a_id,
            tenant_id=t_id,
            status=status,
            worker_id="worker-1",
            last_fencing_token=5,
            authorization_ref="key:nonce1",
            expires_at=None,
            lease_expires_at=datetime.now(UTC) + timedelta(seconds=30),
        )
        outbox = DispatchOutbox(
            id=uuid4(),
            tenant_id=t_id,
            action_id=a_id,
            fencing_token=5,
            status=OutboxStatus.DISPATCHING.value,
        )
        mock_db = _build_mock_db(action=action, outbox=outbox)

        service = ExecutionService(mock_db)
        eligible, reason = await service.verify_dispatch_eligibility(
            tenant_id=action.tenant_id,
            action_id=action.id,
            worker_id="worker-1",
            fencing_token=5,
        )
        assert not eligible
        assert "ineligible" in reason.lower() or "state" in reason.lower()


async def test_dispatch_gate_worker_mismatch() -> None:
    """Verify dispatch gate fails closed when worker ID does not match the active leaseholder."""
    t_id = uuid4()
    a_id = uuid4()
    action = Action(
        id=a_id,
        tenant_id=t_id,
        status=ActionStatus.DISPATCHING.value,
        worker_id="worker-primary",
        last_fencing_token=5,
        authorization_ref="key:nonce1",
        expires_at=None,
        lease_expires_at=datetime.now(UTC) + timedelta(seconds=30),
    )
    outbox = DispatchOutbox(
        id=uuid4(),
        tenant_id=t_id,
        action_id=a_id,
        fencing_token=5,
        status=OutboxStatus.DISPATCHING.value,
    )
    mock_db = _build_mock_db(action=action, outbox=outbox)

    service = ExecutionService(mock_db)
    eligible, reason = await service.verify_dispatch_eligibility(
        tenant_id=action.tenant_id,
        action_id=action.id,
        worker_id="worker-impostor",
        fencing_token=5,
    )
    assert not eligible
    assert "worker" in reason.lower()


async def test_dispatch_gate_fencing_token_mismatch() -> None:
    """Verify dispatch gate fails closed when worker presents an obsolete fencing token."""
    t_id = uuid4()
    a_id = uuid4()
    action = Action(
        id=a_id,
        tenant_id=t_id,
        status=ActionStatus.DISPATCHING.value,
        worker_id="worker-1",
        worker_instance_id="wrk-inst-1",
        last_fencing_token=10,  # Current token is 10
        authorization_ref="key:nonce1",
        expires_at=None,
        lease_expires_at=datetime.now(UTC) + timedelta(seconds=30),
    )
    outbox = DispatchOutbox(
        id=uuid4(),
        tenant_id=t_id,
        action_id=a_id,
        fencing_token=10,
        status=OutboxStatus.DISPATCHING.value,
    )
    mock_db = _build_mock_db(action=action, outbox=outbox)

    service = ExecutionService(mock_db)
    eligible, reason = await service.verify_dispatch_eligibility(
        tenant_id=action.tenant_id,
        action_id=action.id,
        worker_id="worker-1",
        fencing_token=9,  # Obsolete token
        worker_instance_id="wrk-inst-1",
    )
    assert not eligible
    assert "fencing token" in reason.lower() or "obsolete" in reason.lower()


async def test_dispatch_gate_lease_expired() -> None:
    """Verify dispatch gate fails closed when the worker lease has expired."""
    t_id = uuid4()
    a_id = uuid4()
    action = Action(
        id=a_id,
        tenant_id=t_id,
        status=ActionStatus.DISPATCHING.value,
        worker_id="worker-1",
        worker_instance_id="wrk-inst-1",
        last_fencing_token=5,
        authorization_ref="key:nonce1",
        expires_at=None,
        lease_expires_at=datetime.now(UTC) - timedelta(seconds=1),  # Lease expired
    )
    outbox = DispatchOutbox(
        id=uuid4(),
        tenant_id=t_id,
        action_id=a_id,
        fencing_token=5,
        status=OutboxStatus.DISPATCHING.value,
    )
    mock_db = _build_mock_db(action=action, outbox=outbox)

    service = ExecutionService(mock_db)
    eligible, reason = await service.verify_dispatch_eligibility(
        tenant_id=action.tenant_id,
        action_id=action.id,
        worker_id="worker-1",
        fencing_token=5,
        worker_instance_id="wrk-inst-1",
    )
    assert not eligible
    assert "lease expired" in reason.lower()


async def test_dispatch_gate_eligible_success() -> None:
    """Verify dispatch gate approves eligible dispatch with active lease and matching token."""
    t_id = uuid4()
    a_id = uuid4()
    action = Action(
        id=a_id,
        tenant_id=t_id,
        status=ActionStatus.DISPATCHING.value,
        worker_id="worker-1",
        worker_instance_id="wrk-inst-1",
        last_fencing_token=7,
        authorization_ref="key:nonce1",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        lease_expires_at=datetime.now(UTC) + timedelta(seconds=30),
    )
    outbox = DispatchOutbox(
        id=uuid4(),
        tenant_id=t_id,
        action_id=a_id,
        fencing_token=7,
        status=OutboxStatus.DISPATCHING.value,
    )
    mock_db = _build_mock_db(action=action, outbox=outbox)

    service = ExecutionService(mock_db)
    eligible, reason = await service.verify_dispatch_eligibility(
        tenant_id=action.tenant_id,
        action_id=action.id,
        worker_id="worker-1",
        fencing_token=7,
        worker_instance_id="wrk-inst-1",
    )
    assert eligible
    assert reason == "Eligible"
