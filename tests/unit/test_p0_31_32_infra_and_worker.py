"""Unit and localhost socket readiness tests for P0-32 (Worker/Temporal readiness) & P0-35 runner."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from proofrail.api.routes.health import check_temporal_health
from proofrail.core.config import Settings
from proofrail.orchestration.worker import (
    WorkerRuntimeState,
    evaluate_worker_readiness,
    start_worker_health_server,
)
from scripts.verify_external_infra import evaluate_external_infrastructure


@pytest.mark.asyncio
async def test_p0_32_worker_readiness_gates_on_temporal_db_and_redis(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _db_ok() -> tuple[bool, str | None]:
        return True, None

    async def _redis_ok() -> tuple[bool, str | None]:
        return True, None

    monkeypatch.setattr("proofrail.orchestration.worker.check_database_health", _db_ok)
    monkeypatch.setattr("proofrail.orchestration.worker.check_redis_health", _redis_ok)

    state = WorkerRuntimeState(
        temporal_connected=False,
        worker_registered=False,
        temporal_host="127.0.0.1:7233",
        temporal_namespace="default",
        task_queue="proofrail-action-execution",
        last_error="Connection refused",
    )

    ready_down, body_down = await evaluate_worker_readiness(state)
    assert ready_down is False
    assert body_down["status"] == "DOWN"

    # Spin up local probe HTTP server and verify /livez=200 & /readyz=503 until connected
    server = await start_worker_health_server(state, host="127.0.0.1", port=0)
    port = server.sockets[0].getsockname()[1]
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=3.0) as client:
            live = await client.get("/livez")
            assert live.status_code == 200
            r_down = await client.get("/readyz")
            assert r_down.status_code == 503
            assert r_down.json()["status"] == "DOWN"

            state.temporal_connected = True
            state.worker_registered = True
            state.last_error = None
            r_up = await client.get("/readyz")
            assert r_up.status_code == 200
            assert r_up.json()["components"]["temporal"]["status"] == "UP"
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_p0_32_temporal_health_check_fails_closed_when_unreachable() -> None:
    ok, err = await check_temporal_health("127.0.0.1:19999", "default", timeout_seconds=0.3)
    assert ok is False
    assert err


def test_p0_35_external_infra_verifier_never_fabricates_unprovisioned_services(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Model a runner without external infrastructure; local CLI availability is not provisioning.
    monkeypatch.setattr("scripts.verify_external_infra.shutil.which", lambda _name: None)
    settings = Settings(environment="testing")
    report: dict[str, Any] = evaluate_external_infrastructure(settings)
    assert report["all_external_verified"] is False
    by_id = {c["id"]: c for c in report["checks"]}
    assert by_id["hashicorp_vault_credential_authority"]["status"] == "BLOCKED_MISSING_INFRA"
    assert by_id["s3_object_lock_compliance"]["status"] == "BLOCKED_MISSING_INFRA"
    assert by_id["kubernetes_dual_stack_cilium"]["status"] == "BLOCKED_MISSING_INFRA"
    assert by_id["aws_c6i_aurora_benchmarks"]["status"] == "BLOCKED_MISSING_INFRA"
