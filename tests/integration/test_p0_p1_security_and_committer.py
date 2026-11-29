"""Integration tests for P0-25 (MCP auth & resources), P1-26 (EvidenceBatchCommitter), P1-27 (OTel/metrics), P1-28 (cookie CSRF/logout)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from mcp.server.mcpserver.exceptions import MCPServerError, ResourceError, ToolError
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from proofrail.core.config import Settings, get_settings
from proofrail.core.errors import AuthorizationError, TenantIsolationError
from proofrail.evidence.chain import (
    EvidenceBatchCommitter,
    flush_tenant_pending_events,
    seal_hourly_merkle_root,
    set_active_evidence_committer,
)
from proofrail.idempotency.jcs import blake3_hash
from proofrail.infrastructure.database.models.evidence import (
    EvidenceRecord,
    MerkleAnchor,
    PendingEvent,
)
from proofrail.infrastructure.database.session import close_database_engine
from proofrail.infrastructure.redis.client import close_redis_client
from proofrail.mcp.server import build_proofrail_mcp_server, create_mcp_http_app
from proofrail.observability.telemetry import TelemetryConfigurationError, setup_telemetry
from tests.integration.execution_helpers import (
    create_test_admin_user,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture(autouse=True)
async def _cleanup_pools() -> AsyncGenerator[None, None]:
    await close_database_engine()
    await close_redis_client()
    yield
    await close_database_engine()
    await close_redis_client()


class _RecordingSpanExporter(SpanExporter):
    def __init__(self) -> None:
        self.spans: list[Any] = []

    def export(self, spans: Any) -> SpanExportResult:
        self.spans.extend(spans)
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None


def _migrator_engine():
    settings = get_settings()
    url = settings.migration_database_url.replace("postgresql+psycopg://", "postgresql+asyncpg://")
    if "proofrail_test" not in url:
        url = url.replace("/proofrail", "/proofrail_test")
    return create_async_engine(url, echo=False)


async def test_p0_25_mcp_tool_resource_auth_and_http_middleware(client: AsyncClient) -> None:
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, _ = await create_test_execution_hierarchy(tenant_a)
    _env_b, _ = await create_test_execution_hierarchy(tenant_b)

    admin_a_jwt, _ = await create_test_admin_user(tenant_a)
    agent_a_key, _ = await create_test_worker_agent(tenant_a, env_a)

    # Seed policy on tenant_a only
    pol_res = await client.post(
        "/api/v1/policies",
        json={
            "name": "TenantAMcpPolicy",
            "target_system": "stripe",
            "action_type": "payments.*",
            "cel_expression": "payload.amount >= 100",
            "effect": "ALLOW",
            "risk_weight": 0.1,
        },
        headers={"Authorization": f"Bearer {admin_a_jwt}", "X-Tenant-ID": tenant_a},
    )
    assert pol_res.status_code == 201

    # 1. Unauthenticated MCP server rejects tool & BOTH resources
    unauth_mcp = build_proofrail_mcp_server()
    with pytest.raises((ToolError, MCPServerError, AuthorizationError)):
        await unauth_mcp.call_tool("list_pending_approvals", {})
    with pytest.raises((ResourceError, MCPServerError, AuthorizationError, ValueError)):
        await unauth_mcp.read_resource("proofrail://policies/active")
    with pytest.raises((ResourceError, MCPServerError, AuthorizationError, ValueError)):
        await unauth_mcp.read_resource(f"proofrail://policies/{tenant_a}")

    # 2. Authenticated MCP server binds strictly to agent_a_key tenant
    auth_mcp = build_proofrail_mcp_server(session_api_key=agent_a_key)

    # Cross-tenant URI access MUST fail closed
    with pytest.raises(
        (ResourceError, MCPServerError, AuthorizationError, TenantIsolationError, ValueError)
    ):
        await auth_mcp.read_resource(f"proofrail://policies/{tenant_b}")

    # Malformed URI tenant MUST fail closed
    with pytest.raises(
        (ResourceError, MCPServerError, AuthorizationError, TenantIsolationError, ValueError)
    ):
        await auth_mcp.read_resource("proofrail://policies/not-a-uuid")

    # Matching tenant URI & active resource return tenant_a's policies
    active_raw = await auth_mcp.read_resource("proofrail://policies/active")
    active_text = active_raw[0].content if isinstance(active_raw, list) else str(active_raw)
    active_data = json.loads(active_text)
    assert any(p["name"] == "TenantAMcpPolicy" and p["tenant_id"] == tenant_a for p in active_data)

    scoped_raw = await auth_mcp.read_resource(f"proofrail://policies/{tenant_a}")
    scoped_text = scoped_raw[0].content if isinstance(scoped_raw, list) else str(scoped_raw)
    scoped_data = json.loads(scoped_text)
    assert any(p["name"] == "TenantAMcpPolicy" for p in scoped_data)

    # 3. Starlette Streamable HTTP MCP endpoint fails closed without Bearer / X-API-Key
    http_app = create_mcp_http_app()
    async with httpx.AsyncClient(
        transport=ASGITransport(app=http_app),
        base_url="http://mcp.local",
    ) as mcp_http:
        res_no_auth = await mcp_http.post(
            "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        )
        assert res_no_auth.status_code == 401
        assert res_no_auth.json()["error"] == "UNAUTHENTICATED"


async def test_p1_26_durable_evidence_discovery_concurrency_and_shutdown_drain(
    client: AsyncClient,
) -> None:
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, _ = await create_test_execution_hierarchy(tenant_a)
    env_b, _ = await create_test_execution_hierarchy(tenant_b)
    key_a, _ = await create_test_worker_agent(tenant_a, env_a)
    key_b, _ = await create_test_worker_agent(tenant_b, env_b)

    # Create two actions across separate tenants via API (leaves pending evidence rows in DB)
    r_a = await client.post(
        "/api/v1/actions/propose",
        json={
            "environment_id": env_a,
            "action_type": "mock.ping",
            "target_system": "mock",
            "idempotency_key": f"p126-a-{uuid4()}",
            "payload": {"v": 1},
            "risk_score": 0.1,
        },
        headers={"X-API-Key": key_a, "X-Tenant-ID": tenant_a},
    )
    r_b = await client.post(
        "/api/v1/actions/propose",
        json={
            "environment_id": env_b,
            "action_type": "mock.ping",
            "target_system": "mock",
            "idempotency_key": f"p126-b-{uuid4()}",
            "payload": {"v": 2},
            "risk_score": 0.1,
        },
        headers={"X-API-Key": key_b, "X-Tenant-ID": tenant_b},
    )
    assert r_a.status_code == 202 and r_b.status_code == 202
    action_a = UUID(r_a.json()["id"])

    # Brand new committer with ZERO register_tenant() calls discovers both from DB via proofrail_recovery
    fresh_committer = EvidenceBatchCommitter(batch_interval_ms=60)
    discovered = await fresh_committer.discover_tenants()
    assert UUID(tenant_a) in discovered
    assert UUID(tenant_b) in discovered

    # Append 6 extra pending events on tenant_a and flush concurrently from two DB sessions
    engine = _migrator_engine()
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with factory() as seed_sess:
        await seed_sess.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        for i in range(6):
            seed_sess.add(
                PendingEvent(
                    id=uuid4(),
                    tenant_id=UUID(tenant_a),
                    action_id=action_a,
                    event_type=f"CONCURRENT_EVT_{i}",
                    payload_hash=blake3_hash(f"idx-{i}"),
                    platform_signature=f"pending:{i}",
                    created_at=datetime.now(UTC),
                )
            )
        await seed_sess.commit()

    async def _worker_flush() -> None:
        async with factory() as s:
            await s.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": tenant_a},
            )
            await flush_tenant_pending_events(s, tenant_id=UUID(tenant_a))
            await s.commit()

    await asyncio.gather(_worker_flush(), _worker_flush(), _worker_flush())

    # Verify strict contiguous monotonic sequence numbers without duplicates
    async with factory() as check_sess:
        await check_sess.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        seqs = list(
            (
                await check_sess.execute(
                    select(EvidenceRecord.sequence_number)
                    .where(EvidenceRecord.tenant_id == UUID(tenant_a))
                    .order_by(EvidenceRecord.sequence_number.asc())
                )
            )
            .scalars()
            .all()
        )
        assert seqs == list(range(1, len(seqs) + 1))

        # Hourly Merkle root sealing rolls up committed records cleanly
        hourly = await seal_hourly_merkle_root(
            check_sess, tenant_id=UUID(tenant_a), window_end=datetime.now(UTC)
        )
        assert hourly is not None
        assert hourly.total_events == len(seqs)
        await check_sess.commit()

    # Shutdown stop() drains newly queued pending events cleanly
    async with factory() as drain_seed:
        await drain_seed.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        drain_seed.add(
            PendingEvent(
                id=uuid4(),
                tenant_id=UUID(tenant_a),
                action_id=action_a,
                event_type="SHUTDOWN_DRAIN_EVT",
                payload_hash=blake3_hash("drain"),
                platform_signature="pending:drain",
                created_at=datetime.now(UTC),
            )
        )
        await drain_seed.commit()

    fresh_committer.register_tenant(UUID(tenant_a))
    fresh_committer.start()
    drained = await fresh_committer.stop()
    assert isinstance(drained, int)

    async with factory() as verify_drain:
        await verify_drain.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_a},
        )
        remaining = (
            await verify_drain.execute(
                select(PendingEvent.id).where(PendingEvent.tenant_id == UUID(tenant_a))
            )
        ).all()
        assert remaining == []

    await engine.dispose()


async def test_p1_27_otel_tls_enforcement_trace_propagation_and_metrics(
    client: AsyncClient,
) -> None:
    # 1. Staging/production must fail closed when OTLP endpoint is HTTP or TLS disabled
    prod_base = {
        "environment": "production",
        "debug": False,
        "default_tenant_id": None,
        "secret_key": "prod-super-strong-jwt-secret-value-at-least-32-chars",
        "ledger_hmac_secret": "prod-super-strong-ledger-secret-32chars",
        "internal_auth_key_id": "prod-v1",
        "internal_auth_secret": "prod-internal-auth-secret-value-at-least-32",
        "database_password": "prod_db_password_strong_1",
        "migration_password": "prod_mig_password_strong_2",
        "auth_database_password": "prod_auth_password_strong_3",
        "recovery_database_password": "prod_rec_password_strong_4",
        "dispatcher_database_password": "prod_disp_password_strong_5",
        "redis_password": "prod_redis_password_strong_6",
        "cors_allowed_origins": ["https://console.proofrail.io"],
        "credential_authority_backend": "vault_http",
        "credential_authority_url": "https://vault.prod.internal:8200",
        "credential_authority_token": "hvs.prod-vault-token-123456",
        "evidence_signer_backend": "external_http_kms",
        "evidence_signer_url": "https://kms-signer.prod.internal:8200",
        "evidence_signer_token": "kms-prod-bearer-token-123456",
        "stream_c_kms_url": "https://kms.prod.internal:8200",
        "stream_c_kms_token": "kms-stream-c-token-123456",
        "stream_c_kms_key_id": "proofrail-stream-c",
        "s3_worm_bucket": "proofrail-prod-worm-bucket",
        "s3_ephemeral_bucket": "proofrail-prod-ephemeral-bucket",
        "otel_enabled": True,
    }
    with pytest.raises(ValueError, match="OTEL_EXPORTER_OTLP_ENDPOINT"):
        Settings(**{**prod_base, "otel_exporter_otlp_endpoint": "http://otel:4317"})
    with pytest.raises(ValueError, match="OTEL_EXPORTER_VERIFY_TLS"):
        Settings(
            **{
                **prod_base,
                "otel_exporter_otlp_endpoint": "https://otel:4317",
                "otel_exporter_verify_tls": False,
            }
        )

    # Also verify setup_telemetry() itself refuses staging non-HTTPS without silent Console fallback
    staging_cfg = Settings.model_construct(
        environment="staging",
        otel_enabled=True,
        otel_service_name="proofrail-test",
        otel_exporter_otlp_endpoint="http://plain-otel:4317",
        otel_exporter_verify_tls=True,
        otel_exporter_ca_cert_path=None,
    )
    with pytest.raises(TelemetryConfigurationError):
        setup_telemetry(staging_cfg, force_reconfigure=True)

    # 2. Live W3C TraceContext propagation + Prometheus metrics verification via InMemory exporter
    exporter = _RecordingSpanExporter()
    provider = setup_telemetry(get_settings(), span_exporter=exporter, force_reconfigure=True)

    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    agent_key, _ = await create_test_worker_agent(tenant_id, env_id)
    parent_trace = "4bf92f3577b34da6a3ce929d0e0e4736"

    res = await client.post(
        "/api/v1/actions/propose",
        json={
            "environment_id": env_id,
            "action_type": "payments.transfer",
            "target_system": "stripe",
            "idempotency_key": f"otel-{uuid4()}",
            "payload": {"amount": 25},
            "risk_score": 0.1,
        },
        headers={
            "X-API-Key": agent_key,
            "X-Tenant-ID": tenant_id,
            "traceparent": f"00-{parent_trace}-00f067aa0ba902b7-01",
        },
    )
    assert res.status_code == 202
    assert res.headers.get("traceparent", "").startswith(f"00-{parent_trace}-")

    provider.force_flush()
    span_names = {s.name for s in exporter.spans}
    assert "action.propose" in span_names
    assert "policy.evaluate" in span_names
    assert all(format(s.context.trace_id, "032x") == parent_trace for s in exporter.spans)

    metrics_res = await client.get("/metrics")
    assert metrics_res.status_code == 200
    assert "proofrail_action_proposals_total" in metrics_res.text
    assert "proofrail_policy_decisions_total" in metrics_res.text


async def test_p1_28_backend_httponly_cookie_csrf_guard_and_logout(client: AsyncClient) -> None:
    tenant_id = str(uuid4())
    await create_test_execution_hierarchy(tenant_id)
    _jwt, user_id = await create_test_admin_user(tenant_id)

    # Look up the generated admin email to test real POST /api/v1/auth/login
    engine = _migrator_engine()
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with factory() as sess:
        await sess.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        email = (
            await sess.execute(
                text("SELECT email FROM identity.users WHERE id = :uid"),
                {"uid": UUID(user_id)},
            )
        ).scalar_one()
    await engine.dispose()

    login_res = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "Pass123!Safe", "tenant_id": tenant_id},
    )
    assert login_res.status_code == 200
    cookie_token = login_res.cookies.get("proofrail_session")
    assert cookie_token

    # Cookie-only mutating request WITHOUT CSRF / JSON headers must be rejected
    csrf_reject = await client.post(
        "/api/v1/system/ingress-freeze",
        content=b"frozen=true",
        headers={"Content-Type": "text/plain"},
    )
    assert csrf_reject.status_code == 403

    # Cookie + X-Requested-With + JSON succeeds cleanly
    freeze_ok = await client.post(
        "/api/v1/system/ingress-freeze",
        json={"frozen": False, "reason": "CSRF verified"},
        headers={"X-Requested-With": "fetch", "X-Tenant-ID": tenant_id},
    )
    assert freeze_ok.status_code == 200

    # Logout invalidates token in Redis & clears cookie
    out = await client.post(
        "/api/v1/auth/logout",
        headers={"X-Requested-With": "fetch", "X-Tenant-ID": tenant_id},
    )
    assert out.status_code == 200

    # Reusing the logged-out JWT fails 401
    reused = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {cookie_token}"},
    )
    assert reused.status_code == 401


async def test_p1_34_discovery_failure_degrades_readiness_metrics_and_recovers(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import proofrail.evidence.chain as chain_mod

    committer = EvidenceBatchCommitter(batch_interval_ms=100, failure_threshold=2)
    set_active_evidence_committer(committer)
    orig_factory = chain_mod.get_recovery_session_factory
    try:

        def _broken_factory() -> Any:
            raise RuntimeError("Simulated recovery pool DB outage")

        monkeypatch.setattr(chain_mod, "get_recovery_session_factory", _broken_factory)

        # First failure -> DEGRADED + alertable metrics incremented
        await committer.discover_tenants()
        assert committer.consecutive_discovery_failures == 1
        assert committer.is_healthy()[0] == "DEGRADED"
        ev_deg = await client.get("/health/evidence")
        assert ev_deg.status_code == 200
        assert ev_deg.json()["status"] == "DEGRADED"

        # Second consecutive failure -> DOWN + /readyz & /health/evidence return 503
        await committer.discover_tenants()
        assert committer.consecutive_discovery_failures == 2
        assert committer.is_healthy()[0] == "DOWN"

        ev_down = await client.get("/health/evidence")
        assert ev_down.status_code == 503
        assert ev_down.json()["status"] == "DOWN"
        assert ev_down.json()["healthy"] is False

        ready_down = await client.get("/readyz")
        assert ready_down.status_code == 503
        assert ready_down.json()["status"] == "DOWN"
        assert ready_down.json()["components"]["evidence_committer"]["status"] == "DOWN"

        metrics_res = await client.get("/metrics")
        assert "proofrail_evidence_discovery_failures_total" in metrics_res.text
        assert "proofrail_evidence_discovery_consecutive_failures" in metrics_res.text

        with pytest.raises(RuntimeError, match="Simulated recovery pool DB outage"):
            await committer.discover_tenants(raise_on_error=True)

        # Recover DB connectivity -> auto-heals back to 200 UP
        monkeypatch.setattr(chain_mod, "get_recovery_session_factory", orig_factory)
        await committer.discover_tenants()
        assert committer.consecutive_discovery_failures == 0
        ready_up = await client.get("/readyz")
        assert ready_up.status_code == 200
        assert ready_up.json()["components"]["evidence_committer"]["status"] == "UP"
    finally:
        set_active_evidence_committer(None)


async def test_p1_34_durable_hourly_sealing_across_restarts_and_replicas(
    client: AsyncClient,
) -> None:
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    key, _ = await create_test_worker_agent(tenant_id, env_id)

    res = await client.post(
        "/api/v1/actions/propose",
        json={
            "environment_id": env_id,
            "action_type": "mock.ping",
            "target_system": "mock",
            "idempotency_key": f"p134-{uuid4()}",
            "payload": {"v": 42},
            "risk_score": 0.1,
        },
        headers={"X-API-Key": key, "X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 202

    engine = _migrator_engine()
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    # Flush initial batch, wait past 1.0s durable schedule threshold, then run concurrent replicas
    async with factory() as sess:
        await sess.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        await flush_tenant_pending_events(sess, tenant_id=UUID(tenant_id))
        await sess.commit()

    await asyncio.sleep(1.1)

    # Add a second batch event & run concurrent restarted committer replicas (only ONE hourly root expected)
    async with factory() as sess:
        await sess.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        sess.add(
            PendingEvent(
                id=uuid4(),
                tenant_id=UUID(tenant_id),
                action_id=UUID(res.json()["id"]),
                event_type="RESTART_HOURLY_EVT",
                payload_hash=blake3_hash("hourly-restart"),
                platform_signature="pending:restart",
                created_at=datetime.now(UTC),
            )
        )
        await sess.commit()

    replica_1 = EvidenceBatchCommitter(hourly_interval_seconds=1.0)
    replica_2 = EvidenceBatchCommitter(hourly_interval_seconds=1.0)
    replica_1.register_tenant(UUID(tenant_id))
    replica_2.register_tenant(UUID(tenant_id))
    await asyncio.gather(replica_1.flush_once(), replica_2.flush_once())

    # Immediate restart of replica_3 must NOT duplicate HOURLY anchor because schedule is durable in PG
    replica_3 = EvidenceBatchCommitter(hourly_interval_seconds=1.0)
    replica_3.register_tenant(UUID(tenant_id))
    await replica_3.flush_once()

    async with factory() as check:
        await check.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        hourly_rows = list(
            (
                await check.execute(
                    select(MerkleAnchor).where(
                        MerkleAnchor.tenant_id == UUID(tenant_id),
                        MerkleAnchor.anchor_scope == "HOURLY",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(hourly_rows) == 1

    # Advancing past the next interval + new event allows restarted replica_4 to seal next durable window
    await asyncio.sleep(1.1)
    async with factory() as sess:
        await sess.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        sess.add(
            PendingEvent(
                id=uuid4(),
                tenant_id=UUID(tenant_id),
                action_id=UUID(res.json()["id"]),
                event_type="RESTART_HOURLY_EVT_2",
                payload_hash=blake3_hash("hourly-restart-2"),
                platform_signature="pending:restart2",
                created_at=datetime.now(UTC),
            )
        )
        await sess.commit()

    replica_4 = EvidenceBatchCommitter(hourly_interval_seconds=1.0)
    replica_4.register_tenant(UUID(tenant_id))
    await replica_4.flush_once()

    async with factory() as check2:
        await check2.execute(
            text("SELECT set_config('app.current_tenant_id', :tid, true)"),
            {"tid": tenant_id},
        )
        hourly_rows_after = list(
            (
                await check2.execute(
                    select(MerkleAnchor).where(
                        MerkleAnchor.tenant_id == UUID(tenant_id),
                        MerkleAnchor.anchor_scope == "HOURLY",
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(hourly_rows_after) == 2

    await engine.dispose()
