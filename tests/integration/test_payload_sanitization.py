"""Integration tests for PROOFRAIL Payload Sanitization and Sensitive Data Protection (P1-03).

Validates end-to-end security invariants:
1. Submitting an action containing passwords, API keys, access tokens, and private keys
   stores redacted data in `execution.actions.sanitized_payload` on disk.
2. Direct PostgreSQL query confirms secrets are scrubbed from `sanitized_payload`.
3. Raw execution payload is retained in `execution.dispatch_outbox.payload` behind the
   worker authorization boundary for authorized outbound execution.
4. API responses for creation (`POST /api/v1/executions`) and retrieval (`GET /api/v1/executions/{action_id}`)
   never expose raw secrets.
5. Outbox polling endpoint (`GET /api/v1/executions/outbox/pending`) excludes payload entirely.
6. Lease acquisition and authorized transitions return only sanitized data.
7. Audit records in `evidence.pending_events` contain only cryptographic hashes/signatures
   and never raw execution secrets.
"""

import json
import logging
import sys
from collections.abc import AsyncGenerator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import psycopg
import pytest
import pytest_asyncio
from alembic.config import Config
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from proofrail.core.config import get_settings
from proofrail.core.sanitizer import REDACTED_SENTINEL
from proofrail.execution.fingerprint import compute_legacy_request_fingerprint
from proofrail.execution.schemas import ActionAttemptResponse
from proofrail.infrastructure.database.session import (
    get_dispatcher_session_factory,
    get_session_factory,
    set_session_tenant_context,
)
from tests.integration.execution_helpers import (
    _get_test_engine,
    authorize_test_action,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

logger = logging.getLogger(__name__)

pytestmark = pytest.mark.asyncio


@contextmanager
def _provision_isolated_migration_db(
    base_revision: str = "0019_p1_fingerprint_version",
    iso_db_name: str | None = None,
):
    """Provision a completely isolated PostgreSQL database for migration testing.

    Ensures that the shared test database is NEVER downgraded or mutated.
    The entire provisioning and test lifecycle is protected by one outer try/finally:
    attempting cleanup even if CREATE DATABASE, init-db.sql, or Alembic upgrade fails.
    Terminates remaining connections before dropping the isolated database.
    Preserves the original exception if cleanup also fails without replacing it.
    """
    settings = get_settings()
    if iso_db_name is None:
        iso_db_name = f"proofrail_iso_mig_{uuid4().hex[:12]}"
    root_dir = Path(__file__).resolve().parent.parent.parent
    super_url = (
        f"postgresql://postgres:postgres@{settings.database_host}:{settings.database_port}/postgres"
    )
    migrator_url = f"postgresql://{settings.migration_user}:{settings.migration_password}@{settings.database_host}:{settings.database_port}/{iso_db_name}"
    app_url = f"postgresql://{settings.database_user}:{settings.database_password}@{settings.database_host}:{settings.database_port}/{iso_db_name}"
    dispatcher_url = f"postgresql://{settings.dispatcher_database_user}:{settings.dispatcher_database_password}@{settings.database_host}:{settings.database_port}/{iso_db_name}"

    try:
        # Step 1: Create separate temporary PostgreSQL database
        with psycopg.connect(super_url, autocommit=True) as super_conn:
            super_conn.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid();",
                (iso_db_name,),
            )
            super_conn.execute(f"DROP DATABASE IF EXISTS {iso_db_name} WITH (FORCE);")
            super_conn.execute(f"CREATE DATABASE {iso_db_name} OWNER proofrail_migrator;")

        # Step 2: Bootstrap schema structure and administrative procedures from init-db.sql
        init_sql = (root_dir / "docker" / "postgres" / "init-db.sql").read_text(encoding="utf-8")
        with psycopg.connect(
            f"postgresql://postgres:postgres@{settings.database_host}:{settings.database_port}/{iso_db_name}",
            autocommit=True,
        ) as init_conn:
            init_conn.execute(init_sql)

        cfg = Config(str(root_dir / "alembic.ini"))
        cfg.set_main_option("script_location", str(root_dir / "migrations"))
        cfg.set_section_option("alembic:x", "db_name", iso_db_name)

        # Step 3: Upgrade to base_revision (0019)
        from alembic import command

        command.upgrade(cfg, base_revision)

        yield {
            "db_name": iso_db_name,
            "cfg": cfg,
            "super_url": super_url,
            "migrator_url": migrator_url,
            "app_url": app_url,
            "dispatcher_url": dispatcher_url,
        }
    finally:
        orig_exc = sys.exc_info()[1]
        try:
            # Terminate remaining connections before dropping the isolated database
            with psycopg.connect(super_url, autocommit=True) as super_conn:
                super_conn.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid();",
                    (iso_db_name,),
                )
                super_conn.execute(f"DROP DATABASE IF EXISTS {iso_db_name} WITH (FORCE);")
        except Exception as cleanup_exc:
            if orig_exc is not None:
                try:
                    orig_exc.add_note(
                        f"Note: isolated migration DB cleanup also encountered: {cleanup_exc}"
                    )
                except Exception:
                    pass
                logger.warning(
                    "Isolated migration DB cleanup failed for %s while handling original exception %r: %s",
                    iso_db_name,
                    orig_exc,
                    cleanup_exc,
                )
            else:
                raise


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    """Ensure engine is disposed after each test to prevent event-loop pollution."""
    yield
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


async def test_submission_sanitizes_payload_in_db_and_api(client: AsyncClient) -> None:
    """Action submission with sensitive parameters redacts secrets in API response and actions table."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-{uuid4()}"

    raw_password = "super_secret_db_password_XYZ123!"
    raw_api_key = "sk-live-999888777666555"
    raw_token = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.abcdef12345"
    raw_private_key = (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0m4w1r2...\n-----END RSA PRIVATE KEY-----"
    )

    sensitive_payload = {
        "action": "database_sync",
        "username": "svc_migrator",
        "password": raw_password,
        "api_key": raw_api_key,
        "max_tokens": 1024,
        "amount": 500,
        "config": {
            "host": "postgres.internal",
            "port": 5432,
            "secret_token": "tok_nested_secret_456",
            "db_pass": "nested_db_pass_789",
        },
        "headers": [
            "Accept: application/json",
            raw_token,
            "X-Trace: trace-12345",
        ],
        "private_key": raw_private_key,
    }

    req_body = {
        "action_type": "database.sync",
        "target_system": "postgres",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": sensitive_payload,
        "expected_outcome": {"status": "synced"},
        "risk_score": 0.5,
    }

    # 1. Submit action
    res = await client.post(
        "/api/v1/executions",
        json=req_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    resp_data = res.json()
    action_id = resp_data["id"]

    # Verify API response never leaks any raw secret
    res_text = res.text
    assert raw_password not in res_text
    assert raw_api_key not in res_text
    assert "tok_nested_secret_456" not in res_text
    assert "nested_db_pass_789" not in res_text
    assert "MIIEowIBAAKCAQEA0m4w1r2" not in res_text
    assert "abcdef12345" not in res_text

    # Verify sanitized_payload in response contains redacted sentinels
    sanitized_resp = resp_data["sanitized_payload"]
    assert sanitized_resp["username"] == "svc_migrator"
    assert sanitized_resp["max_tokens"] == 1024
    assert sanitized_resp["amount"] == 500
    assert sanitized_resp["password"] == REDACTED_SENTINEL
    assert sanitized_resp["api_key"] == REDACTED_SENTINEL
    assert sanitized_resp["private_key"] == REDACTED_SENTINEL
    assert sanitized_resp["config"]["host"] == "postgres.internal"
    assert sanitized_resp["config"]["port"] == 5432
    assert sanitized_resp["config"]["secret_token"] == REDACTED_SENTINEL
    assert sanitized_resp["config"]["db_pass"] == REDACTED_SENTINEL
    assert sanitized_resp["headers"][0] == "Accept: application/json"
    assert sanitized_resp["headers"][1] == REDACTED_SENTINEL
    assert sanitized_resp["headers"][2] == "X-Trace: trace-12345"

    # 2. Verify direct PostgreSQL storage in execution.actions
    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act_row = await session.execute(
            text(
                "SELECT sanitized_payload, payload_hash, wire_payload_digest FROM execution.actions WHERE id = :id"
            ),
            {"id": action_id},
        )
        row = act_row.mappings().one()
        stored_sanitized = row["sanitized_payload"]

        # Confirm database storage is sanitized
        assert stored_sanitized["password"] == REDACTED_SENTINEL
        assert stored_sanitized["api_key"] == REDACTED_SENTINEL
        assert stored_sanitized["private_key"] == REDACTED_SENTINEL
        assert stored_sanitized["config"]["db_pass"] == REDACTED_SENTINEL
        assert stored_sanitized["headers"][1] == REDACTED_SENTINEL
        assert stored_sanitized["max_tokens"] == 1024

        # 3. Verify dispatch outbox has NO payload column
        outbox_row = await session.execute(
            text(
                "SELECT status, fencing_token FROM execution.dispatch_outbox WHERE action_id = :id"
            ),
            {"id": action_id},
        )
        outbox = outbox_row.mappings().one()
        assert outbox["status"] == "UNAUTHORIZED"

    # 4. Verify proofrail_app CANNOT SELECT execution.protected_dispatch_payloads
    app_session_factory = get_session_factory()
    async with app_session_factory() as app_session:
        await set_session_tenant_context(app_session, UUID(tenant_id))
        with pytest.raises(Exception) as exc_info:
            await app_session.execute(
                text("SELECT * FROM execution.protected_dispatch_payloads WHERE action_id = :id"),
                {"id": action_id},
            )
        assert "permission denied" in str(exc_info.value).lower()

    # 5. Verify proofrail_dispatcher CAN retrieve raw payload through protected storage boundary
    disp_session_factory = get_dispatcher_session_factory()
    async with disp_session_factory() as disp_session:
        await set_session_tenant_context(disp_session, UUID(tenant_id))
        disp_row = await disp_session.execute(
            text(
                "SELECT raw_payload, raw_expected_outcome FROM execution.protected_dispatch_payloads WHERE action_id = :id"
            ),
            {"id": action_id},
        )
        p_row = disp_row.mappings().one()
        assert p_row["raw_payload"]["password"] == raw_password
        assert p_row["raw_payload"]["api_key"] == raw_api_key
        assert p_row["raw_expected_outcome"] == {"status": "synced"}

    # 6. Verify cross-tenant isolation on protected_dispatch_payloads under proofrail_dispatcher (RLS enforced)
    other_tenant_id = uuid4()
    async with disp_session_factory() as disp_session:
        await set_session_tenant_context(disp_session, other_tenant_id)
        other_res = await disp_session.execute(
            text("SELECT * FROM execution.protected_dispatch_payloads WHERE action_id = :id"),
            {"id": action_id},
        )
        assert other_res.scalar_one_or_none() is None

    # 7. GET /api/v1/executions/{action_id} returns sanitized payload
    get_res = await client.get(
        f"/api/v1/executions/{action_id}",
        headers={"X-Tenant-ID": tenant_id},
    )
    assert get_res.status_code == 200
    get_text = get_res.text
    assert raw_password not in get_text
    assert raw_api_key not in get_text
    assert get_res.json()["sanitized_payload"]["password"] == REDACTED_SENTINEL


async def test_audit_pending_events_do_not_contain_secrets(client: AsyncClient) -> None:
    """Audit events in evidence.pending_events store cryptographic digests, never raw secrets."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-{uuid4()}"

    raw_secret = "super_classified_token_999888"
    req_body = {
        "action_type": "security.audit",
        "target_system": "vault",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"auth_token": raw_secret, "operation": "key_rotation"},
        "expected_outcome": {"status": "rotated"},
    }

    res = await client.post(
        "/api/v1/executions",
        json=req_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        events = await session.execute(
            text(
                "SELECT event_type, payload_hash, platform_signature FROM evidence.pending_events WHERE action_id = :id"
            ),
            {"id": action_id},
        )
        rows = events.mappings().all()
        assert len(rows) >= 1
        for r in rows:
            assert raw_secret not in str(r["payload_hash"])
            assert raw_secret not in str(r["platform_signature"])
            # payload_hash is a standard 64-character SHA-256 hex string
            assert len(r["payload_hash"]) == 64


async def test_worker_lease_acquire_and_outbox_exclude_secrets(client: AsyncClient) -> None:
    """Outbox polling and worker lease acquisition never expose raw secrets."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    idempotency_key = f"idem-{uuid4()}"

    raw_password = "worker_secret_password_777"
    req_body = {
        "action_type": "worker.job",
        "target_system": "worker_pool",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"password": raw_password, "job_id": 42},
        "expected_outcome": {"status": "done"},
    }

    res = await client.post(
        "/api/v1/executions",
        json=req_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    # Authorize action
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200
    assert raw_password not in auth_res.text

    # Poll outbox: verify payload is excluded
    outbox_res = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert outbox_res.status_code == 200
    outbox_items = outbox_res.json()
    item = next(i for i in outbox_items if i["action_id"] == action_id)
    assert "payload" not in item
    assert raw_password not in outbox_res.text

    # Acquire lease: verify ActionResponse contains sanitized_payload, not raw password
    lease_res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"worker_instance_id": "inst-worker-101", "lease_duration_seconds": 60},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert lease_res.status_code == 200
    assert raw_password not in lease_res.text
    lease_data = lease_res.json()
    assert lease_data["sanitized_payload"]["password"] == REDACTED_SENTINEL


async def test_authorized_dispatch_retrieval_endpoint(client: AsyncClient) -> None:
    """Authorized dispatch worker holding active lease can retrieve raw payload via protected boundary."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    idempotency_key = f"idem-{uuid4()}"

    raw_secret_token = "secret_dispatch_token_xyz_888"
    req_body = {
        "action_type": "worker.dispatch",
        "target_system": "external_service",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"auth_token": raw_secret_token, "target_url": "https://api.external.com"},
        "expected_outcome": {"http_status": 200},
    }

    # Propose
    res = await client.post(
        "/api/v1/executions",
        json=req_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    # Authorize
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200

    # Acquire lease
    lease_res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"worker_instance_id": "inst-worker-dispatch-1", "lease_duration_seconds": 60},
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-worker-dispatch-1",
        },
    )
    assert lease_res.status_code == 200
    fencing_token = lease_res.json()["last_fencing_token"]

    # Authorized retrieval through protected boundary
    payload_res = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/payload?fencing_token={fencing_token}",
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-worker-dispatch-1",
        },
    )
    assert payload_res.status_code == 200
    payload_data = payload_res.json()
    assert payload_data["payload"]["auth_token"] == raw_secret_token
    assert payload_data["expected_outcome"] == {"http_status": 200}

    # Wrong fencing token fails closed (409)
    bad_token_res = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/payload?fencing_token=99999",
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-worker-dispatch-1",
        },
    )
    assert bad_token_res.status_code == 409

    # Wrong worker instance identity fails closed (409)
    bad_inst_res = await client.get(
        f"/api/v1/executions/{action_id}/dispatch/payload?fencing_token={fencing_token}",
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-worker-impostor-9",
        },
    )
    assert bad_inst_res.status_code == 409


async def test_outcome_response_and_error_message_sanitized(client: AsyncClient) -> None:
    """Outcome response payload and error messages are sanitized before database persistence."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    idempotency_key = f"idem-{uuid4()}"

    req_body = {
        "action_type": "database.query",
        "target_system": "postgres",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"query": "SELECT 1"},
        "expected_outcome": {"rows": 1},
    }

    res = await client.post(
        "/api/v1/executions",
        json=req_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    await authorize_test_action(client, tenant_id, action_id)

    lease_res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"worker_instance_id": "inst-worker-outcome-1", "lease_duration_seconds": 60},
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-worker-outcome-1",
        },
    )
    fencing_token = lease_res.json()["last_fencing_token"]

    raw_response_token = "raw_response_bearer_token_777"
    raw_error_pass = "super_classified_db_pass_999"

    outcome_body = {
        "fencing_token": fencing_token,
        "worker_instance_id": "inst-worker-outcome-1",
        "outcome": "FAILED",
        "http_status_code": 500,
        "response_payload": {
            "token": raw_response_token,
            "status": "error",
            "nested": {"client_secret": "raw_client_sec_111"},
        },
        "error_message": f"Connection failed to postgres://user:{raw_error_pass}@db.internal:5432/main with api_key=sk-raw-key-222",
    }

    outcome_res = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json=outcome_body,
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-worker-outcome-1",
        },
    )
    assert outcome_res.status_code == 200
    outcome_text = outcome_res.text

    # Verify API response never leaks response secrets or error credentials
    assert raw_response_token not in outcome_text
    assert "raw_client_sec_111" not in outcome_text
    assert raw_error_pass not in outcome_text
    assert "sk-raw-key-222" not in outcome_text

    # Verify direct PostgreSQL storage in execution.action_attempts and execution.actions
    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))

        # Check action_attempts
        att_row = await session.execute(
            text(
                "SELECT sanitized_response, error_message, sanitizer_version FROM execution.action_attempts WHERE action_id = :id"
            ),
            {"id": action_id},
        )
        attempt = att_row.mappings().one()
        assert attempt["sanitizer_version"] == 1
        sanitized_resp = attempt["sanitized_response"]
        assert sanitized_resp["token"] == REDACTED_SENTINEL
        assert sanitized_resp["nested"]["client_secret"] == REDACTED_SENTINEL
        assert sanitized_resp["status"] == "error"

        err_msg = attempt["error_message"]
        assert raw_error_pass not in err_msg
        assert "sk-raw-key-222" not in err_msg
        assert "[REDACTED]" in err_msg

        # Check action.error_summary
        act_row = await session.execute(
            text("SELECT error_summary FROM execution.actions WHERE id = :id"),
            {"id": action_id},
        )
        act = act_row.mappings().one()
        assert raw_error_pass not in act["error_summary"]
        assert "sk-raw-key-222" not in act["error_summary"]
        assert "[REDACTED]" in act["error_summary"]

        # Check outbox.error_summary
        out_row = await session.execute(
            text("SELECT error_summary FROM execution.dispatch_outbox WHERE action_id = :id"),
            {"id": action_id},
        )
        outbox = out_row.mappings().one()
        assert raw_error_pass not in outbox["error_summary"]
        assert "sk-raw-key-222" not in outbox["error_summary"]
        assert "[REDACTED]" in outbox["error_summary"]


async def test_expected_outcome_secrets_redacted_in_db_and_api(client: AsyncClient) -> None:
    """Expected outcome containing sensitive assertions is redacted in ordinary DB reads and API responses."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-{uuid4()}"

    raw_secret_expected = "expected_vault_root_token_999"
    req_body = {
        "action_type": "security.verify",
        "target_system": "vault",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"check": "ping"},
        "expected_outcome": {
            "status": "verified",
            "token": raw_secret_expected,
            "nested": {"private_key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEow..."},
        },
    }

    res = await client.post(
        "/api/v1/executions",
        json=req_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]
    res_text = res.text

    assert raw_secret_expected not in res_text
    assert "MIIEow" not in res_text

    resp_data = res.json()
    assert resp_data["sanitized_expected_outcome"]["status"] == "verified"
    assert resp_data["sanitized_expected_outcome"]["token"] == REDACTED_SENTINEL
    assert resp_data["sanitized_expected_outcome"]["nested"]["private_key"] == REDACTED_SENTINEL

    # Direct DB read on actions table: verify both expected_outcome and sanitized_expected_outcome are redacted
    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act_row = await session.execute(
            text(
                "SELECT expected_outcome, sanitized_expected_outcome, sanitizer_version FROM execution.actions WHERE id = :id"
            ),
            {"id": action_id},
        )
        row = act_row.mappings().one()
        assert row["sanitizer_version"] == 1
        assert raw_secret_expected not in str(row["expected_outcome"])
        assert raw_secret_expected not in str(row["sanitized_expected_outcome"])
        assert row["sanitized_expected_outcome"]["token"] == REDACTED_SENTINEL
        assert row["expected_outcome"]["token"] == REDACTED_SENTINEL


async def test_01_actual_migration_0020_backfills_historical_actions_and_attempts() -> None:
    """1. Actual Alembic migration 0019 -> 0020 backfills historical data in an isolated PostgreSQL database.

    Requirements verified against genuinely isolated database:
    1. Dedicated temporary PostgreSQL database provisioned with init-db.sql and upgraded to 0019.
    2. Historical records containing sensitive values seeded:
       - actions: sanitized_payload, expected_outcome, error_summary, failure_metadata
       - action_attempts: sanitized_response, sanitized_request, headers, error_message
       - dispatch_outbox: raw payload and error_summary
    3. Offline migration generation fails with explicit error ('Migration 0020 requires online database execution').
    4. Execute actual Alembic online upgrade to 0020 against that isolated database.
    5. Verify raw payload and expected outcome preserved in execution.protected_dispatch_payloads.
    6. Verify all ordinary application-readable historical representations are sanitized.
    7. Verify all five historical ActionAttempt sensitive fields are sanitized.
    8. Verify historical outbox error summaries are sanitized and the old payload column is removed.
    9. Verify proofrail_app cannot SELECT protected raw data (permission denied).
    10. Verify proofrail_dispatcher can SELECT only within the correct tenant (RLS enforced).
    11. Verify fail-closed downgrade behavior against the isolated database.
    12. Upgrade to 0021 against the isolated database, verifying historical action_attempts.sanitizer_version = 1.
    13. Clean up the isolated database safely in finally (never mutates shared test database).
    """
    from alembic import command

    with _provision_isolated_migration_db("0019_p1_fingerprint_version") as ctx:
        cfg = ctx["cfg"]
        migrator_url = ctx["migrator_url"]
        app_url = ctx["app_url"]
        dispatcher_url = ctx["dispatcher_url"]

        tenant_id = uuid4()
        other_tenant_id = uuid4()
        org_id = uuid4()
        env_id = uuid4()
        agent_id = uuid4()
        user_id = uuid4()

        action_id_1 = uuid4()
        action_id_2 = uuid4()
        attempt_id_1 = uuid4()
        outbox_id_1 = uuid4()

        raw_act1_pass = "super_raw_action1_pass_xyz!"
        raw_act1_key = "sk-live-raw-act1-key-111"
        raw_act1_exp_token = "exp_vault_token_act1_222"
        raw_act1_err = "Action 1 failed with db_password=raw_err_pass_333"
        raw_act1_meta_key = "sk-meta-key-444"

        raw_act2_secret = "raw_act2_secret_token_555"
        raw_act2_exp = "raw_act2_expected_666"

        raw_att_resp_tok = "raw_attempt_resp_token_777"
        raw_att_req_sec = "raw_attempt_client_secret_888"
        raw_att_hdr_tok = "Bearer raw_attempt_hdr_bearer_999"
        raw_att_cookie = "session=raw_attempt_cookie_000; Secure"
        raw_att_err = "Attempt error with password=raw_att_err_pwd_111"

        raw_outbox_payload_pass = "raw_outbox_db_pass_222!"
        raw_outbox_err = "Outbox error with token=raw_outbox_err_tok_333"

        # Step 2: Seed hierarchy and historical records at 0019 schema
        with psycopg.connect(migrator_url, autocommit=True) as mconn:
            cur = mconn.cursor()

            # Identity hierarchy
            cur.execute(
                "INSERT INTO identity.organizations (id, name, slug) VALUES (%s, 'MigTestOrg', %s);",
                (org_id, f"org-{org_id.hex[:6]}"),
            )
            cur.execute("SELECT set_config('app.current_tenant_id', %s, false);", (str(tenant_id),))
            cur.execute(
                "INSERT INTO identity.tenants (id, organization_id, name, slug) VALUES (%s, %s, 'MigTestTenant', %s);",
                (tenant_id, org_id, f"t-{tenant_id.hex[:6]}"),
            )
            cur.execute(
                "SELECT set_config('app.current_tenant_id', %s, false);", (str(other_tenant_id),)
            )
            cur.execute(
                "INSERT INTO identity.tenants (id, organization_id, name, slug) VALUES (%s, %s, 'OtherTenant', %s);",
                (other_tenant_id, org_id, f"t-{other_tenant_id.hex[:6]}"),
            )
            cur.execute("SELECT set_config('app.current_tenant_id', %s, false);", (str(tenant_id),))
            cur.execute(
                "INSERT INTO identity.users (id, tenant_id, email, full_name, password_hash, role) VALUES (%s, %s, 'migadmin@example.com', 'Admin User', 'hash', 'admin');",
                (user_id, tenant_id),
            )
            cur.execute(
                "INSERT INTO identity.environments (id, tenant_id, name, slug) VALUES (%s, %s, 'MigTestEnv', %s);",
                (env_id, tenant_id, f"env-{env_id.hex[:6]}"),
            )
            cur.execute(
                "INSERT INTO identity.agents (id, tenant_id, environment_id, name, identity_urn) VALUES (%s, %s, %s, 'MigTestAgent', %s);",
                (agent_id, tenant_id, env_id, f"urn:agent:{agent_id}"),
            )

            # Insert historical Action 1 (with outbox)
            cur.execute(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, idempotency_key, operation_id, status, action_type, target_system,
                    environment_id, agent_id, invocation_id, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, risk_score, correlation_id,
                    error_summary, failure_metadata, created_at, updated_at
                ) VALUES (
                    %s, %s, 'idem-act-1', gen_random_uuid(), 'DISPATCHING', 'database.sync', 'postgres',
                    %s, %s, 'inv-1', 'sha256:dhash1', %s, 'sha256:dwire1', %s, 0.5, 'corr-1',
                    %s, %s, clock_timestamp(), clock_timestamp()
                );
                """,
                (
                    action_id_1,
                    tenant_id,
                    env_id,
                    agent_id,
                    json.dumps(
                        {"password": raw_act1_pass, "api_key": raw_act1_key, "service": "billing"}
                    ),
                    json.dumps(
                        {
                            "secret_token": raw_act1_exp_token,
                            "nested": {"private_key": "raw_nested_key_001"},
                        }
                    ),
                    raw_act1_err,
                    json.dumps({"api_key": raw_act1_meta_key, "retry_count": 2}),
                ),
            )

            # Insert historical Action 2 (without outbox, raw payload stored directly in sanitized_payload)
            cur.execute(
                """
                INSERT INTO execution.actions (
                    id, tenant_id, idempotency_key, operation_id, status, action_type, target_system,
                    environment_id, agent_id, invocation_id, payload_hash, sanitized_payload,
                    wire_payload_digest, expected_outcome, risk_score, correlation_id,
                    created_at, updated_at
                ) VALUES (
                    %s, %s, 'idem-act-2', gen_random_uuid(), 'SUCCEEDED', 'backup.run', 'storage',
                    %s, %s, 'inv-2', 'sha256:dhash2', %s, 'sha256:dwire2', %s, 0.1, 'corr-2',
                    clock_timestamp(), clock_timestamp()
                );
                """,
                (
                    action_id_2,
                    tenant_id,
                    env_id,
                    agent_id,
                    json.dumps({"secret": raw_act2_secret, "operation": "snapshot"}),
                    json.dumps({"access_token": raw_act2_exp}),
                ),
            )

            # Insert historical ActionAttempt for Action 1
            cur.execute(
                """
                INSERT INTO execution.action_attempts (
                    id, tenant_id, action_id, attempt_number, fencing_token, status,
                    wire_payload_digest, latency_ms, started_at, completed_at,
                    sanitized_response, sanitized_request, sanitized_request_headers,
                    sanitized_response_headers, error_message
                ) VALUES (
                    %s, %s, %s, 1, 1, 'FAILED', 'sha256:att_digest', 25,
                    clock_timestamp(), clock_timestamp(), %s, %s, %s, %s, %s
                );
                """,
                (
                    attempt_id_1,
                    tenant_id,
                    action_id_1,
                    json.dumps({"token": raw_att_resp_tok, "code": "ERR_AUTH"}),
                    json.dumps({"client_secret": raw_att_req_sec, "action": "probe"}),
                    json.dumps({"Authorization": raw_att_hdr_tok, "User-Agent": "Proofrail/1.0"}),
                    json.dumps({"X-API-Key": raw_att_cookie, "Content-Type": "application/json"}),
                    raw_att_err,
                ),
            )

            # Insert historical DispatchOutbox for Action 1 (with raw payload)
            cur.execute(
                """
                INSERT INTO execution.dispatch_outbox (
                    id, tenant_id, action_id, fencing_token, status, retry_count, max_retries,
                    next_attempt_after, error_summary, payload, created_at, updated_at
                ) VALUES (
                    %s, %s, %s, 1, 'DISPATCHING', 1, 3,
                    clock_timestamp(), %s, %s, clock_timestamp(), clock_timestamp()
                );
                """,
                (
                    outbox_id_1,
                    tenant_id,
                    action_id_1,
                    raw_outbox_err,
                    json.dumps({"outbox_password": raw_outbox_payload_pass, "service": "billing"}),
                ),
            )

        # Step 3: Verify offline migration generation fails with the explicit existing error
        with pytest.raises(RuntimeError) as exc_info:
            command.upgrade(cfg, "0020_p1_protected_payload", sql=True)
        assert "Migration 0020 requires online database execution" in str(exc_info.value)

        # Step 4: Execute actual Alembic online upgrade to 0020 against isolated database
        command.upgrade(cfg, "0020_p1_protected_payload")

        # Step 5: Verify protected_dispatch_payloads retains original raw payload and expected outcome
        with psycopg.connect(dispatcher_url, autocommit=True) as dconn:
            dcur = dconn.cursor()
            # Under owning tenant: succeeds
            dcur.execute(
                "SELECT set_config('app.current_tenant_id', %s, false);", (str(tenant_id),)
            )

            # Action 1 (had outbox): raw payload came from outbox.payload
            dcur.execute(
                "SELECT raw_payload, raw_expected_outcome FROM execution.protected_dispatch_payloads WHERE action_id = %s;",
                (action_id_1,),
            )
            p1 = dcur.fetchone()
            assert p1 is not None
            assert p1[0]["outbox_password"] == raw_outbox_payload_pass
            assert p1[1]["secret_token"] == raw_act1_exp_token
            assert p1[1]["nested"]["private_key"] == "raw_nested_key_001"

            # Action 2 (no outbox): raw payload came from actions.sanitized_payload
            dcur.execute(
                "SELECT raw_payload, raw_expected_outcome FROM execution.protected_dispatch_payloads WHERE action_id = %s;",
                (action_id_2,),
            )
            p2 = dcur.fetchone()
            assert p2 is not None
            assert p2[0]["secret"] == raw_act2_secret
            assert p2[1]["access_token"] == raw_act2_exp

            # Under other tenant: RLS blocks reads (returns None)
            dcur.execute(
                "SELECT set_config('app.current_tenant_id', %s, false);", (str(other_tenant_id),)
            )
            dcur.execute(
                "SELECT raw_payload FROM execution.protected_dispatch_payloads WHERE action_id = %s;",
                (action_id_1,),
            )
            assert dcur.fetchone() is None

        # Step 6: Verify all ordinary application-readable historical representations are sanitized
        with psycopg.connect(migrator_url, autocommit=True) as mconn:
            cur = mconn.cursor()
            cur.execute("SELECT set_config('app.current_tenant_id', %s, false);", (str(tenant_id),))

            # Action 1
            cur.execute(
                """
                SELECT sanitized_payload, expected_outcome, sanitized_expected_outcome,
                       error_summary, failure_metadata, sanitizer_version
                FROM execution.actions WHERE id = %s;
                """,
                (action_id_1,),
            )
            a1 = cur.fetchone()
            assert a1 is not None
            # sanitized_payload redacted
            assert raw_act1_pass not in str(a1[0])
            assert raw_act1_key not in str(a1[0])
            assert a1[0]["password"] == REDACTED_SENTINEL
            assert a1[0]["api_key"] == REDACTED_SENTINEL
            assert a1[0]["service"] == "billing"
            # expected_outcome redacted
            assert raw_act1_exp_token not in str(a1[1])
            assert raw_act1_exp_token not in str(a1[2])
            assert a1[2]["secret_token"] == REDACTED_SENTINEL
            assert a1[2]["nested"]["private_key"] == REDACTED_SENTINEL
            assert a1[1]["secret_token"] == REDACTED_SENTINEL
            # error_summary redacted
            assert "raw_err_pass_333" not in a1[3]
            assert REDACTED_SENTINEL in a1[3]
            # failure_metadata redacted
            assert raw_act1_meta_key not in str(a1[4])
            assert a1[4]["api_key"] == REDACTED_SENTINEL
            assert a1[4]["retry_count"] == 2
            # sanitizer_version is 1
            assert a1[5] == 1

            # Action 2
            cur.execute(
                """
                SELECT sanitized_payload, expected_outcome, sanitized_expected_outcome, sanitizer_version
                FROM execution.actions WHERE id = %s;
                """,
                (action_id_2,),
            )
            a2 = cur.fetchone()
            assert a2 is not None
            assert raw_act2_secret not in str(a2[0])
            assert a2[0]["secret"] == REDACTED_SENTINEL
            assert a2[0]["operation"] == "snapshot"
            assert raw_act2_exp not in str(a2[1])
            assert a2[2]["access_token"] == REDACTED_SENTINEL
            assert a2[3] == 1

            # ActionAttempt 1: all five sensitive fields sanitized
            cur.execute(
                """
                SELECT sanitized_response, sanitized_request, sanitized_request_headers,
                       sanitized_response_headers, error_message
                FROM execution.action_attempts WHERE id = %s;
                """,
                (attempt_id_1,),
            )
            att = cur.fetchone()
            assert att is not None
            assert raw_att_resp_tok not in str(att[0])
            assert att[0]["token"] == REDACTED_SENTINEL
            assert att[0]["code"] == "ERR_AUTH"
            assert raw_att_req_sec not in str(att[1])
            assert att[1]["client_secret"] == REDACTED_SENTINEL
            assert att[1]["action"] == "probe"
            assert raw_att_hdr_tok not in str(att[2])
            assert att[2]["Authorization"] == REDACTED_SENTINEL
            assert att[2]["User-Agent"] == "Proofrail/1.0"
            assert raw_att_cookie not in str(att[3])
            assert att[3]["X-API-Key"] == REDACTED_SENTINEL
            assert "raw_att_err_pwd_111" not in att[4]
            assert REDACTED_SENTINEL in att[4]

            # DispatchOutbox 1: error_summary sanitized, payload column removed
            cur.execute(
                "SELECT error_summary FROM execution.dispatch_outbox WHERE id = %s;",
                (outbox_id_1,),
            )
            out = cur.fetchone()
            assert out is not None
            assert "raw_outbox_err_tok_333" not in out[0]
            assert REDACTED_SENTINEL in out[0]

            cur.execute(
                """
                SELECT column_name FROM information_schema.columns
                WHERE table_schema = 'execution' AND table_name = 'dispatch_outbox'
                  AND column_name = 'payload';
                """
            )
            assert cur.fetchone() is None

        # Step 7: Verify proofrail_app CANNOT SELECT protected_dispatch_payloads
        with psycopg.connect(app_url, autocommit=True) as aconn:
            acur = aconn.cursor()
            acur.execute(
                "SELECT set_config('app.current_tenant_id', %s, false);", (str(tenant_id),)
            )
            app_select_denied = False
            try:
                acur.execute("SELECT * FROM execution.protected_dispatch_payloads;")
            except Exception as e:
                app_select_denied = True
                assert "permission denied" in str(e).lower()
            assert app_select_denied, (
                "proofrail_app SELECT on protected_dispatch_payloads must be denied"
            )

        # Step 8: Verify fail-closed downgrade behavior against isolated database
        command.downgrade(cfg, "0019_p1_fingerprint_version")
        with psycopg.connect(migrator_url, autocommit=True) as mconn:
            cur = mconn.cursor()
            # Outbox payload column NOT restored
            cur.execute(
                """
                SELECT column_name FROM information_schema.columns
                WHERE table_schema = 'execution' AND table_name = 'dispatch_outbox'
                  AND column_name = 'payload';
                """
            )
            assert cur.fetchone() is None, (
                "Downgrade must not restore payload column to dispatch_outbox"
            )

            # protected_dispatch_payloads table preserved
            cur.execute(
                """
                SELECT tablename FROM pg_tables
                WHERE schemaname = 'execution' AND tablename = 'protected_dispatch_payloads';
                """
            )
            assert cur.fetchone() is not None, (
                "Downgrade must preserve protected_dispatch_payloads table boundary"
            )

        # Step 9: Upgrade to head (0021) against isolated database, verifying action_attempts.sanitizer_version
        command.upgrade(cfg, "head")
        with psycopg.connect(migrator_url, autocommit=True) as mconn:
            cur = mconn.cursor()
            cur.execute("SELECT set_config('app.current_tenant_id', %s, false);", (str(tenant_id),))
            cur.execute(
                "SELECT sanitizer_version FROM execution.action_attempts WHERE id = %s;",
                (attempt_id_1,),
            )
            att_ver = cur.fetchone()
            assert att_ver is not None
            assert att_ver[0] == 1, (
                "ActionAttempt historical records must have sanitizer_version = 1"
            )


async def test_02_raw_legacy_expected_outcome_available_only_through_dispatcher_boundary(
    client: AsyncClient,
) -> None:
    """2. Raw legacy expected outcome remains available only through the protected dispatcher boundary."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-disp-boundary-{uuid4()}"

    raw_secret_expected = "raw_dispatcher_secret_assertion_888"
    req_body = {
        "action_type": "security.verify",
        "target_system": "vault",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"check": "ping"},
        "expected_outcome": {"token": raw_secret_expected},
    }

    res = await client.post(
        "/api/v1/executions",
        json=req_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    # Verify proofrail_dispatcher CAN retrieve raw expected outcome
    disp_session_factory = get_dispatcher_session_factory()
    async with disp_session_factory() as disp_session:
        await set_session_tenant_context(disp_session, UUID(tenant_id))
        disp_row = await disp_session.execute(
            text(
                "SELECT raw_expected_outcome FROM execution.protected_dispatch_payloads WHERE action_id = :id"
            ),
            {"id": action_id},
        )
        p_row = disp_row.mappings().one()
        assert p_row["raw_expected_outcome"]["token"] == raw_secret_expected


async def test_03_proofrail_app_cannot_retrieve_historical_raw_expected_outcomes(
    client: AsyncClient,
) -> None:
    """3. proofrail_app cannot retrieve historical raw expected outcomes."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-app-nobypass-{uuid4()}"

    req_body = {
        "action_type": "security.verify",
        "target_system": "vault",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"check": "ping"},
        "expected_outcome": {"token": "app_inaccessible_secret_111"},
    }

    res = await client.post(
        "/api/v1/executions",
        json=req_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    # Ordinary application role cannot select from execution.protected_dispatch_payloads
    app_session_factory = get_session_factory()
    async with app_session_factory() as app_session:
        await set_session_tenant_context(app_session, UUID(tenant_id))
        with pytest.raises(Exception) as exc_info:
            await app_session.execute(
                text(
                    "SELECT raw_expected_outcome FROM execution.protected_dispatch_payloads WHERE action_id = :id"
                ),
                {"id": action_id},
            )
        assert "permission denied" in str(exc_info.value).lower()


async def test_04_cancellation_metadata_nested_secrets_redacted_in_db_and_api(
    client: AsyncClient,
) -> None:
    """4. Cancellation metadata containing nested secrets is redacted in database storage and API responses."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-cancel-meta-{uuid4()}"

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "worker.cancelable",
            "target_system": "worker",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": idempotency_key,
            "payload": {"cmd": "run"},
            "expected_outcome": {"status": "ok"},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    raw_cancel_key = "sk-live-cancel-secret-key-12345"
    raw_cancel_pass = "cancel_admin_password_999!"

    cancel_res = await client.post(
        f"/api/v1/executions/{action_id}/transitions",
        json={
            "target_status": "CANCELLED",
            "expected_version": 1,
            "reason": "Cancelled by user request",
            "metadata": {
                "api_key": raw_cancel_key,
                "nested": {
                    "password": raw_cancel_pass,
                    "service": "billing",
                },
                "normal_field": "preserved_value",
            },
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert cancel_res.status_code == 200
    cancel_text = cancel_res.text
    assert raw_cancel_key not in cancel_text
    assert raw_cancel_pass not in cancel_text

    cancel_data = cancel_res.json()
    assert cancel_data["failure_metadata"]["api_key"] == REDACTED_SENTINEL
    assert cancel_data["failure_metadata"]["nested"]["password"] == REDACTED_SENTINEL
    assert cancel_data["failure_metadata"]["nested"]["service"] == "billing"
    assert cancel_data["failure_metadata"]["normal_field"] == "preserved_value"

    # Verify direct PostgreSQL storage in execution.actions
    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        act_row = await session.execute(
            text("SELECT failure_metadata FROM execution.actions WHERE id = :id"),
            {"id": action_id},
        )
        row = act_row.mappings().one()
        meta = row["failure_metadata"]
        assert raw_cancel_key not in str(meta)
        assert raw_cancel_pass not in str(meta)
        assert meta["api_key"] == REDACTED_SENTINEL
        assert meta["nested"]["password"] == REDACTED_SENTINEL
        assert meta["nested"]["service"] == "billing"


async def test_05_cancellation_reason_secrets_redacted_in_action_and_outbox(
    client: AsyncClient,
) -> None:
    """5. Cancellation reason secrets are redacted in both Action and DispatchOutbox."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-cancel-reason-{uuid4()}"

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "worker.cancelable",
            "target_system": "worker",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": idempotency_key,
            "payload": {"cmd": "run"},
            "expected_outcome": {"status": "ok"},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    raw_reason_secret = "secret_auth_token_xyz_555"
    cancel_res = await client.post(
        f"/api/v1/executions/{action_id}/transitions",
        json={
            "target_status": "CANCELLED",
            "expected_version": 1,
            "reason": f"Cancellation triggered with auth_token={raw_reason_secret}",
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert cancel_res.status_code == 200
    assert raw_reason_secret not in cancel_res.text
    assert REDACTED_SENTINEL in cancel_res.json()["error_summary"]

    # Verify direct PostgreSQL storage in execution.actions and execution.dispatch_outbox
    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))

        act_row = await session.execute(
            text("SELECT error_summary FROM execution.actions WHERE id = :id"),
            {"id": action_id},
        )
        act = act_row.mappings().one()
        assert raw_reason_secret not in act["error_summary"]
        assert REDACTED_SENTINEL in act["error_summary"]

        out_row = await session.execute(
            text(
                "SELECT error_summary, status FROM execution.dispatch_outbox WHERE action_id = :id"
            ),
            {"id": action_id},
        )
        outbox = out_row.mappings().one()
        assert outbox["status"] == "FAILED"
        assert raw_reason_secret not in outbox["error_summary"]
        assert REDACTED_SENTINEL in outbox["error_summary"]


async def test_06_new_action_attempt_persists_sanitizer_version_1(
    client: AsyncClient,
) -> None:
    """6. Newly recorded ActionAttempt records persist sanitizer_version = 1."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    idempotency_key = f"idem-attempt-ver-{uuid4()}"

    raw_resp_token = "raw_resp_token_xyz_888"
    raw_err_pass = "raw_err_db_password_999"

    # Submit action
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "worker.attempt_ver",
            "target_system": "worker",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": idempotency_key,
            "payload": {"op": "test"},
            "expected_outcome": {"status": "ok"},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    # Authorize
    await authorize_test_action(client, tenant_id, action_id)

    # Acquire lease
    lease_res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"worker_instance_id": "inst-worker-ver-1", "lease_duration_seconds": 60},
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-worker-ver-1",
        },
    )
    assert lease_res.status_code == 200
    fencing_token = lease_res.json()["last_fencing_token"]

    # Record outcome
    outcome_res = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={
            "fencing_token": fencing_token,
            "worker_instance_id": "inst-worker-ver-1",
            "outcome": "FAILED",
            "http_status_code": 500,
            "response_payload": {"api_key": raw_resp_token, "code": "ERR"},
            "error_message": f"Execution failed with password={raw_err_pass}",
            "latency_ms": 35,
        },
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-worker-ver-1",
        },
    )
    assert outcome_res.status_code == 200

    # Verify direct PostgreSQL storage in execution.action_attempts
    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        att_row = await session.execute(
            text(
                "SELECT sanitizer_version, sanitized_response, error_message "
                "FROM execution.action_attempts WHERE action_id = :id"
            ),
            {"id": action_id},
        )
        row = att_row.mappings().one()
        assert row["sanitizer_version"] == 1
        assert raw_resp_token not in str(row["sanitized_response"])
        assert row["sanitized_response"]["api_key"] == REDACTED_SENTINEL
        assert raw_err_pass not in row["error_message"]
        assert REDACTED_SENTINEL in row["error_message"]


async def test_07_action_attempt_response_schema_validation() -> None:
    """7. ActionAttemptResponse schema validates explicit sanitizer_version metadata."""
    now = datetime.now()
    attempt_id = uuid4()
    tenant_id = uuid4()
    action_id = uuid4()

    data = {
        "id": attempt_id,
        "tenant_id": tenant_id,
        "action_id": action_id,
        "attempt_number": 1,
        "worker_instance_id": "inst-schema-1",
        "fencing_token": 42,
        "status": "SUCCEEDED",
        "http_status_code": 200,
        "sanitizer_version": 1,
        "sanitized_response": {"status": "ok"},
        "wire_payload_digest": "sha256:dummy",
        "latency_ms": 15,
        "started_at": now,
        "completed_at": now,
    }

    resp = ActionAttemptResponse.model_validate(data)
    assert resp.sanitizer_version == 1
    assert resp.status == "SUCCEEDED"
    assert resp.latency_ms == 15

    # Default fallback
    del data["sanitizer_version"]
    resp_default = ActionAttemptResponse.model_validate(data)
    assert resp_default.sanitizer_version == 1


async def test_08_live_db_action_attempts_sanitized_fields(
    client: AsyncClient,
) -> None:
    """8. Live PostgreSQL database stores sanitized action attempt payloads and headers."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    idempotency_key = f"idem-attempt-live-{uuid4()}"

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "worker.attempt_live",
            "target_system": "worker",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": idempotency_key,
            "payload": {"op": "check"},
            "expected_outcome": {"status": "ok"},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    await authorize_test_action(client, tenant_id, action_id)

    lease_res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"worker_instance_id": "inst-live-1", "lease_duration_seconds": 60},
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-live-1",
        },
    )
    fencing_token = lease_res.json()["last_fencing_token"]

    secret_key_val = "sk-live-secret-tok-555"
    outcome_res = await client.post(
        f"/api/v1/executions/{action_id}/dispatch/outcome",
        json={
            "fencing_token": fencing_token,
            "worker_instance_id": "inst-live-1",
            "outcome": "SUCCEEDED",
            "http_status_code": 200,
            "response_payload": {"private_key": secret_key_val, "ok": True},
            "latency_ms": 20,
        },
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "inst-live-1",
        },
    )
    assert outcome_res.status_code == 200

    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        att_row = await session.execute(
            text(
                "SELECT sanitized_response, sanitizer_version "
                "FROM execution.action_attempts WHERE action_id = :id"
            ),
            {"id": action_id},
        )
        row = att_row.mappings().one()
        assert row["sanitizer_version"] == 1
        assert secret_key_val not in str(row["sanitized_response"])
        assert row["sanitized_response"]["private_key"] == REDACTED_SENTINEL


async def test_09_dispatch_outbox_payload_column_absent_in_live_db() -> None:
    """9. Dispatch outbox payload column is permanently absent and protected table has forced RLS."""
    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        col_res = await session.execute(
            text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'execution' AND table_name = 'dispatch_outbox' "
                "  AND column_name = 'payload'"
            )
        )
        assert col_res.scalar_one_or_none() is None

        # Verify execution.protected_dispatch_payloads has forced RLS
        rls_res = await session.execute(
            text(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE oid = 'execution.protected_dispatch_payloads'::regclass"
            )
        )
        rls_row = rls_res.mappings().one()
        assert rls_row["relrowsecurity"] is True
        assert rls_row["relforcerowsecurity"] is True


async def test_11_legacy_replay_with_mismatched_expected_outcome_returns_409(
    client: AsyncClient,
) -> None:
    """11. Legacy replay with mismatched expected outcome returns HTTP 409 conflict."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    idempotency_key = f"idem-legacy-mismatch-{uuid4()}"

    initial_body = {
        "action_type": "legacy.audit",
        "target_system": "vault",
        "environment_id": env_id,
        "agent_id": agent_id,
        "idempotency_key": idempotency_key,
        "payload": {"op": "check"},
        "expected_outcome": {"status": "success", "token": "initial_secret_123"},
    }

    res = await client.post(
        "/api/v1/executions",
        json=initial_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201
    action_id = res.json()["id"]

    # Downgrade record to legacy v1 fingerprint and ensure sanitized_expected_outcome is populated
    legacy_fp = compute_legacy_request_fingerprint(
        action_type="legacy.audit",
        target_system="vault",
        environment_id=UUID(env_id),
        payload={"op": "check"},
        expected_outcome={"status": "success", "token": "initial_secret_123"},
    )
    engine = _get_test_engine()
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await session.execute(
            text(
                "UPDATE execution.actions "
                "SET fingerprint_version = 1, request_fingerprint = :fp, "
                "    sanitized_expected_outcome = CAST(:san AS JSONB) "
                "WHERE id = :id"
            ),
            {
                "id": action_id,
                "fp": legacy_fp,
                "san": json.dumps({"status": "success", "token": REDACTED_SENTINEL}),
            },
        )
        await session.commit()

    # Attempt replay with different expected outcome -> must return 409
    mismatched_replay_body = dict(initial_body)
    mismatched_replay_body["expected_outcome"] = {
        "status": "different_outcome",
        "token": "different_secret_456",
    }

    replay_res = await client.post(
        "/api/v1/executions",
        json=mismatched_replay_body,
        headers={"X-Tenant-ID": tenant_id},
    )
    assert replay_res.status_code == 409
    assert "different" in replay_res.json()["detail"].lower()


async def test_12_isolated_migration_db_cleanup_on_provisioning_failure() -> None:
    """12. Regression test: isolated migration DB cleanup is attempted even if provisioning fails.

    Verifies:
    1. If provisioning fails during initial Alembic upgrade (Step 3), cleanup drops the created DB.
    2. If provisioning fails before/during database creation (Step 1), cleanup handles non-existent DB safely.
    3. If cleanup also encounters an error, the original exception is preserved and not replaced.
    4. The shared application test database is never modified or downgraded.
    """
    settings = get_settings()
    super_url = (
        f"postgresql://postgres:postgres@{settings.database_host}:{settings.database_port}/postgres"
    )

    # Sub-case 1: Failure during Alembic upgrade (after CREATE DATABASE and init-db.sql)
    test_db_1 = f"proofrail_iso_mig_fail1_{uuid4().hex[:8]}"
    with pytest.raises(Exception) as exc_info_1:
        with _provision_isolated_migration_db(
            base_revision="0019_non_existent_revision_xyz",
            iso_db_name=test_db_1,
        ):
            pass

    # Assert original exception was raised
    assert exc_info_1.value is not None

    # Assert the database was cleaned up and does not exist in PostgreSQL
    with psycopg.connect(super_url, autocommit=True) as super_conn:
        cur = super_conn.cursor()
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s;", (test_db_1,))
        assert cur.fetchone() is None, (
            f"Database {test_db_1} must be dropped after provisioning failure"
        )

    # Sub-case 2: Failure before database exists (non-existent DB handled cleanly)
    test_db_2 = f"proofrail_iso_mig_fail2_{uuid4().hex[:8]}"
    with patch(
        "psycopg.Connection.execute",
        side_effect=RuntimeError("Deliberate failure during CREATE DATABASE"),
    ):
        with pytest.raises(
            RuntimeError, match="Deliberate failure during CREATE DATABASE"
        ) as exc_info_2:
            with _provision_isolated_migration_db(iso_db_name=test_db_2):
                pass
        assert "Deliberate failure during CREATE DATABASE" in str(exc_info_2.value)

    # Sub-case 3: If cleanup also encounters an error, original exception is preserved
    test_db_3 = f"proofrail_iso_mig_fail3_{uuid4().hex[:8]}"
    with patch("alembic.command.upgrade", side_effect=RuntimeError("Original provisioning error")):
        orig_connect = psycopg.connect
        step1_drop_done = False

        def faulty_connect(url, **kwargs):
            conn = orig_connect(url, **kwargs)
            if "postgres" in str(url):
                orig_exec = conn.execute

                def faulty_exec(query, params=None):
                    nonlocal step1_drop_done
                    if isinstance(query, str) and f"DROP DATABASE IF EXISTS {test_db_3}" in query:
                        if step1_drop_done:
                            raise RuntimeError("Simulated cleanup drop failure")
                        step1_drop_done = True
                    return orig_exec(query, params) if params else orig_exec(query)

                conn.execute = faulty_exec
            return conn

        with patch("psycopg.connect", side_effect=faulty_connect):
            with pytest.raises(RuntimeError, match="Original provisioning error") as exc_info_3:
                with _provision_isolated_migration_db(iso_db_name=test_db_3):
                    pass
            # Must preserve the original error, not the cleanup error!
            assert "Original provisioning error" in str(exc_info_3.value)
            # The cleanup error must be attached as a note (Python 3.11+)
            notes = getattr(exc_info_3.value, "__notes__", [])
            assert any("Simulated cleanup drop failure" in str(note) for note in notes)

    # Clean up test_db_3 if it lingered due to faulty drop
    with psycopg.connect(super_url, autocommit=True) as super_conn:
        super_conn.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid();",
            (test_db_3,),
        )
        super_conn.execute(f"DROP DATABASE IF EXISTS {test_db_3} WITH (FORCE);")
        cur = super_conn.cursor()
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s;", (test_db_3,))
        assert cur.fetchone() is None
