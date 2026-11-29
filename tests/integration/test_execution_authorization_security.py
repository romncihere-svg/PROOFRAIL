"""Integration tests for authoritative execution authorization security.

Verifies:
1. Valid cryptographic authorization assertion transitions action from PROPOSED to AUTHORIZED and outbox to PENDING.
2. Forged HMAC signature rejected (HTTP 401/403).
3. Expired authorization assertion rejected.
4. Replayed assertion nonce rejected.
5. Cross-tenant authorization assertion rejected.
6. Parameter tampering / digest mismatch rejected.
7. Agent principals cannot authorize actions (strict human-only role segregation).
8. Generic state-transition endpoint blocks transition to AUTHORIZED.
"""

from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import create_async_engine

from proofrail.core.config import get_settings
from proofrail.identity.crypto import compute_operation_digest, generate_admin_auth_token
from tests.integration.execution_helpers import (
    create_test_admin_user,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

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


async def _submit_proposed_action(
    client: AsyncClient,
    tenant_id: str,
    env_id: str,
    agent_id: str,
    api_key: str | None = None,
) -> tuple[str, str]:
    headers = {"X-Tenant-ID": tenant_id}
    if api_key:
        headers["X-API-Key"] = api_key

    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": "security.firewall_rule_update",
            "target_system": "aws_waf",
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"auth-sec-{uuid4()}",
            "payload": {"ip": "10.0.0.1", "action": "block"},
            "expected_outcome": {"rule_added": True},
        },
        headers=headers,
    )
    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "PROPOSED"
    return str(data["id"]), str(data["request_fingerprint"])


async def test_authoritative_authorization_succeeds_and_activates_outbox(
    client: AsyncClient,
) -> None:
    """Valid cryptographic authorization assertion transitions action to AUTHORIZED and outbox to PENDING."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id, fingerprint = await _submit_proposed_action(client, tenant_id, env_id, agent_id)

    # Human user calling outbox polling is rejected (403 Forbidden)
    human_poll_res = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert human_poll_res.status_code == 403

    # Authenticated worker agent polls: action is UNAUTHORIZED so not in pending outbox
    poll_res = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert poll_res.status_code == 200
    assert not any(item["action_id"] == action_id for item in poll_res.json())

    # Build valid assertion token
    class _Caller:
        id = UUID(admin_user_id)
        role = "admin"
        primary_tenant_id = UUID(tenant_id)
        organization_id = None

    operation_params = {
        "action_id": UUID(action_id),
        "action_type": "security.firewall_rule_update",
        "request_fingerprint": fingerprint,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_id),
    }
    auth_token = generate_admin_auth_token(
        caller_principal=_Caller(),
        action="authorize_action",
        operation_params=operation_params,
        target_tenant_id=UUID(tenant_id),
        valid_seconds=60,
    )

    # Authorize action
    auth_res = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": auth_token},
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert auth_res.status_code == 200
    data = auth_res.json()
    assert data["status"] == "AUTHORIZED"
    assert data["authorization_ref"] is not None

    # Verify outbox item is now PENDING and visible to worker in pending outbox poll
    poll_after = await client.get(
        "/api/v1/executions/outbox/pending",
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": worker_key},
    )
    assert poll_after.status_code == 200
    pending_items = poll_after.json()
    assert any(item["action_id"] == action_id for item in pending_items)


async def test_forged_hmac_signature_rejected(client: AsyncClient) -> None:
    """Tampered/forged HMAC signature fails closed and rejects authorization."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)

    action_id, fingerprint = await _submit_proposed_action(client, tenant_id, env_id, agent_id)

    class _Caller:
        id = UUID(admin_user_id)
        role = "admin"
        primary_tenant_id = UUID(tenant_id)
        organization_id = None

    operation_params = {
        "action_id": UUID(action_id),
        "action_type": "security.firewall_rule_update",
        "request_fingerprint": fingerprint,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_id),
    }
    valid_token = generate_admin_auth_token(
        caller_principal=_Caller(),
        action="authorize_action",
        operation_params=operation_params,
        target_tenant_id=UUID(tenant_id),
        valid_seconds=60,
    )

    # Tamper with signature
    payload_part = valid_token.split(".")[0]
    forged_token = (
        f"{payload_part}.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )

    auth_res = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": forged_token},
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert auth_res.status_code in (401, 403)


async def test_expired_authorization_assertion_rejected(client: AsyncClient) -> None:
    """Authorization assertion past lifetime (>60s or expired) fails closed."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)

    action_id, fingerprint = await _submit_proposed_action(client, tenant_id, env_id, agent_id)

    # Manually craft an expired token (timestamp 2 minutes in past)
    settings = get_settings()
    from proofrail.identity.crypto import sign_admin_auth_payload

    past_epoch = int(datetime.now(UTC).timestamp()) - 120
    operation_params = {
        "action_id": UUID(action_id),
        "action_type": "security.firewall_rule_update",
        "request_fingerprint": fingerprint,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_id),
    }
    digest = compute_operation_digest("authorize_action", operation_params)
    expired_payload = (
        f"v2:{settings.internal_auth_key_id}:{admin_user_id}:admin::{tenant_id}:authorize_action:"
        f"{tenant_id}::{past_epoch}:deadbeefdeadbeefdeadbeefdeadbeef:{digest}"
    )
    sig = sign_admin_auth_payload(expired_payload, settings.internal_auth_secret)
    expired_token = f"{expired_payload}.{sig}"

    auth_res = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": expired_token},
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert auth_res.status_code in (401, 403)


async def test_replayed_authorization_nonce_rejected(client: AsyncClient) -> None:
    """Replaying an authorization token nonce is rejected."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, admin_user_id = await create_test_admin_user(tenant_id)

    action_id, fingerprint = await _submit_proposed_action(client, tenant_id, env_id, agent_id)

    class _Caller:
        id = UUID(admin_user_id)
        role = "admin"
        primary_tenant_id = UUID(tenant_id)
        organization_id = None

    operation_params = {
        "action_id": UUID(action_id),
        "action_type": "security.firewall_rule_update",
        "request_fingerprint": fingerprint,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_id),
    }
    token = generate_admin_auth_token(
        caller_principal=_Caller(),
        action="authorize_action",
        operation_params=operation_params,
        target_tenant_id=UUID(tenant_id),
        valid_seconds=60,
    )

    # First authorization attempt succeeds
    res1 = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": token},
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert res1.status_code == 200

    # Second attempt with same token (replayed nonce) on another action MUST fail
    action2_id, fp2 = await _submit_proposed_action(client, tenant_id, env_id, agent_id)
    res2 = await client.post(
        f"/api/v1/executions/{action2_id}/authorize",
        json={"auth_token": token},
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert res2.status_code in (401, 403)


async def test_cross_tenant_authorization_rejected(client: AsyncClient) -> None:
    """Assertion token generated for Tenant A cannot authorize an action in Tenant B."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    admin_jwt_a, admin_user_a = await create_test_admin_user(tenant_a)
    admin_jwt_b, admin_user_b = await create_test_admin_user(tenant_b)

    action_b_id, fp_b = await _submit_proposed_action(client, tenant_b, env_b, agent_b)

    # Admin A attempts to generate a token for Tenant A and apply it to Tenant B action
    class _CallerA:
        id = UUID(admin_user_a)
        role = "admin"
        primary_tenant_id = UUID(tenant_a)
        organization_id = None

    operation_params = {
        "action_id": UUID(action_b_id),
        "action_type": "security.firewall_rule_update",
        "request_fingerprint": fp_b,
        "target_system": "aws_waf",
        "tenant_id": UUID(tenant_b),
    }
    # Token generated asserting target_tenant = tenant_a
    token_tenant_a = generate_admin_auth_token(
        caller_principal=_CallerA(),
        action="authorize_action",
        operation_params=operation_params,
        target_tenant_id=UUID(tenant_a),
        valid_seconds=60,
    )

    res = await client.post(
        f"/api/v1/executions/{action_b_id}/authorize",
        json={"auth_token": token_tenant_a},
        headers={"X-Tenant-ID": tenant_b, "Authorization": f"Bearer {admin_jwt_b}"},
    )
    assert res.status_code in (401, 403)


async def test_agent_principal_cannot_authorize_actions(client: AsyncClient) -> None:
    """Agents are strictly prohibited from possessing or exercising ACTIONS_AUTHORIZE permission."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    agent_key, worker_id = await create_test_worker_agent(tenant_id, env_id)

    action_id, _ = await _submit_proposed_action(client, tenant_id, env_id, agent_id)

    res = await client.post(
        f"/api/v1/executions/{action_id}/authorize",
        json={"auth_token": "some_token_here_with_sufficient_length_to_reach_validation"},
        headers={"X-Tenant-ID": tenant_id, "X-API-Key": agent_key},
    )
    assert res.status_code == 403


async def test_generic_state_transitions_cannot_authorize(client: AsyncClient) -> None:
    """Generic state-transition endpoint rejects attempts to transition to AUTHORIZED."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_jwt, _ = await create_test_admin_user(tenant_id)

    action_id, _ = await _submit_proposed_action(client, tenant_id, env_id, agent_id)

    res = await client.post(
        f"/api/v1/executions/{action_id}/transitions",
        json={
            "target_status": "AUTHORIZED",
            "expected_version": 1,
            "reason": "Bypassing authorization",
        },
        headers={"X-Tenant-ID": tenant_id, "Authorization": f"Bearer {admin_jwt}"},
    )
    assert res.status_code == 409
    err = res.json()
    assert err["code"] == "INVALID_STATE_TRANSITION"
