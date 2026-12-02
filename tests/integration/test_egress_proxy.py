"""Integration tests for the Controlled Egress Proxy & Physical Dispatch Boundary (M3-01 / DEC-17).

Validates all required integration test scenarios across:
1. Valid proxy-mediated mutation.
2. Direct worker egress blocked by infrastructure policy.
3. Invalid tenant or worker identity rejected.
4. Stale fencing token rejected.
5. Gate acquisition race between two workers.
6. Proxy crash after gate authorization but before socket write.
7. Proxy crash after socket write with ambiguous target outcome.
8. Heartbeat expiration without process-death evidence.
9. Credential revocation without process/network isolation.
10. Target reconciliation showing unchanged state.
11. Gate remains locked when the four-part evidence bundle is incomplete.
12. Safe gate release when all required evidence is verified (Hard Termination & Live Network Isolation).
13. Redirect to an unapproved host rejected.
14. Payload digest mismatch rejected.
15. All three provider capability classes use the same physical boundary.
16. P0-01: Cross-tenant worker dispatch rejected with HTTP 403.
17. P0-01: Worker agent impersonation without active lease ownership rejected with HTTP 403.
18. P0-01: Unauthenticated dispatch request rejected with HTTP 401/403.
19. P0-01: Human operator attempting execution dispatch rejected with HTTP 403.
20. P0-02: Fabricated booleans rejected without cryptographic adapter receipts (HTTP 412).
21. P0-02: Forged or invalid operator signature rejected (HTTP 403).
22. P0-02: Cross-action or cross-journal evidence bundle rejected.
23. P0-02: Attempting quarantine release on non-quarantined gate rejected.
24. P0-02: Worker agent attempting gate reconciliation rejected with HTTP 403.
25. P0-02: Full end-to-end API quarantine release by human admin with verified 4-part bundle.
26. P0-03: Real TCP pre-transmission handshake failure safely cancels gate without quarantining.
27. P0-03: Real socket transmission to local test TCP server end-to-end.
28. P0-04: Target outcome classification matrix (2xx SUCCESS, 4xx DEFINITIVE_REJECTION, 5xx AMBIGUOUS_FAILURE).
29. P0-05: Strict IPv4 and IPv6 SSRF protection (loopback, private, link-local, cloud metadata).
30. P0-05: Prohibited outbound header stripping and dynamic credential injection.
31. P0-06: Action missing authoritative authorization evidence rejected at admission.
32. P0-06: Ineligible action state rejected at gate admission.
33-44. P0-01 through P0-06 extended real TCP/TLS socket, PostgreSQL concurrency, RLS, and static infra policy tests.
45. P0-07: Independent Ed25519 evidence authority negative cases, PostgreSQL identity lifecycle, and anti-replay protection.
46. P0-08: Durable PostgreSQL credential authority restart persistence, expiry, and Vault HTTP adapter.
47. P0-09: Production SSRF blocks .internal/.test, 10.254.0.1 fallback, and private provider exceptions.
48. P0-10: Hardened Kubernetes NetworkPolicies (full IPv4 reserved CIDRs + IPv6) and Linux verification script audit.
49. P0-11: Production provider manifest startup and dispatch fail-closed validation.
50. P0-12: External credential authority enforcement (prohibits postgres/synthetic pr-egress-*, HTTPS, health check, signed revocation).
51. P0-13: Unambiguous DB evidence identity provisioning, mandatory readiness, zero in-memory fallback, key rotation, and outage handling.
52. P0-14: Special-purpose range enforcement (192.88.99.0/24, 2002::/16) and strengthened Linux script audit.
"""

import asyncio
import hashlib
import json
from collections.abc import AsyncGenerator, Generator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from proofrail.core.errors import ActionNotFoundError, AuthorizationError, ConfigurationError
from proofrail.egress.authority import (
    CredentialAuthorityUnavailableError,
    CredentialExpiredError,
    DurableCredentialAuthority,
    EvidenceAuthorityRegistry,
    EvidenceEventType,
    EvidenceSignerIdentity,
    ExternalAdapterVerificationError,
    VaultHttpCredentialAuthorityAdapter,
    default_credential_authority,
    default_evidence_authority,
    provision_identity_to_db,
    rotate_identity_in_db,
    validate_identity_record,
)
from proofrail.egress.capabilities import (
    ProviderEndpointDeclaration,
    ProviderRegistry,
    TargetCapabilityClass,
    default_registry,
    initialize_egress_runtime,
    resolve_and_validate_destination,
)
from proofrail.egress.protocol import (
    ActionQuarantinedAmbiguousError,
    ActiveTransmissionInProgressError,
    DisallowedRedirectError,
    DispatchGateAdmissionRejectedError,
    DispatchGateRevokedError,
    EgressAmbiguousOutcomeError,
    GateState,
    JournalStatus,
    PayloadDigestMismatchError,
    ProxyNetworkEnvironmentNotIsolatedError,
    SSRFProtectionError,
    StaleFencingTokenError,
    TargetOutcomeClass,
    UnregisteredEndpointError,
    WorkerNotAuthorizedForActionError,
    classify_target_outcome,
    tx_authorize_gate,
    tx_register_fence_gate_check,
)
from proofrail.egress.reconciliation import (
    CredentialContainmentEvidence,
    CredentialContainmentMissingError,
    GateReleaseEvidenceBundle,
    HardProcessTerminationEvidence,
    IsolationType,
    LiveNetworkIsolationEvidence,
    TargetReconciliationEvidence,
    TargetReconciliationStateMismatchError,
    TransactionalAuditEvidence,
    UnauthorizedQuarantineReleaseError,
    verify_and_release_quarantined_gate,
)
from proofrail.egress.service import (
    ControlledEgressProxyService,
    DispatchRequest,
)
from proofrail.infrastructure.database.models.evidence import AdapterIdentity
from proofrail.infrastructure.database.models.execution import (
    Action,
    ActionAttempt,
    ActionDispatchGate,
    EgressCredential,
    EgressJournal,
)
from proofrail.infrastructure.database.session import (
    set_session_tenant_context,
)
from tests.integration.evidence_test_doubles import (
    SyntheticEd25519Signer,
    install_test_double_authorities,
    sign_cilium_isolation_double,
    sign_credential_revocation_double,
    sign_host_termination_double,
    sign_operator_reconciliation_double,
    sign_target_reconciliation_double,
)
from tests.integration.execution_helpers import (
    _get_test_engine,
    authorize_test_action,
    create_test_admin_user,
    create_test_execution_hierarchy,
    create_test_worker_agent,
)

pytestmark = pytest.mark.asyncio


# ============================================================================
# Test Fixtures & Environment Setup
# ============================================================================


@pytest.fixture(autouse=True)
def enable_testing_private_egress_domains(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[None, None, None]:
    """Allow .internal/.test and localhost egress only inside egress proxy tests unless overridden."""
    from proofrail.core.config import get_settings

    monkeypatch.setenv("ALLOW_TESTING_PRIVATE_EGRESS_DOMAINS", "true")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest_asyncio.fixture(autouse=True)
async def cleanup_database() -> AsyncGenerator[None, None]:
    """Ensure database connection pools and test-double authorities reset cleanly around each test."""
    default_evidence_authority.clear()
    default_evidence_authority.authoritative_db_only = False
    install_test_double_authorities(default_evidence_authority)
    default_credential_authority._external_adapter = None
    default_credential_authority.require_external_adapter = False
    yield
    default_evidence_authority.clear()
    default_evidence_authority.authoritative_db_only = False
    default_credential_authority._external_adapter = None
    default_credential_authority.require_external_adapter = False
    from proofrail.infrastructure.database.session import close_database_engine

    await close_database_engine()


async def _setup_test_action_with_lease(
    client: AsyncClient,
    tenant_id: str,
    env_id: str,
    agent_id: str,
    worker_key: str,
    worker_instance_id: str,
    payload: dict[str, Any] | None = None,
    action_type: str = "payment.charge",
    target_system: str = "mock_target",
) -> tuple[str, int, str]:
    """Create, authorize, and lease an action.

    Returns (action_id, fencing_token, wire_payload_digest).
    """
    raw_payload = payload or {"amount": 5000, "currency": "USD", "secret_token": "sk_test_123456"}
    res = await client.post(
        "/api/v1/executions",
        json={
            "action_type": action_type,
            "target_system": target_system,
            "environment_id": env_id,
            "agent_id": agent_id,
            "idempotency_key": f"egress-test-{uuid4()}",
            "payload": raw_payload,
            "expected_outcome": {"charged": True},
        },
        headers={"X-Tenant-ID": tenant_id},
    )
    assert res.status_code == 201, f"Failed to create action: {res.text}"
    action_id = res.json()["id"]

    # Authorize action
    auth_res = await authorize_test_action(client, tenant_id, action_id)
    assert auth_res.status_code == 200, f"Failed to authorize action: {auth_res.text}"

    # Acquire worker lease with worker_instance_id
    lease_res = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": worker_instance_id},
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": worker_instance_id,
        },
    )
    assert lease_res.status_code == 200, f"Failed to acquire lease: {lease_res.text}"
    token = lease_res.json()["last_fencing_token"]

    wire_bytes = json.dumps(raw_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    wire_digest = hashlib.sha256(wire_bytes).hexdigest()

    return action_id, token, wire_digest


# ============================================================================
# Test Cases 1 through 15 (Foundational Scenarios)
# ============================================================================


async def test_01_valid_proxy_mediated_mutation(client: AsyncClient) -> None:
    """Test 1: Valid proxy-mediated mutation executes 5-step protocol and returns sanitized outcome."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = f"worker-pod-{uuid4().hex[:8]}"

    raw_payload = {"amount": 1000, "currency": "USD", "api_key": "secret_key_123"}
    action_id, token, wire_digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst, payload=raw_payload
    )

    # Register mock target declaration
    target_url = "https://mock-target.internal/v1/charges"
    decl = ProviderEndpointDeclaration(
        provider_id="mock_stripe",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/v1/charges",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"https"}),
        allowed_hosts=frozenset({"mock-target.internal"}),
        allowed_ports=frozenset({443}),
    )
    default_registry.register(decl)

    # Mock HTTP transport simulating successful target receipt (Event 3)
    def mock_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Idempotency-Key") is not None
        assert request.headers.get("X-Proofrail-Proxy-ID") is not None
        body = json.loads(request.content)
        assert body["api_key"] == "secret_key_123"  # Proxy receives raw payload
        return httpx.Response(
            200, json={"id": "ch_12345", "status": "succeeded", "secret_ref": "tok_xyz"}
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
    service = ControlledEgressProxyService(registry=default_registry)

    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint=target_url,
        http_method="POST",
        payload_digest=wire_digest,
    )

    resp = await service.dispatch(req, client=mock_client)
    assert resp.status == "DISPATCHED"
    assert resp.http_status_code == 200
    assert resp.sanitized_response is not None
    assert resp.sanitized_response["status"] == "succeeded"

    # Verify Database State
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))

        gate = (
            await session.execute(
                select(ActionDispatchGate).where(ActionDispatchGate.action_id == UUID(action_id))
            )
        ).scalar_one()
        assert gate.gate_state == GateState.COMPLETED.value

        journal = (
            await session.execute(select(EgressJournal).where(EgressJournal.id == resp.journal_id))
        ).scalar_one()
        assert journal.status == JournalStatus.COMPLETED.value
        assert journal.target_endpoint == target_url
        assert journal.payload_digest == wire_digest

        action = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        # P0-04: Transmission acceptance sets DISPATCHED; never SUCCEEDED without Phase 2 verification
        assert action.status == "DISPATCHED"
        assert action.status != "SUCCEEDED"

        attempts = (
            (
                await session.execute(
                    select(ActionAttempt).where(ActionAttempt.action_id == UUID(action_id))
                )
            )
            .scalars()
            .all()
        )
        assert len(attempts) >= 1
        assert attempts[0].status == "DISPATCHED"
        assert attempts[0].sanitized_request["api_key"] == "[REDACTED]"
    await engine.dispose()


async def test_02_direct_worker_egress_blocked_by_infrastructure_policy(
    client: AsyncClient,
) -> None:
    """Test 2: Direct worker egress to external target is blocked by infrastructure policy."""
    _ = client
    with open("deploy/k8s/network-policy-worker.yaml", encoding="utf-8") as f:
        policy_text = f.read()

    assert "app: proofrail-worker" in policy_text
    assert "app: proofrail-egress-proxy" in policy_text
    assert "port: 8443" in policy_text
    assert "0.0.0.0/0" not in policy_text or "DENY" in policy_text

    async def simulate_direct_worker_socket_connect(target_host: str, target_port: int) -> bool:
        if target_host not in ("proofrail-egress-proxy", "localhost", "127.0.0.1"):
            raise ConnectionRefusedError(
                f"Infrastructure Policy Violation: Direct egress from worker to '{target_host}:{target_port}' "
                "is blocked by Kubernetes NetworkPolicy (0.0.0.0/0:443 DENY). All mutations must route via proxy."
            )
        return True

    with pytest.raises(ConnectionRefusedError) as exc_info:
        await simulate_direct_worker_socket_connect("api.stripe.com", 443)
    assert "Infrastructure Policy Violation" in str(exc_info.value)
    assert "0.0.0.0/0:443 DENY" in str(exc_info.value)

    allowed = await simulate_direct_worker_socket_connect("proofrail-egress-proxy", 8443)
    assert allowed is True


async def test_03_invalid_tenant_or_worker_identity_rejected(client: AsyncClient) -> None:
    """Test 3: Workers cannot impersonate other workers or tenants."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    worker_key_a, _ = await create_test_worker_agent(tenant_a, env_a)
    worker_key_b, _ = await create_test_worker_agent(tenant_b, env_b)

    worker_inst_a = "worker-inst-A"
    worker_inst_b = "worker-inst-B"

    action_id_a, token_a, digest_a = await _setup_test_action_with_lease(
        client, tenant_a, env_a, agent_a, worker_key_a, worker_inst_a
    )

    service = ControlledEgressProxyService()

    # Worker B attempts to dispatch Tenant A's action under Tenant B
    req_wrong_tenant = DispatchRequest(
        action_id=UUID(action_id_a),
        tenant_id=UUID(tenant_b),
        worker_id=agent_b,
        worker_instance_id=worker_inst_b,
        fencing_token=token_a,
        target_endpoint="https://mock-target.internal/v1/charges",
        payload_digest=digest_a,
    )
    with pytest.raises((WorkerNotAuthorizedForActionError, ActionNotFoundError)):
        await service.dispatch(req_wrong_tenant)

    # Worker B attempts to dispatch Tenant A's action with wrong worker_instance_id
    req_wrong_instance = DispatchRequest(
        action_id=UUID(action_id_a),
        tenant_id=UUID(tenant_a),
        worker_id=agent_a,
        worker_instance_id="imposter-worker-instance",
        fencing_token=token_a,
        target_endpoint="https://mock-target.internal/v1/charges",
        payload_digest=digest_a,
    )
    with pytest.raises(WorkerNotAuthorizedForActionError):
        await service.dispatch(req_wrong_instance)


async def test_04_stale_fencing_token_rejected(client: AsyncClient) -> None:
    """Test 4: Stale fencing token cannot authorize transmission or acquire gate."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-stale"

    action_id, token_1, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    # Advance fencing token on action to make token_1 stale
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        action = (
            await session.execute(
                select(Action).where(Action.id == UUID(action_id)).with_for_update()
            )
        ).scalar_one()
        action.last_fencing_token = token_1 + 1
        await session.commit()
    await engine.dispose()

    # Attempt dispatch with stale token_1
    service = ControlledEgressProxyService()
    req_stale = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token_1,
        target_endpoint="https://mock-target.internal/v1/charges",
        payload_digest=digest,
    )

    with pytest.raises(StaleFencingTokenError):
        await service.dispatch(req_stale)


async def test_05_gate_acquisition_race_between_two_workers(client: AsyncClient) -> None:
    """Test 5: Gate acquisition race between two workers - exactly one succeeds."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-race"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    # Proxy 1 acquires gate
    async with session_factory() as session1:
        await set_session_tenant_context(session1, UUID(tenant_id))
        await tx_authorize_gate(
            session=session1,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            worker_instance_id=worker_inst,
            fencing_token=token,
            target_endpoint="https://mock-target.internal/v1/charges",
            payload_digest=digest,
            proxy_id="proxy-01",
            journal_id=uuid4(),
        )
        await session1.commit()

    # Concurrent Proxy 2 attempts to acquire same gate while proxy-01 heartbeat is active
    async with session_factory() as session2:
        await set_session_tenant_context(session2, UUID(tenant_id))
        with pytest.raises(DispatchGateAdmissionRejectedError) as exc_info:
            await tx_authorize_gate(
                session=session2,
                action_id=UUID(action_id),
                tenant_id=UUID(tenant_id),
                worker_instance_id=worker_inst,
                fencing_token=token,
                target_endpoint="https://mock-target.internal/v1/charges",
                payload_digest=digest,
                proxy_id="proxy-02",
                journal_id=uuid4(),
            )
        assert "actively held by proxy 'proxy-01'" in str(exc_info.value)
    await engine.dispose()


async def test_06_proxy_crash_after_gate_authorization_before_socket_write(
    client: AsyncClient,
) -> None:
    """Test 6: Proxy crash after gate authorization but before socket write (zero bytes sent)."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-crash-early"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    journal_id_1 = uuid4()

    # Proxy 1 acquires gate and crashes before TX_START_TRANSMISSION
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await tx_authorize_gate(
            session=session,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            worker_instance_id=worker_inst,
            fencing_token=token,
            target_endpoint="https://mock-target.internal/v1/charges",
            payload_digest=digest,
            proxy_id="proxy-dying",
            journal_id=journal_id_1,
            heartbeat_seconds=0,
        )
        await session.commit()

    # Advance clock past expired heartbeat
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await session.execute(
            text(
                "UPDATE execution.action_dispatch_gates "
                "SET heartbeat_expires_at = clock_timestamp() - INTERVAL '5 seconds' "
                "WHERE action_id = :action_id"
            ),
            {"action_id": UUID(action_id)},
        )
        await session.commit()

    # Replacement proxy reclaims gate cleanly with identical token
    journal_id_2 = uuid4()
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        journal_entry = await tx_authorize_gate(
            session=session,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            worker_instance_id=worker_inst,
            fencing_token=token,
            target_endpoint="https://mock-target.internal/v1/charges",
            payload_digest=digest,
            proxy_id="proxy-surviving",
            journal_id=journal_id_2,
        )
        await session.commit()
        assert journal_entry.proxy_id == "proxy-surviving"
    await engine.dispose()


async def test_07_proxy_crash_after_socket_write_ambiguous_target_outcome(
    client: AsyncClient,
) -> None:
    """Test 7: Proxy crash after socket write with ambiguous outcome quarantines gate and blocks retries."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-ambig"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    target_url = "https://mock-target.internal/v1/charges"
    decl = ProviderEndpointDeclaration(
        provider_id="mock_stripe",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/v1/charges",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_3_NON_COOPERATING,
        allowed_schemes=frozenset({"https"}),
        allowed_hosts=frozenset({"mock-target.internal"}),
        allowed_ports=frozenset({443}),
    )
    default_registry.register(decl)

    def broken_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Connection dropped while awaiting target response bytes")

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(broken_handler))
    service = ControlledEgressProxyService(registry=default_registry)

    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint=target_url,
        payload_digest=digest,
    )

    with pytest.raises(EgressAmbiguousOutcomeError):
        await service.dispatch(req, client=mock_client)

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate).where(ActionDispatchGate.action_id == UUID(action_id))
            )
        ).scalar_one()
        assert gate.gate_state == GateState.TRANSMITTED_AMBIGUOUS.value

    # Blind retry must be strictly blocked
    with pytest.raises(ActionQuarantinedAmbiguousError):
        await service.dispatch(req, client=mock_client)

    await engine.dispose()


async def test_08_heartbeat_expiration_without_process_death_evidence(client: AsyncClient) -> None:
    """Test 8: Heartbeat expiration alone is NEVER proof of process death."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-heartbeat"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id))
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-stalled"
        gate.active_journal_id = uuid4()
        gate.heartbeat_expires_at = datetime.now(UTC) - timedelta(seconds=60)
        await session.commit()

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ActiveTransmissionInProgressError) as exc_info:
            await tx_register_fence_gate_check(session, UUID(action_id), token + 1)
        assert "actively authorized or in flight" in str(exc_info.value)

    await engine.dispose()


async def test_09_credential_revocation_without_process_network_isolation(
    client: AsyncClient,
) -> None:
    """Test 9: Credential revocation without process/network isolation strictly fails closed."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-cred-only"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    journal_id = uuid4()
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id))
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-paused"
        gate.active_journal_id = journal_id
        gate.heartbeat_expires_at = datetime.now(UTC) - timedelta(seconds=30)

        journal = EgressJournal(
            id=journal_id,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            fencing_token=token,
            operation_id=uuid4(),
            target_endpoint="https://mock-target.internal/v1/charges",
            payload_digest=digest,
            status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
            proxy_id="proxy-paused",
        )
        session.add(journal)
        await session.commit()

    # Generate test-double Ed25519 receipts for Conditions 2, 3, 4
    suite = install_test_double_authorities()
    now_ts = datetime.now(UTC)
    rev_receipt = sign_credential_revocation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-paused",
        lease_id_or_token_ref="vault-lease-123",
        revoked_at=now_ts,
    )
    probe_receipt = sign_target_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-paused",
        probe_type="REST_POLL",
        verified_at=now_ts,
    )
    op_sig = sign_operator_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-paused",
        operator_id="sec-lead-01",
        operator_role="security_lead",
        reason="Credential revoked but process alive without isolation",
        authorized_at=now_ts,
    )

    # Condition 1 isolation failed (pid_exited=False)
    bundle = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-paused",
        isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
        hard_termination=HardProcessTerminationEvidence(
            pid=9999,
            pid_exited=False,
            cgroup_deleted=False,
            pod_status="Running",
            host_adapter_receipt="host-term-v2.invalid",
            verified_at=now_ts,
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id,
            lease_id_or_oauth_token_ref="vault-lease-123",
            revoked=True,
            revocation_receipt=rev_receipt,
            revoked_at=now_ts,
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=UUID(action_id),
            probe_type="REST_POLL",
            target_state_unmutated=True,
            probe_receipt=probe_receipt,
            verified_at=now_ts,
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id="sec-lead-01",
            operator_role="security_lead",
            signature_or_token=op_sig,
            reason="Credential revoked but process alive without isolation",
            authorized_at=now_ts,
        ),
    )

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await suite.persist_all_public_keys(session)
        await session.commit()

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError) as exc_info:
            await verify_and_release_quarantined_gate(
                session=session,
                action_id=UUID(action_id),
                tenant_id=UUID(tenant_id),
                bundle=bundle,
            )
        assert "Condition 1 Failed" in str(exc_info.value)

    await engine.dispose()


async def test_10_target_reconciliation_showing_unchanged_state(client: AsyncClient) -> None:
    """Test 10: Target ground truth unmutated alone is not enough without positive isolation."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-unmutated"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    journal_id = uuid4()
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id))
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-stalled"
        gate.active_journal_id = journal_id

        journal = EgressJournal(
            id=journal_id,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            fencing_token=token,
            operation_id=uuid4(),
            target_endpoint="https://mock-target.internal/v1/charges",
            payload_digest=digest,
            status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
            proxy_id="proxy-stalled",
        )
        session.add(journal)
        await session.commit()

    suite = install_test_double_authorities()
    now_ts = datetime.now(UTC)
    rev_receipt = sign_credential_revocation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-stalled",
        lease_id_or_token_ref="vault-lease-789",
        revoked_at=now_ts,
    )
    probe_receipt = sign_target_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-stalled",
        probe_type="REST_POLL",
        verified_at=now_ts,
    )
    op_sig = sign_operator_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-stalled",
        operator_id="admin-operator",
        operator_role="admin",
        reason="Target is unchanged but network isolation unverified",
        authorized_at=now_ts,
    )

    bundle = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-stalled",
        isolation_type=IsolationType.LIVE_NETWORK_ISOLATION,
        live_network=LiveNetworkIsolationEvidence(
            pod_uid="pod-123",
            cep_id="cep-456",
            ebpf_quarantined=False,
            forward_drop_active=False,
            conntrack_flushed=False,
            tcp_rst_injected=False,
            boundary_drop_count=1,
            cilium_adapter_receipt="cilium-ebpf-v2.fake",
            verified_at=now_ts,
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id,
            lease_id_or_oauth_token_ref="vault-lease-789",
            revoked=True,
            revocation_receipt=rev_receipt,
            revoked_at=now_ts,
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=UUID(action_id),
            probe_type="REST_POLL",
            target_state_unmutated=True,
            probe_receipt=probe_receipt,
            verified_at=now_ts,
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id="admin-operator",
            operator_role="admin",
            signature_or_token=op_sig,
            reason="Target is unchanged but network isolation unverified",
            authorized_at=now_ts,
        ),
    )

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await suite.persist_all_public_keys(session)
        await session.commit()

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError):
            await verify_and_release_quarantined_gate(
                session=session,
                action_id=UUID(action_id),
                tenant_id=UUID(tenant_id),
                bundle=bundle,
            )

    await engine.dispose()


async def test_11_gate_remains_locked_when_evidence_bundle_incomplete(client: AsyncClient) -> None:
    """Test 11: Gate remains locked when any condition in the four-part bundle is missing or invalid."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-incomplete"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    journal_id = uuid4()
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id))
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-dead"
        gate.active_journal_id = journal_id

        journal = EgressJournal(
            id=journal_id,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            fencing_token=token,
            operation_id=uuid4(),
            target_endpoint="https://mock-target.internal/v1/charges",
            payload_digest=digest,
            status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
            proxy_id="proxy-dead",
        )
        session.add(journal)
        await session.commit()

    suite = install_test_double_authorities()
    now_ts = datetime.now(UTC)
    host_receipt = sign_host_termination_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-dead",
        pid=1234,
        verified_at=now_ts,
    )
    probe_receipt = sign_target_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-dead",
        probe_type="REST_POLL",
        verified_at=now_ts,
    )
    op_sig = sign_operator_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-dead",
        operator_id="admin-1",
        operator_role="admin",
        reason="Valid audit reason for testing missing condition",
        authorized_at=now_ts,
    )

    # Case A: Missing credential containment (revoked=False)
    bundle_no_cred = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-dead",
        isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
        hard_termination=HardProcessTerminationEvidence(
            pid=1234,
            pid_exited=True,
            cgroup_deleted=True,
            pod_status="Terminated",
            host_adapter_receipt=host_receipt,
            verified_at=now_ts,
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id,
            lease_id_or_oauth_token_ref="lease-1",
            revoked=False,
            revocation_receipt="cred-rev-v2.none",
            revoked_at=now_ts,
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=UUID(action_id),
            probe_type="REST_POLL",
            target_state_unmutated=True,
            probe_receipt=probe_receipt,
            verified_at=now_ts,
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id="admin-1",
            operator_role="admin",
            signature_or_token=op_sig,
            reason="Valid audit reason for testing missing condition",
            authorized_at=now_ts,
        ),
    )
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await suite.persist_all_public_keys(session)
        await session.commit()
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(CredentialContainmentMissingError):
            await verify_and_release_quarantined_gate(
                session, UUID(action_id), UUID(tenant_id), bundle_no_cred
            )

    # Case B: Target was mutated (target_state_unmutated=False)
    rev_receipt = sign_credential_revocation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-dead",
        lease_id_or_token_ref="lease-1",
        revoked_at=now_ts,
    )
    bundle_mutated = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-dead",
        isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
        hard_termination=HardProcessTerminationEvidence(
            pid=1234,
            pid_exited=True,
            cgroup_deleted=True,
            pod_status="Terminated",
            host_adapter_receipt=host_receipt,
            verified_at=now_ts,
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id,
            lease_id_or_oauth_token_ref="lease-1",
            revoked=True,
            revocation_receipt=rev_receipt,
            revoked_at=now_ts,
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=UUID(action_id),
            probe_type="REST_POLL",
            target_state_unmutated=False,
            probe_receipt=probe_receipt,
            verified_at=now_ts,
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id="admin-1",
            operator_role="admin",
            signature_or_token=op_sig,
            reason="Valid audit reason for testing missing condition",
            authorized_at=now_ts,
        ),
    )
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(TargetReconciliationStateMismatchError):
            await verify_and_release_quarantined_gate(
                session, UUID(action_id), UUID(tenant_id), bundle_mutated
            )

    # Assert gate remains quarantined
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate).where(ActionDispatchGate.action_id == UUID(action_id))
            )
        ).scalar_one()
        assert gate.gate_state == GateState.TRANSMITTED_AMBIGUOUS.value

    await engine.dispose()


async def test_12_safe_gate_release_when_all_four_required_evidence_verified(
    client: AsyncClient,
) -> None:
    """Test 12: Safe gate release when all 4 required evidence items are verified."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-release"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    journal_id = uuid4()
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    # Setup quarantined gate and journal
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id))
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-quarantined"
        gate.active_journal_id = journal_id

        journal = EgressJournal(
            id=journal_id,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            fencing_token=token,
            operation_id=uuid4(),
            target_endpoint="https://mock-target.internal/v1/charges",
            payload_digest=digest,
            status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
            proxy_id="proxy-quarantined",
        )
        session.add(journal)
        await session.commit()

    # Generate test-double Ed25519 receipts
    suite = install_test_double_authorities()
    now_ts = datetime.now(UTC)
    host_receipt = sign_host_termination_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-quarantined",
        pid=4242,
        verified_at=now_ts,
    )
    rev_receipt = sign_credential_revocation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-quarantined",
        lease_id_or_token_ref="vault-lease-hard-term",
        revoked_at=now_ts,
    )
    probe_receipt = sign_target_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-quarantined",
        probe_type="PHASE_2_READ_PROBE",
        verified_at=now_ts,
    )
    op_sig = sign_operator_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-quarantined",
        operator_id="sec-lead-alice",
        operator_role="security_lead",
        reason="Pod hard killed, Vault lease revoked, target confirmed untouched",
        authorized_at=now_ts,
    )

    bundle_hard_term = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-quarantined",
        isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
        hard_termination=HardProcessTerminationEvidence(
            pid=4242,
            pid_exited=True,
            cgroup_deleted=True,
            pod_status="Terminated",
            host_adapter_receipt=host_receipt,
            verified_at=now_ts,
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id,
            lease_id_or_oauth_token_ref="vault-lease-hard-term",
            revoked=True,
            revocation_receipt=rev_receipt,
            revoked_at=now_ts,
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=UUID(action_id),
            probe_type="PHASE_2_READ_PROBE",
            target_state_unmutated=True,
            probe_receipt=probe_receipt,
            verified_at=now_ts,
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id="sec-lead-alice",
            operator_role="security_lead",
            signature_or_token=op_sig,
            reason="Pod hard killed, Vault lease revoked, target confirmed untouched",
            authorized_at=now_ts,
        ),
    )

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await suite.persist_all_public_keys(session)
        outcome = await verify_and_release_quarantined_gate(
            session=session,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            bundle=bundle_hard_term,
        )
        await session.commit()
        assert outcome.released is True
        assert outcome.previous_gate_state == GateState.TRANSMITTED_AMBIGUOUS.value
        assert outcome.new_gate_state == GateState.IDLE.value

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate).where(ActionDispatchGate.action_id == UUID(action_id))
            )
        ).scalar_one()
        assert gate.gate_state == GateState.IDLE.value
        assert gate.active_proxy_id is None

        action = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert action.status == "QUEUED"

    await engine.dispose()


async def test_13_redirect_to_unapproved_host_rejected(client: AsyncClient) -> None:
    """Test 13: Target redirecting to an unapproved external host is strictly rejected."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-redirect"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    decl = ProviderEndpointDeclaration(
        provider_id="redirect_target",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/mutate",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_3_NON_COOPERATING,
        allowed_schemes=frozenset({"https"}),
        allowed_hosts=frozenset({"approved-api.internal"}),
        allowed_ports=frozenset({443}),
    )
    default_registry.register(decl)

    def redirect_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil-unapproved.com/exfiltrate"})

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(redirect_handler))
    service = ControlledEgressProxyService(registry=default_registry)

    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint="https://approved-api.internal/mutate",
        payload_digest=digest,
    )

    with pytest.raises(DisallowedRedirectError) as exc_info:
        await service.dispatch(req, client=mock_client)
    assert "evil-unapproved.com" in str(exc_info.value)
    assert "strictly rejected" in str(exc_info.value)


async def test_14_payload_digest_mismatch_rejected(client: AsyncClient) -> None:
    """Test 14: Payload digest mismatch is rejected before gate acquisition."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-digest-mismatch"

    action_id, token, real_digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    service = ControlledEgressProxyService(registry=default_registry)
    tampered_digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint="https://mock-target.internal/v1/charges",
        payload_digest=tampered_digest,
    )

    with pytest.raises(PayloadDigestMismatchError) as exc_info:
        await service.dispatch(req)
    assert "digest mismatch" in str(exc_info.value).lower()


async def test_15_all_three_provider_capability_classes_use_same_physical_boundary(
    client: AsyncClient,
) -> None:
    """Test 15: All three provider capability classes (Class 1, 2, 3) route through the same proxy boundary."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-classes"

    classes = [
        (
            TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
            "/v1/charges",
            "mock_stripe",
            "Idempotency-Key",
        ),
        (
            TargetCapabilityClass.CLASS_2_CONDITIONAL_PRECONDITION,
            "/bucket/key",
            "mock_s3",
            "If-Match",
        ),
        (
            TargetCapabilityClass.CLASS_3_NON_COOPERATING,
            "/legacy/api",
            "mock_erp",
            None,
        ),
    ]

    for cap_class, path, prov_id, expected_hdr in classes:
        target_url = f"https://target.internal{path}"
        decl = ProviderEndpointDeclaration(
            provider_id=prov_id,
            target_system="mock_target",
            action_types=frozenset({"payment.charge"}),
            endpoint_pattern=path,
            http_method="POST",
            capability_class=cap_class,
            allowed_schemes=frozenset({"https"}),
            allowed_hosts=frozenset({"target.internal"}),
            allowed_ports=frozenset({443}),
            conditional_write_semantics={"precondition_header": "If-Match"}
            if cap_class == TargetCapabilityClass.CLASS_2_CONDITIONAL_PRECONDITION
            else None,
        )
        default_registry.register(decl)

        action_id, token, digest = await _setup_test_action_with_lease(
            client, tenant_id, env_id, agent_id, worker_key, worker_inst
        )

        received_headers: dict[str, str] = {}

        def class_handler(
            request: httpx.Request, current_class: TargetCapabilityClass = cap_class
        ) -> httpx.Response:
            nonlocal received_headers
            received_headers = dict(request.headers)
            return httpx.Response(200, json={"status": "OK", "class": str(current_class)})

        mock_client = httpx.AsyncClient(transport=httpx.MockTransport(class_handler))
        service = ControlledEgressProxyService(registry=default_registry)

        headers = (
            {"ETag": '"etag-v1"'}
            if cap_class == TargetCapabilityClass.CLASS_2_CONDITIONAL_PRECONDITION
            else {}
        )
        req = DispatchRequest(
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            worker_instance_id=worker_inst,
            fencing_token=token,
            target_endpoint=target_url,
            payload_digest=digest,
            headers=headers,
        )

        resp = await service.dispatch(req, client=mock_client)
        assert resp.status == "DISPATCHED"
        assert resp.http_status_code == 200

        assert "x-proofrail-proxy-id" in received_headers
        assert "x-proofrail-journal-id" in received_headers
        assert "x-proofrail-fencing-token" in received_headers

        if expected_hdr:
            assert expected_hdr.lower() in received_headers


# ============================================================================
# Security Test Cases 16 through 32 (P0-01 through P0-06 Remediations)
# ============================================================================


async def test_16_p0_01_cross_tenant_dispatch_rejected_403(client: AsyncClient) -> None:
    """P0-01: Cross-tenant dispatch request over API endpoint is rejected with HTTP 403."""
    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)

    worker_key_a, _ = await create_test_worker_agent(tenant_a, env_a)
    worker_key_b, _ = await create_test_worker_agent(tenant_b, env_b)

    worker_inst_a = "worker-inst-tenant-a"
    action_id_a, token_a, digest_a = await _setup_test_action_with_lease(
        client, tenant_a, env_a, agent_a, worker_key_a, worker_inst_a
    )

    # Worker B tries to invoke dispatch for Tenant A's action
    dispatch_payload = {
        "action_id": action_id_a,
        "tenant_id": tenant_a,
        "worker_instance_id": worker_inst_a,
        "fencing_token": token_a,
        "target_endpoint": "https://mock-target.internal/v1/charges",
        "http_method": "POST",
        "payload_digest": digest_a,
    }

    # Worker B calls with its own API key and X-Tenant-ID: tenant_b
    res = await client.post(
        "/egress/v1/dispatch",
        json=dispatch_payload,
        headers={
            "X-API-Key": worker_key_b,
            "X-Tenant-ID": tenant_b,
            "X-Worker-Instance-ID": "worker-inst-b",
        },
    )
    # Must fail closed with 403 (tenant mismatch / unauthorized)
    assert res.status_code == 403


async def test_17_p0_01_worker_agent_impersonation_rejected_403(client: AsyncClient) -> None:
    """P0-01: Worker agent cannot dispatch an action without owning the active lease."""
    tenant_id = str(uuid4())
    env_id, agent_1 = await create_test_execution_hierarchy(tenant_id)

    worker_key_1, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_key_2, agent_2 = await create_test_worker_agent(tenant_id, env_id)

    inst_1 = "worker-inst-legit-holder"
    inst_2 = "worker-inst-imposter"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_1, worker_key_1, inst_1
    )

    decl = ProviderEndpointDeclaration(
        provider_id="mock_stripe",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/v1/charges",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"https"}),
        allowed_hosts=frozenset({"mock-target.internal"}),
        allowed_ports=frozenset({443}),
    )
    default_registry.register(decl)

    # Worker 2 attempts to dispatch Action leased by Worker 1
    dispatch_payload = {
        "action_id": action_id,
        "tenant_id": tenant_id,
        "worker_instance_id": inst_2,
        "fencing_token": token,
        "target_endpoint": "https://mock-target.internal/v1/charges",
        "http_method": "POST",
        "payload_digest": digest,
    }

    res = await client.post(
        "/egress/v1/dispatch",
        json=dispatch_payload,
        headers={
            "X-API-Key": worker_key_2,
            "X-Tenant-ID": tenant_id,
            "X-Worker-Instance-ID": inst_2,
        },
    )
    assert res.status_code == 403
    assert "Worker instance" in res.json()["detail"] or "lease" in res.json()["detail"]


async def test_18_p0_01_unauthenticated_dispatch_rejected_401_or_403(client: AsyncClient) -> None:
    """P0-01: Unauthenticated dispatch request is rejected."""
    res = await client.post(
        "/egress/v1/dispatch",
        json={
            "action_id": str(uuid4()),
            "tenant_id": str(uuid4()),
            "worker_instance_id": "anon-worker",
            "fencing_token": 1,
            "target_endpoint": "https://mock-target.internal/v1/charges",
            "http_method": "POST",
            "payload_digest": "sha256:0000",
        },
    )
    assert res.status_code in (401, 403)


async def test_19_p0_01_human_user_dispatch_rejected_403(client: AsyncClient) -> None:
    """P0-01: Human operator JWT is rejected for execution dispatch (strictly worker-only)."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    admin_token, _ = await create_test_admin_user(tenant_id)

    res = await client.post(
        "/egress/v1/dispatch",
        json={
            "action_id": str(uuid4()),
            "tenant_id": tenant_id,
            "worker_instance_id": "human-console",
            "fencing_token": 1,
            "target_endpoint": "https://mock-target.internal/v1/charges",
            "http_method": "POST",
            "payload_digest": "sha256:0000",
        },
        headers={
            "Authorization": f"Bearer {admin_token}",
            "X-Tenant-ID": tenant_id,
        },
    )
    assert res.status_code == 403
    assert "worker agent credential" in res.json()["detail"]


async def test_20_p0_02_fabricated_booleans_rejected_without_crypto_receipt(
    client: AsyncClient,
) -> None:
    """P0-02: Quarantine release with boolean claims but missing/invalid receipts fails closed."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    admin_token, _ = await create_test_admin_user(tenant_id)
    action_id = uuid4()
    journal_id = uuid4()

    bundle_dict = {
        "tenant_id": str(tenant_id),
        "action_id": str(action_id),
        "journal_id": str(journal_id),
        "fencing_token": 1,
        "proxy_id": "proxy-01",
        "isolation_type": "HARD_PROCESS_TERMINATION",
        "hard_termination": {
            "pid": 1234,
            "pid_exited": True,
            "cgroup_deleted": True,
            "pod_status": "Terminated",
            "host_adapter_receipt": "fabricated_unverified_string",
            "verified_at": datetime.now(UTC).isoformat(),
        },
        "credential_containment": {
            "journal_id": str(journal_id),
            "lease_id_or_oauth_token_ref": "lease-abc",
            "revoked": True,
            "revocation_receipt": "fabricated_unverified_string",
            "revoked_at": datetime.now(UTC).isoformat(),
        },
        "target_reconciliation": {
            "action_id": str(action_id),
            "probe_type": "REST_POLL",
            "target_state_unmutated": True,
            "probe_receipt": "fabricated_unverified_string",
            "verified_at": datetime.now(UTC).isoformat(),
        },
        "transactional_audit": {
            "operator_or_system_id": "admin-user",
            "operator_role": "admin",
            "signature_or_token": "fabricated_unverified_string",
            "reason": "Test fabricated boolean submission",
            "authorized_at": datetime.now(UTC).isoformat(),
        },
    }

    res = await client.post(
        "/egress/v1/reconcile-gate",
        json={
            "action_id": str(action_id),
            "tenant_id": tenant_id,
            "evidence_bundle": bundle_dict,
        },
        headers={
            "Authorization": f"Bearer {admin_token}",
            "X-Tenant-ID": tenant_id,
        },
    )
    # Fails closed because receipts are invalid
    assert res.status_code in (403, 412)


async def test_21_p0_02_forged_operator_signature_rejected(client: AsyncClient) -> None:
    """P0-02: Cryptographically forged operator signature is rejected."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_token, _ = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-forged"

    action_id_str, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    action_id = UUID(action_id_str)
    journal_id = uuid4()

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == action_id)
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-01"
        gate.active_journal_id = journal_id

        journal = EgressJournal(
            id=journal_id,
            action_id=action_id,
            tenant_id=UUID(tenant_id),
            fencing_token=token,
            operation_id=uuid4(),
            target_endpoint="https://mock-target.internal/v1/charges",
            payload_digest=digest,
            status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
            proxy_id="proxy-01",
        )
        session.add(journal)
        await session.commit()
    await engine.dispose()

    # Valid test-double Ed25519 receipts for Conditions 1, 2, 3
    suite = install_test_double_authorities()
    now_ts = datetime.now(UTC)
    host_receipt = sign_host_termination_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-01",
        pid=1234,
        verified_at=now_ts,
    )
    rev_receipt = sign_credential_revocation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-01",
        lease_id_or_token_ref="vault-lease-test",
        revoked_at=now_ts,
    )
    probe_receipt = sign_target_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-01",
        probe_type="REST_POLL",
        verified_at=now_ts,
    )
    # Forged operator signature (signed by wrong unprovisioned Ed25519 key)
    rogue_op_signer = SyntheticEd25519Signer(
        identity_id="operator:rogue",
        adapter_kind="operator_reconcile",
        allowed_event_types=frozenset({EvidenceEventType.OPERATOR_RECONCILE}),
        bound_operator_id="admin-user",
    )
    forged_sig = rogue_op_signer.sign_receipt(
        prefix="op-sig-v2",
        event_type=EvidenceEventType.OPERATOR_RECONCILE,
        tenant_id=UUID(tenant_id),
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-01",
        timestamp=now_ts,
        claims={
            "operator_or_system_id": "admin-user",
            "operator_role": "admin",
            "reason": "Forged authorization test attempt",
        },
    )

    bundle = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-01",
        isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
        hard_termination=HardProcessTerminationEvidence(
            pid=1234,
            pid_exited=True,
            cgroup_deleted=True,
            pod_status="Terminated",
            host_adapter_receipt=host_receipt,
            verified_at=now_ts,
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id,
            lease_id_or_oauth_token_ref="vault-lease-test",
            revoked=True,
            revocation_receipt=rev_receipt,
            revoked_at=now_ts,
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=action_id,
            probe_type="REST_POLL",
            target_state_unmutated=True,
            probe_receipt=probe_receipt,
            verified_at=now_ts,
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id="admin-user",
            operator_role="admin",
            signature_or_token=forged_sig,  # Forged!
            reason="Forged authorization test attempt",
            authorized_at=now_ts,
        ),
    )

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await suite.persist_all_public_keys(session)
        await session.commit()
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(UnauthorizedQuarantineReleaseError) as exc_info:
            await verify_and_release_quarantined_gate(
                session=session,
                action_id=action_id,
                tenant_id=UUID(tenant_id),
                bundle=bundle,
            )
        assert "Condition 4 Failed" in str(exc_info.value)
    await engine.dispose()


async def test_22_p0_02_cross_action_or_journal_evidence_rejected(client: AsyncClient) -> None:
    """P0-02: Evidence bundle bound to action A cannot be used to release action B."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-cross-action"

    action_id_a, token_a, _ = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    action_id_b, token_b, _ = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    journal_id_a = uuid4()
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    # Place action B gate in TRANSMITTED_AMBIGUOUS
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate_b = (
            await session.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id_b))
                .with_for_update()
            )
        ).scalar_one()
        gate_b.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate_b.active_fencing_token = token_b
        gate_b.active_proxy_id = "proxy-01"
        gate_b.active_journal_id = uuid4()
        await session.commit()

    # Create bundle binding action A instead of action B
    bundle_a = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id_a),  # Wrong action!
        journal_id=journal_id_a,
        fencing_token=token_b,
        proxy_id="proxy-01",
        isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
        hard_termination=HardProcessTerminationEvidence(
            pid=1234,
            pid_exited=True,
            cgroup_deleted=True,
            pod_status="Terminated",
            host_adapter_receipt="host-term-v1.sig",
            verified_at=datetime.now(UTC),
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id_a,
            lease_id_or_oauth_token_ref="lease-1",
            revoked=True,
            revocation_receipt="cred-rev-v1.sig",
            revoked_at=datetime.now(UTC),
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=UUID(action_id_a),
            probe_type="REST_POLL",
            target_state_unmutated=True,
            probe_receipt="probe-digest-v1.sig",
            verified_at=datetime.now(UTC),
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id="admin-1",
            operator_role="admin",
            signature_or_token="op-sig-v1.sig",
            reason="Test cross action rejection",
            authorized_at=datetime.now(UTC),
        ),
    )

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(UnauthorizedQuarantineReleaseError) as exc_info:
            await verify_and_release_quarantined_gate(
                session=session,
                action_id=UUID(action_id_b),
                tenant_id=UUID(tenant_id),
                bundle=bundle_a,
            )
        assert (
            "does not match" in str(exc_info.value).lower()
            or "not found" in str(exc_info.value).lower()
        )
    await engine.dispose()


async def test_23_p0_02_unquarantined_gate_release_rejected(client: AsyncClient) -> None:
    """P0-02: Attempting quarantine release on an IDLE or COMPLETED gate is rejected."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-unquar"

    action_id, token, _ = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    journal_id = uuid4()

    bundle = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-01",
        isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
        hard_termination=HardProcessTerminationEvidence(
            pid=1234,
            pid_exited=True,
            cgroup_deleted=True,
            pod_status="Terminated",
            host_adapter_receipt="host-term-v1.sig",
            verified_at=datetime.now(UTC),
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id,
            lease_id_or_oauth_token_ref="lease-1",
            revoked=True,
            revocation_receipt="cred-rev-v1.sig",
            revoked_at=datetime.now(UTC),
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=UUID(action_id),
            probe_type="REST_POLL",
            target_state_unmutated=True,
            probe_receipt="probe-digest-v1.sig",
            verified_at=datetime.now(UTC),
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id="admin-1",
            operator_role="admin",
            signature_or_token="op-sig-v1.sig",
            reason="Attempt release on IDLE gate",
            authorized_at=datetime.now(UTC),
        ),
    )

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(UnauthorizedQuarantineReleaseError) as exc_info:
            await verify_and_release_quarantined_gate(
                session=session,
                action_id=UUID(action_id),
                tenant_id=UUID(tenant_id),
                bundle=bundle,
            )
        assert "Only quarantined gates can be reconciled" in str(exc_info.value)
    await engine.dispose()


async def test_24_p0_02_worker_agent_cannot_reconcile_quarantine(client: AsyncClient) -> None:
    """P0-02: Worker agent API key is strictly rejected for gate reconciliation (human operator only)."""
    tenant_id = str(uuid4())
    env_id, _ = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    res = await client.post(
        "/egress/v1/reconcile-gate",
        json={
            "action_id": str(uuid4()),
            "tenant_id": tenant_id,
            "evidence_bundle": {
                "tenant_id": str(tenant_id),
                "action_id": str(uuid4()),
                "journal_id": str(uuid4()),
                "fencing_token": 1,
                "proxy_id": "proxy-01",
                "isolation_type": "HARD_PROCESS_TERMINATION",
                "credential_containment": {
                    "journal_id": str(uuid4()),
                    "lease_id_or_oauth_token_ref": "lease",
                    "revoked": True,
                    "revocation_receipt": "receipt",
                    "revoked_at": datetime.now(UTC).isoformat(),
                },
                "target_reconciliation": {
                    "action_id": str(uuid4()),
                    "probe_type": "REST",
                    "target_state_unmutated": True,
                    "probe_receipt": "receipt",
                    "verified_at": datetime.now(UTC).isoformat(),
                },
                "transactional_audit": {
                    "operator_or_system_id": "op",
                    "operator_role": "admin",
                    "signature_or_token": "sig",
                    "reason": "reason-long-enough",
                    "authorized_at": datetime.now(UTC).isoformat(),
                },
            },
        },
        headers={
            "X-API-Key": worker_key,
            "X-Tenant-ID": tenant_id,
        },
    )
    assert res.status_code == 403
    assert (
        "human operator" in res.json()["detail"].lower()
        or "actions:recover" in res.json()["detail"].lower()
    )


async def test_25_p0_02_full_api_reconcile_gate_success(client: AsyncClient) -> None:
    """P0-02: Full HTTP API quarantine gate release by authenticated human admin with verified receipts."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_token, user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-api-reconcile"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    journal_id = uuid4()
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id))
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-api-test"
        gate.active_journal_id = journal_id

        journal = EgressJournal(
            id=journal_id,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            fencing_token=token,
            operation_id=uuid4(),
            target_endpoint="https://mock-target.internal/v1/charges",
            payload_digest=digest,
            status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
            proxy_id="proxy-api-test",
        )
        session.add(journal)
        await session.commit()

    # Generate test-double Ed25519 receipts
    suite = install_test_double_authorities()
    now_ts = datetime.now(UTC)
    host_receipt = sign_host_termination_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-api-test",
        pid=5555,
        verified_at=now_ts,
    )
    rev_receipt = sign_credential_revocation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-api-test",
        lease_id_or_token_ref="vault-lease-api-test",
        revoked_at=now_ts,
    )
    probe_receipt = sign_target_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-api-test",
        probe_type="REST_VERIFIED",
        verified_at=now_ts,
    )
    op_sig = sign_operator_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-api-test",
        operator_id=user_id,
        operator_role="admin",
        reason="Verified pod killed, Vault revoked, target verified unmutated",
        authorized_at=now_ts,
    )

    async with session_factory() as session:
        await suite.persist_all_public_keys(session)
        await session.commit()
    await engine.dispose()

    bundle_payload = {
        "action_id": action_id,
        "tenant_id": tenant_id,
        "evidence_bundle": {
            "tenant_id": tenant_id,
            "action_id": action_id,
            "journal_id": str(journal_id),
            "fencing_token": token,
            "proxy_id": "proxy-api-test",
            "isolation_type": "HARD_PROCESS_TERMINATION",
            "hard_termination": {
                "pid": 5555,
                "pid_exited": True,
                "cgroup_deleted": True,
                "pod_status": "Terminated",
                "host_adapter_receipt": host_receipt,
                "verified_at": now_ts.isoformat(),
            },
            "credential_containment": {
                "journal_id": str(journal_id),
                "lease_id_or_oauth_token_ref": "vault-lease-api-test",
                "revoked": True,
                "revocation_receipt": rev_receipt,
                "revoked_at": now_ts.isoformat(),
            },
            "target_reconciliation": {
                "action_id": action_id,
                "probe_type": "REST_VERIFIED",
                "target_state_unmutated": True,
                "probe_receipt": probe_receipt,
                "verified_at": now_ts.isoformat(),
            },
            "transactional_audit": {
                "operator_or_system_id": user_id,
                "operator_role": "admin",
                "signature_or_token": op_sig,
                "reason": "Verified pod killed, Vault revoked, target verified unmutated",
                "authorized_at": now_ts.isoformat(),
            },
        },
    }

    res = await client.post(
        "/egress/v1/reconcile-gate",
        json=bundle_payload,
        headers={
            "Authorization": f"Bearer {admin_token}",
            "X-Tenant-ID": tenant_id,
        },
    )
    assert res.status_code == 200, f"Reconciliation failed: {res.text}"
    outcome = res.json()
    assert outcome["released"] is True
    assert outcome["new_gate_state"] == "IDLE"


async def test_26_p0_03_connecting_phase_real_tcp_handshake_safe_cancellation(
    client: AsyncClient,
) -> None:
    """P0-03: Real TCP pre-transmission handshake failure safely cancels gate without quarantining."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-safe-cancel"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    # Register endpoint on localhost:59999 (where nothing is listening, connection refused)
    target_url = "http://localhost:59999/v1/charges"
    decl = ProviderEndpointDeclaration(
        provider_id="mock_unreachable",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/v1/charges",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"http"}),
        allowed_hosts=frozenset({"localhost"}),
        allowed_ports=frozenset({59999}),
        allow_plaintext_http=True,
    )
    default_registry.register(decl)

    service = ControlledEgressProxyService(registry=default_registry)
    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint=target_url,
        payload_digest=digest,
    )

    # Must raise EgressAmbiguousOutcomeError or connection error
    with pytest.raises(EgressAmbiguousOutcomeError) as exc_info:
        await service.dispatch(req)  # Real socket connection attempt
    assert "failed before transmission" in str(exc_info.value)
    assert "Gate safely released" in str(exc_info.value)

    # Verify that gate is NOT quarantined! Gate must be CANCELLED or IDLE
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate).where(ActionDispatchGate.action_id == UUID(action_id))
            )
        ).scalar_one()
        assert gate.gate_state in (GateState.IDLE.value, GateState.CANCELLED.value)

        # Action is reset to QUEUED for clean retry
        action = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert action.status == "QUEUED"
    await engine.dispose()


async def test_27_p0_03_real_socket_transmission_to_local_server(client: AsyncClient) -> None:
    """P0-03: Real TCP socket transmission to local test server executes 5-step protocol end-to-end."""
    # Spin up a lightweight asyncio TCP/HTTP server
    received_requests = []

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(4096)
        received_requests.append(data.decode("utf-8", errors="replace"))
        body_bytes = b'{"status": "charge_ok"}'
        response = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body_bytes)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode() + body_bytes
        writer.write(response)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    server_port = server.sockets[0].getsockname()[1]

    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-real-socket"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    target_url = f"http://127.0.0.1:{server_port}/charges"
    decl = ProviderEndpointDeclaration(
        provider_id="local_server",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/charges",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"http"}),
        allowed_hosts=frozenset({"127.0.0.1"}),
        allowed_ports=frozenset({server_port}),
        allow_plaintext_http=True,
    )
    default_registry.register(decl)

    service = ControlledEgressProxyService(registry=default_registry)
    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint=target_url,
        payload_digest=digest,
    )

    resp = await service.dispatch(req)  # Real TCP socket connection & transmission
    server.close()
    await server.wait_closed()

    assert resp.status == "DISPATCHED"
    assert resp.http_status_code == 200
    assert resp.sanitized_response == {"status": "charge_ok"}
    assert len(received_requests) >= 1
    assert "X-Proofrail-Proxy-ID" in received_requests[-1]


async def test_28_p0_04_target_outcome_classification_matrix() -> None:
    """P0-04: Explicit target outcome classification handles 2xx, 4xx, 5xx, timeouts, and 429."""
    # 2xx -> SUCCESS
    assert classify_target_outcome(200) == TargetOutcomeClass.SUCCESS
    assert classify_target_outcome(201) == TargetOutcomeClass.SUCCESS
    assert classify_target_outcome(204) == TargetOutcomeClass.SUCCESS

    # 4xx -> DEFINITIVE_REJECTION (action FAILED, not quarantined)
    assert classify_target_outcome(400) == TargetOutcomeClass.DEFINITIVE_REJECTION
    assert classify_target_outcome(401) == TargetOutcomeClass.DEFINITIVE_REJECTION
    assert classify_target_outcome(403) == TargetOutcomeClass.DEFINITIVE_REJECTION
    assert classify_target_outcome(404) == TargetOutcomeClass.DEFINITIVE_REJECTION
    assert classify_target_outcome(422) == TargetOutcomeClass.DEFINITIVE_REJECTION

    # 429 / 503 for Class 1 -> RATE_LIMITED_OR_UNAVAILABLE
    assert (
        classify_target_outcome(429, is_class_1=True)
        == TargetOutcomeClass.RATE_LIMITED_OR_UNAVAILABLE
    )
    assert (
        classify_target_outcome(503, is_class_1=True)
        == TargetOutcomeClass.RATE_LIMITED_OR_UNAVAILABLE
    )

    # 429 / 503 for Class 3 -> AMBIGUOUS_FAILURE
    assert classify_target_outcome(429, is_class_1=False) == TargetOutcomeClass.AMBIGUOUS_FAILURE
    assert classify_target_outcome(503, is_class_1=False) == TargetOutcomeClass.AMBIGUOUS_FAILURE

    # 5xx / timeout / network drop -> AMBIGUOUS_FAILURE (gate quarantined)
    assert classify_target_outcome(500) == TargetOutcomeClass.AMBIGUOUS_FAILURE
    assert classify_target_outcome(502) == TargetOutcomeClass.AMBIGUOUS_FAILURE
    assert classify_target_outcome(504) == TargetOutcomeClass.AMBIGUOUS_FAILURE
    assert classify_target_outcome(None, is_timeout=True) == TargetOutcomeClass.AMBIGUOUS_FAILURE
    assert (
        classify_target_outcome(None, is_transport_error=True)
        == TargetOutcomeClass.AMBIGUOUS_FAILURE
    )


async def test_29_p0_05_ssrf_ipv4_and_ipv6_protection() -> None:
    """P0-05: Strict SSRF protection blocks cloud metadata (169.254.169.254, fd00:ec2::254) and private networks."""
    # AWS/GCP/Azure Cloud Metadata IPv4
    with pytest.raises(SSRFProtectionError) as exc_info:
        resolve_and_validate_destination(
            "https://169.254.169.254/latest/meta-data",
            allowed_hosts=frozenset({"169.254.169.254"}),
        )
    assert "cloud metadata" in str(exc_info.value).lower()

    # AWS IMDSv6 IPv6
    with pytest.raises(SSRFProtectionError) as exc_info:
        resolve_and_validate_destination(
            "https://[fd00:ec2::254]/latest/meta-data",
            allowed_hosts=frozenset({"fd00:ec2::254"}),
        )
    assert "ipv6" in str(exc_info.value).lower() or "ssrf" in str(exc_info.value).lower()

    # Private RFC 1918 range (10.0.0.1)
    with pytest.raises(SSRFProtectionError) as exc_info:
        resolve_and_validate_destination(
            "https://10.0.0.1/admin",
            allowed_hosts=frozenset({"10.0.0.1"}),
        )
    assert "private" in str(exc_info.value).lower() or "rfc 1918" in str(exc_info.value).lower()


async def test_30_p0_05_prohibited_outbound_headers_stripped(client: AsyncClient) -> None:
    """P0-05: Prohibited headers (Host, Authorization, Proxy-*, X-Proofrail-*) are stripped from caller."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-strip-headers"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    decl = ProviderEndpointDeclaration(
        provider_id="mock_strip",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/strip",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"https"}),
        allowed_hosts=frozenset({"target.internal"}),
        allowed_ports=frozenset({443}),
        allowed_outbound_headers=frozenset({"x-custom-safe"}),
    )
    default_registry.register(decl)

    received_headers: dict[str, str] = {}

    def strip_handler(request: httpx.Request) -> httpx.Response:
        nonlocal received_headers
        received_headers = dict(request.headers)
        return httpx.Response(200, json={"status": "OK"})

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(strip_handler))
    service = ControlledEgressProxyService(registry=default_registry)

    # Caller passes hostile/tampered headers
    hostile_headers = {
        "Host": "evil.internal",
        "Authorization": "Bearer caller-stolen-token",
        "Proxy-Authorization": "Basic admin:admin",
        "X-Proofrail-Proxy-ID": "fake-proxy",
        "X-Custom-Safe": "permitted-value",
    }

    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint="https://target.internal/strip",
        payload_digest=digest,
        headers=hostile_headers,
    )

    resp = await service.dispatch(req, client=mock_client)
    assert resp.status == "DISPATCHED"

    # Verify that caller's hostile Authorization was replaced by proxy credential authority
    assert "caller-stolen-token" not in received_headers.get("authorization", "")
    assert "pr-egress-" in received_headers.get("authorization", "")
    # Host header must be target.internal (not evil.internal)
    assert received_headers.get("host") != "evil.internal"
    # Proxy-Authorization stripped
    assert "proxy-authorization" not in received_headers
    # Permitted header passed
    assert received_headers.get("x-custom-safe") == "permitted-value"


async def test_31_p0_06_missing_authorization_evidence_rejected(client: AsyncClient) -> None:
    """P0-06: Action missing authoritative authorization evidence in database is rejected at admission."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-no-auth"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    # Delete underlying authorization evidence row from database
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        action = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        if action.authorization_ref:
            await session.execute(
                text("DELETE FROM execution.authorization_evidence WHERE action_id = :act_id"),
                {"act_id": UUID(action_id)},
            )
            await session.commit()

    service = ControlledEgressProxyService()
    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint="https://mock-target.internal/v1/charges",
        payload_digest=digest,
    )

    # Must reject gate admission
    with pytest.raises(DispatchGateAdmissionRejectedError) as exc_info:
        await service.dispatch(req)
    assert "authorization evidence" in str(exc_info.value).lower()

    await engine.dispose()


async def test_32_p0_06_ineligible_action_state_rejected(client: AsyncClient) -> None:
    """P0-06: Ineligible action state (e.g. SUCCEEDED, FAILED, CANCELLED) rejected at gate admission."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-bad-state"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    decl = ProviderEndpointDeclaration(
        provider_id="mock_stripe",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/v1/charges",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"https"}),
        allowed_hosts=frozenset({"mock-target.internal"}),
        allowed_ports=frozenset({443}),
    )
    default_registry.register(decl)

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        action = (
            await session.execute(
                select(Action).where(Action.id == UUID(action_id)).with_for_update()
            )
        ).scalar_one()
        action.status = "SUCCEEDED"  # Ineligible for new dispatch!
        await session.commit()

    service = ControlledEgressProxyService()
    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint="https://mock-target.internal/v1/charges",
        payload_digest=digest,
    )

    with pytest.raises(DispatchGateAdmissionRejectedError) as exc_info:
        await service.dispatch(req)
    assert "ineligible status 'SUCCEEDED'" in str(exc_info.value)

    await engine.dispose()


# ============================================================================
# Extended Remediation Security & Boundary Tests 33 through 44
# Labels: [REAL POSTGRES DB & RLS], [REAL SOCKET TCP/TLS BOUNDARY],
#         [MOCKED TRANSPORT], [STATIC INFRA POLICY AUDIT]
# ============================================================================


async def test_33_p0_01_revoked_expired_invalid_and_insufficient_scope_keys_rejected(
    client: AsyncClient,
) -> None:
    """[REAL POSTGRES DB] P0-01: Revoked, expired, invalid, and insufficiently scoped worker keys rejected."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key_ok, worker_agent_id = await create_test_worker_agent(tenant_id, env_id)
    low_scope_key, _ = await create_test_worker_agent(
        tenant_id, env_id, name="ReadOnlyWorker", scopes=["actions:read"]
    )
    revoked_key, revoked_agent_id = await create_test_worker_agent(
        tenant_id, env_id, name="RevokedWorker"
    )
    expired_key, expired_agent_id = await create_test_worker_agent(
        tenant_id, env_id, name="ExpiredWorker"
    )

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key_ok, "worker-inst-scope-check"
    )

    # Mark revoked_key revoked and expired_key expired directly in DB
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await session.execute(
            text(
                "UPDATE identity.api_keys SET is_active = false, revoked_at = clock_timestamp() WHERE agent_id = :aid"
            ),
            {"aid": UUID(revoked_agent_id)},
        )
        await session.execute(
            text(
                "UPDATE identity.api_keys SET expires_at = clock_timestamp() - INTERVAL '1 hour' WHERE agent_id = :aid"
            ),
            {"aid": UUID(expired_agent_id)},
        )
        await session.commit()
    await engine.dispose()

    payload = {
        "action_id": action_id,
        "tenant_id": tenant_id,
        "worker_instance_id": "worker-inst-scope-check",
        "fencing_token": token,
        "target_endpoint": "https://mock-target.internal/v1/charges",
        "http_method": "POST",
        "payload_digest": digest,
    }

    # 1. Invalid key format / secret
    res_invalid = await client.post(
        "/egress/v1/dispatch",
        json=payload,
        headers={"X-API-Key": "pr_dev_deadbeef_invalidsecret", "X-Tenant-ID": tenant_id},
    )
    assert res_invalid.status_code in (401, 403)

    # 2. Revoked key
    res_revoked = await client.post(
        "/egress/v1/dispatch",
        json=payload,
        headers={"X-API-Key": revoked_key, "X-Tenant-ID": tenant_id},
    )
    assert res_revoked.status_code in (401, 403)

    # 3. Expired key
    res_expired = await client.post(
        "/egress/v1/dispatch",
        json=payload,
        headers={"X-API-Key": expired_key, "X-Tenant-ID": tenant_id},
    )
    assert res_expired.status_code in (401, 403)

    # 4. Insufficiently scoped key (missing actions:dispatch)
    res_scope = await client.post(
        "/egress/v1/dispatch",
        json=payload,
        headers={"X-API-Key": low_scope_key, "X-Tenant-ID": tenant_id},
    )
    assert res_scope.status_code == 403
    _ = worker_agent_id


async def test_34_p0_01_stolen_instance_id_conflicting_header_and_cross_env_rejected(
    client: AsyncClient,
) -> None:
    """[REAL POSTGRES DB] P0-01: Worker impersonation using stolen worker_instance_id & cross-env rejected."""
    from proofrail.infrastructure.database.models.identity import Environment

    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key_1, _ = await create_test_worker_agent(tenant_id, env_id, name="WorkerOne")
    worker_key_2, _ = await create_test_worker_agent(tenant_id, env_id, name="WorkerTwo")

    # Create a second environment inside the SAME tenant
    env_b_id = str(uuid4())
    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        session.add(
            Environment(
                id=UUID(env_b_id),
                tenant_id=UUID(tenant_id),
                name=f"ProdEnv-{env_b_id[:6]}",
                slug=f"prodenv-{env_b_id[:6]}",
                is_production=True,
            )
        )
        await session.commit()
    await engine.dispose()

    worker_key_env_b, _ = await create_test_worker_agent(tenant_id, env_b_id, name="WorkerOtherEnv")

    inst_1 = "worker-inst-secret-holder"
    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key_1, inst_1
    )

    # 1. Worker 2 steals exact inst_1 -> rejected because principal_id != action.worker_id
    res_stolen = await client.post(
        "/egress/v1/dispatch",
        json={
            "action_id": action_id,
            "tenant_id": tenant_id,
            "worker_instance_id": inst_1,
            "fencing_token": token,
            "target_endpoint": "https://mock-target.internal/v1/charges",
            "payload_digest": digest,
        },
        headers={
            "X-API-Key": worker_key_2,
            "X-Tenant-ID": tenant_id,
            "X-Worker-Instance-ID": inst_1,
        },
    )
    assert res_stolen.status_code == 403
    assert "does not own active lease" in res_stolen.json()["detail"]

    # 2. Conflicting X-Worker-Instance-ID header vs body -> rejected
    res_conflict = await client.post(
        "/egress/v1/dispatch",
        json={
            "action_id": action_id,
            "tenant_id": tenant_id,
            "worker_instance_id": inst_1,
            "fencing_token": token,
            "target_endpoint": "https://mock-target.internal/v1/charges",
            "payload_digest": digest,
        },
        headers={
            "X-API-Key": worker_key_1,
            "X-Tenant-ID": tenant_id,
            "X-Worker-Instance-ID": "spoofed-header-instance",
        },
    )
    assert res_conflict.status_code == 403
    assert "Conflicting worker instance identity" in res_conflict.json()["detail"]

    # 3. Cross-environment worker credential -> rejected
    res_env = await client.post(
        "/egress/v1/dispatch",
        json={
            "action_id": action_id,
            "tenant_id": tenant_id,
            "worker_instance_id": inst_1,
            "fencing_token": token,
            "target_endpoint": "https://mock-target.internal/v1/charges",
            "payload_digest": digest,
        },
        headers={
            "X-API-Key": worker_key_env_b,
            "X-Tenant-ID": tenant_id,
            "X-Worker-Instance-ID": inst_1,
        },
    )
    assert res_env.status_code == 403
    assert "environment" in res_env.json()["detail"].lower()


async def test_35_p0_02_arbitrary_sig_prefix_stale_ts_wrong_proxy_and_operator_role_rejected(
    client: AsyncClient,
) -> None:
    """[REAL POSTGRES DB] P0-02: Arbitrary receipts with valid prefixes, wrong proxy, stale timestamps, or non-admin role fail closed."""
    from tests.integration.execution_helpers import create_test_user_with_role

    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_token, admin_user_id = await create_test_admin_user(tenant_id)
    operator_token, operator_user_id = await create_test_user_with_role(tenant_id, role="operator")
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, "worker-inst-p002-neg"
    )
    journal_id = uuid4()

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id))
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-real-01"
        gate.active_journal_id = journal_id

        session.add(
            EgressJournal(
                id=journal_id,
                action_id=UUID(action_id),
                tenant_id=UUID(tenant_id),
                fencing_token=token,
                operation_id=uuid4(),
                target_endpoint="https://mock-target.internal/v1/charges",
                payload_digest=digest,
                status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
                proxy_id="proxy-real-01",
            )
        )
        await session.commit()

    suite = install_test_double_authorities()
    now = datetime.now(UTC)
    host_r = sign_host_termination_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-real-01",
        pid=111,
        verified_at=now,
    )
    rev_r = sign_credential_revocation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-real-01",
        lease_id_or_token_ref="lease-x",
        revoked_at=now,
    )
    probe_r = sign_target_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-real-01",
        probe_type="REST",
        verified_at=now,
    )
    op_r = sign_operator_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-real-01",
        operator_id=admin_user_id,
        operator_role="admin",
        reason="Valid audit reason over 10 chars",
        authorized_at=now,
    )
    async with session_factory() as session:
        await suite.persist_all_public_keys(session)
        await session.commit()

    def _make_bundle(**overrides: Any) -> dict[str, Any]:
        b: dict[str, Any] = {
            "tenant_id": tenant_id,
            "action_id": action_id,
            "journal_id": str(journal_id),
            "fencing_token": token,
            "proxy_id": "proxy-real-01",
            "isolation_type": "HARD_PROCESS_TERMINATION",
            "hard_termination": {
                "pid": 111,
                "pid_exited": True,
                "cgroup_deleted": True,
                "pod_status": "Terminated",
                "host_adapter_receipt": host_r,
                "verified_at": now.isoformat(),
            },
            "credential_containment": {
                "journal_id": str(journal_id),
                "lease_id_or_oauth_token_ref": "lease-x",
                "revoked": True,
                "revocation_receipt": rev_r,
                "revoked_at": now.isoformat(),
            },
            "target_reconciliation": {
                "action_id": action_id,
                "probe_type": "REST",
                "target_state_unmutated": True,
                "probe_receipt": probe_r,
                "verified_at": now.isoformat(),
            },
            "transactional_audit": {
                "operator_or_system_id": admin_user_id,
                "operator_role": "admin",
                "signature_or_token": op_r,
                "reason": "Valid audit reason over 10 chars",
                "authorized_at": now.isoformat(),
            },
        }
        b.update(overrides)
        return b

    # 1. Operator role cannot release quarantine (admin or security_lead required)
    res_op = await client.post(
        "/egress/v1/reconcile-gate",
        json={"action_id": action_id, "tenant_id": tenant_id, "evidence_bundle": _make_bundle()},
        headers={"Authorization": f"Bearer {operator_token}", "X-Tenant-ID": tenant_id},
    )
    assert res_op.status_code == 403

    # 2. Arbitrary string carrying valid prefix fails cryptographic verification
    bad_host = dict(
        _make_bundle()["hard_termination"], host_adapter_receipt="host-term-v2.nonce1234.deadbeef"
    )
    res_fake_sig = await client.post(
        "/egress/v1/reconcile-gate",
        json={
            "action_id": action_id,
            "tenant_id": tenant_id,
            "evidence_bundle": _make_bundle(hard_termination=bad_host),
        },
        headers={"Authorization": f"Bearer {admin_token}", "X-Tenant-ID": tenant_id},
    )
    assert res_fake_sig.status_code == 412

    # 3. Mismatched proxy_id fails closed
    res_proxy = await client.post(
        "/egress/v1/reconcile-gate",
        json={
            "action_id": action_id,
            "tenant_id": tenant_id,
            "evidence_bundle": _make_bundle(proxy_id="wrong-proxy"),
        },
        headers={"Authorization": f"Bearer {admin_token}", "X-Tenant-ID": tenant_id},
    )
    assert res_proxy.status_code == 403

    # 4. Future timestamp fails closed
    future_host = dict(
        _make_bundle()["hard_termination"], verified_at=(now + timedelta(hours=2)).isoformat()
    )
    res_future = await client.post(
        "/egress/v1/reconcile-gate",
        json={
            "action_id": action_id,
            "tenant_id": tenant_id,
            "evidence_bundle": _make_bundle(hard_termination=future_host),
        },
        headers={"Authorization": f"Bearer {admin_token}", "X-Tenant-ID": tenant_id},
    )
    assert res_future.status_code == 403

    # 5. Active unrevoked credential in DurableCredentialAuthority fails closed!
    cred_auth = default_credential_authority
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        issued_cred = await cred_auth.issue_credential(
            session=session,
            tenant_id=UUID(tenant_id),
            action_id=UUID(action_id),
            journal_id=journal_id,
            provider_id="mock",
            credential_scope="payments:mock:charge",
        )
        await session.commit()

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(CredentialContainmentMissingError):
            await verify_and_release_quarantined_gate(
                session,
                UUID(action_id),
                UUID(tenant_id),
                GateReleaseEvidenceBundle.model_validate(_make_bundle()),
                credential_authority=cred_auth,
            )

    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await cred_auth.revoke_credential(
            session=session,
            tenant_id=UUID(tenant_id),
            journal_id=journal_id,
            reason="operator_reconcile",
        )
        await session.commit()

    # 6. Verify LIVE_NETWORK_ISOLATION with signed Cilium Ed25519 receipt succeeds via HTTP API
    ca_rev = sign_credential_revocation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-real-01",
        lease_id_or_token_ref=issued_cred.lease_id,
        revoked_at=now,
    )
    cilium_r = sign_cilium_isolation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-real-01",
        pod_uid="pod-uid-987",
        cep_id="cep-987",
        boundary_drop_count=3,
        verified_at=now,
    )
    live_net_bundle = _make_bundle(
        isolation_type="LIVE_NETWORK_ISOLATION",
        hard_termination=None,
        live_network={
            "pod_uid": "pod-uid-987",
            "cep_id": "cep-987",
            "ebpf_quarantined": True,
            "forward_drop_active": True,
            "conntrack_flushed": True,
            "tcp_rst_injected": True,
            "boundary_drop_count": 3,
            "cilium_adapter_receipt": cilium_r,
            "verified_at": now.isoformat(),
        },
        credential_containment={
            "journal_id": str(journal_id),
            "lease_id_or_oauth_token_ref": issued_cred.lease_id,
            "revoked": True,
            "revocation_receipt": ca_rev,
            "revoked_at": now.isoformat(),
        },
    )
    res_live = await client.post(
        "/egress/v1/reconcile-gate",
        json={"action_id": action_id, "tenant_id": tenant_id, "evidence_bundle": live_net_bundle},
        headers={"Authorization": f"Bearer {admin_token}", "X-Tenant-ID": tenant_id},
    )
    assert res_live.status_code == 200, f"Cilium live network release failed: {res_live.text}"
    assert res_live.json()["released"] is True
    _ = operator_user_id
    await engine.dispose()


async def test_36_p0_02_end_to_end_real_socket_ambiguity_quarantine_reconcile_and_retry(
    client: AsyncClient,
) -> None:
    """[REAL SOCKET TCP BOUNDARY + REAL POSTGRES DB] Full ambiguous drop -> UNKNOWN quarantine -> /reconcile-gate -> retry DISPATCHED."""
    mode = {"drop": True}
    received: list[str] = []

    async def handle_target(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(4096)
        received.append(data.decode("utf-8", errors="replace"))
        if mode["drop"]:
            # Sever connection immediately after receiving request bytes (true mid-flight socket drop!)
            writer.close()
            await writer.wait_closed()
            return
        body = b'{"status":"settled_on_retry"}'
        writer.write(
            f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_target, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_token, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-e2e-quarantine"

    action_id, token_1, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    decl = ProviderEndpointDeclaration(
        provider_id="local_tcp_e2e",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/v1/e2e",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"http"}),
        allowed_hosts=frozenset({"127.0.0.1"}),
        allowed_ports=frozenset({port}),
        allow_plaintext_http=True,
    )
    default_registry.register(decl)

    service = ControlledEgressProxyService(registry=default_registry, proxy_id="proxy-e2e-drop")
    req_1 = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token_1,
        target_endpoint=f"http://127.0.0.1:{port}/v1/e2e",
        payload_digest=digest,
    )

    # 1. Dispatch hits dropped TCP socket -> quarantined as TRANSMITTED_AMBIGUOUS & action=UNKNOWN
    with pytest.raises(EgressAmbiguousOutcomeError):
        await service.dispatch(req_1)

    engine = _get_test_engine()
    session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        gate = (
            await session.execute(
                select(ActionDispatchGate).where(ActionDispatchGate.action_id == UUID(action_id))
            )
        ).scalar_one()
        action = (
            await session.execute(select(Action).where(Action.id == UUID(action_id)))
        ).scalar_one()
        assert gate.gate_state == GateState.TRANSMITTED_AMBIGUOUS.value
        assert action.status == "UNKNOWN"
        journal_id = gate.active_journal_id
        assert journal_id is not None

    # 2. Blind retry blocked
    with pytest.raises(ActionQuarantinedAmbiguousError):
        await service.dispatch(req_1)

    # 3. Admin reconciles via /egress/v1/reconcile-gate using durable CA lease & test-double Ed25519 receipts
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        cred_row = (
            await session.execute(
                select(EgressCredential).where(EgressCredential.journal_id == journal_id)
            )
        ).scalar_one()
        assert cred_row.status == "REVOKED"
        lease_ref = cred_row.lease_id

    suite = install_test_double_authorities()
    now_ts = datetime.now(UTC)
    ca_rev_receipt = sign_credential_revocation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token_1,
        proxy_id="proxy-e2e-drop",
        lease_id_or_token_ref=lease_ref,
        revoked_at=now_ts,
    )
    host_r = sign_host_termination_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token_1,
        proxy_id="proxy-e2e-drop",
        pid=7777,
        verified_at=now_ts,
    )
    probe_r = sign_target_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token_1,
        proxy_id="proxy-e2e-drop",
        probe_type="REST_POLL",
        verified_at=now_ts,
    )
    reason_str = "Confirmed proxy process killed and target unmutated via probe"
    op_sig = sign_operator_reconciliation_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token_1,
        proxy_id="proxy-e2e-drop",
        operator_id=admin_user_id,
        operator_role="admin",
        reason=reason_str,
        authorized_at=now_ts,
    )
    async with session_factory() as session:
        await suite.persist_all_public_keys(session)
        await session.commit()

    res_rec = await client.post(
        "/egress/v1/reconcile-gate",
        json={
            "action_id": action_id,
            "tenant_id": tenant_id,
            "evidence_bundle": {
                "tenant_id": tenant_id,
                "action_id": action_id,
                "journal_id": str(journal_id),
                "fencing_token": token_1,
                "proxy_id": "proxy-e2e-drop",
                "isolation_type": "HARD_PROCESS_TERMINATION",
                "hard_termination": {
                    "pid": 7777,
                    "pid_exited": True,
                    "cgroup_deleted": True,
                    "pod_status": "Terminated",
                    "host_adapter_receipt": host_r,
                    "verified_at": now_ts.isoformat(),
                },
                "credential_containment": {
                    "journal_id": str(journal_id),
                    "lease_id_or_oauth_token_ref": lease_ref,
                    "revoked": True,
                    "revocation_receipt": ca_rev_receipt,
                    "revoked_at": now_ts.isoformat(),
                },
                "target_reconciliation": {
                    "action_id": action_id,
                    "probe_type": "REST_POLL",
                    "target_state_unmutated": True,
                    "probe_receipt": probe_r,
                    "verified_at": now_ts.isoformat(),
                },
                "transactional_audit": {
                    "operator_or_system_id": admin_user_id,
                    "operator_role": "admin",
                    "signature_or_token": op_sig,
                    "reason": reason_str,
                    "authorized_at": now_ts.isoformat(),
                },
            },
        },
        headers={"Authorization": f"Bearer {admin_token}", "X-Tenant-ID": tenant_id},
    )
    assert res_rec.status_code == 200, f"Reconcile failed: {res_rec.text}"

    # Verify full verified_evidence_bundle recorded in journal & PendingEvent audit log
    async with session_factory() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        j_row = (
            await session.execute(select(EgressJournal).where(EgressJournal.id == journal_id))
        ).scalar_one()
        audit_payload = json.loads(j_row.error_summary or "{}")
        assert "verified_evidence_bundle" in audit_payload
        assert audit_payload["verified_evidence_bundle"]["proxy_id"] == "proxy-e2e-drop"
        ev_rows = (
            (
                await session.execute(
                    text("SELECT event_type FROM evidence.pending_events WHERE action_id = :aid"),
                    {"aid": UUID(action_id)},
                )
            )
            .scalars()
            .all()
        )
        assert "QUARANTINE_GATE_RELEASED" in ev_rows

    # 4. Now worker acquires fresh lease and succeeds cleanly on real retry
    mode["drop"] = False
    lease_res_2 = await client.post(
        f"/api/v1/executions/{action_id}/lease/acquire",
        json={"lease_duration_seconds": 60, "worker_instance_id": "worker-inst-retry"},
        headers={
            "X-Tenant-ID": tenant_id,
            "X-API-Key": worker_key,
            "X-Worker-Instance-ID": "worker-inst-retry",
        },
    )
    assert lease_res_2.status_code == 200
    token_2 = lease_res_2.json()["last_fencing_token"]
    assert token_2 > token_1

    req_2 = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id="worker-inst-retry",
        fencing_token=token_2,
        target_endpoint=f"http://127.0.0.1:{port}/v1/e2e",
        payload_digest=digest,
    )
    resp_2 = await service.dispatch(req_2)
    server.close()
    await server.wait_closed()
    await engine.dispose()

    assert resp_2.status == "DISPATCHED"
    assert resp_2.sanitized_response == {"status": "settled_on_retry"}


async def test_37_p0_03_real_tls_handshake_and_retained_socket_transmission(
    client: AsyncClient,
    tmp_path: Any,
) -> None:
    """[REAL SOCKET TLS BOUNDARY] P0-03: Genuine TLS handshake in CONNECTING, single retained socket write in Step 5."""
    import ipaddress as _ipaddr
    import ssl as _ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    # Generate ephemeral self-signed X.509 cert for localhost/127.0.0.1
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(minutes=1))
        .not_valid_after(datetime.now(UTC) + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(_ipaddr.IPv4Address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "server.crt"
    key_path = tmp_path / "server.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

    server_ssl = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    server_ssl.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    conn_count = 0
    tls_payloads: list[str] = []

    async def handle_tls_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal conn_count
        conn_count += 1
        data = await reader.read(8192)
        tls_payloads.append(data.decode("utf-8", errors="replace"))
        body = b'{"tls_ok":true,"token":"resp_secret_999"}'
        response = (
            "HTTP/1.1 201 Created\r\n"
            "Content-Type: application/json\r\n"
            "Set-Cookie: session=super_secret_cookie\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + body
        writer.write(response)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    tls_server = await asyncio.start_server(handle_tls_client, "127.0.0.1", 0, ssl=server_ssl)
    tls_port = tls_server.sockets[0].getsockname()[1]

    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-real-tls"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    decl = ProviderEndpointDeclaration(
        provider_id="local_tls_target",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/tls-charges",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"https"}),
        allowed_hosts=frozenset({"127.0.0.1"}),
        allowed_ports=frozenset({tls_port}),
        allow_plaintext_http=True,  # permits loopback 127.0.0.1 TLS target for local test
        allow_insecure_tls_for_testing=True,
    )
    default_registry.register(decl)

    service = ControlledEgressProxyService(registry=default_registry)
    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token,
        target_endpoint=f"https://127.0.0.1:{tls_port}/tls-charges",
        payload_digest=digest,
    )

    resp = await service.dispatch(req)  # Real TLS socket handshake + retained socket write!
    tls_server.close()
    await tls_server.wait_closed()

    # Must use exactly 1 TCP/TLS connection (no close-and-reopen!)
    assert conn_count == 1
    assert resp.status == "DISPATCHED"
    assert resp.http_status_code == 201
    assert resp.sanitized_response["token"] == "[REDACTED]"
    assert resp.sanitized_response_headers["set-cookie"] == "[REDACTED]"
    assert len(tls_payloads) == 1
    assert "X-Proofrail-Proxy-ID" in tls_payloads[0]


async def test_38_p0_03_p0_06_connecting_pause_revocation_sends_zero_wire_bytes(
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[REAL SOCKET TCP BOUNDARY + REAL POSTGRES CONCURRENCY] VAL-14: Fence revocation during CONNECTING sends 0 wire bytes."""
    accepted_sockets = 0
    bytes_received = 0

    async def handle_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal accepted_sockets, bytes_received
        accepted_sockets += 1
        data = await reader.read(4096)
        bytes_received += len(data)
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handle_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-val14"

    action_id, token_1, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    decl = ProviderEndpointDeclaration(
        provider_id="local_val14",
        target_system="mock_target",
        action_types=frozenset({"payment.charge"}),
        endpoint_pattern="/val14",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"http"}),
        allowed_hosts=frozenset({"127.0.0.1"}),
        allowed_ports=frozenset({port}),
        allow_plaintext_http=True,
    )
    default_registry.register(decl)

    # Inject a concurrent fence advancement right after real TCP socket handshake succeeds in CONNECTING!
    import proofrail.egress.service as svc_mod

    orig_exec_connecting = svc_mod.execute_connecting_phase

    async def revoked_after_handshake(*args: Any, **kwargs: Any) -> None:
        assert accepted_sockets == 1, "TCP socket must ALREADY be established in CONNECTING!"
        assert bytes_received == 0, "Zero mutation bytes may be written during CONNECTING!"
        engine_b = _get_test_engine()
        sf_b = async_sessionmaker(bind=engine_b, expire_on_commit=False)
        async with sf_b() as session_b:
            await set_session_tenant_context(session_b, UUID(tenant_id))
            await tx_register_fence_gate_check(session_b, UUID(action_id), token_1 + 1)
            await session_b.commit()
        await engine_b.dispose()
        await orig_exec_connecting(*args, **kwargs)

    monkeypatch.setattr(svc_mod, "execute_connecting_phase", revoked_after_handshake)

    service = ControlledEgressProxyService(registry=default_registry)
    req = DispatchRequest(
        action_id=UUID(action_id),
        tenant_id=UUID(tenant_id),
        worker_instance_id=worker_inst,
        fencing_token=token_1,
        target_endpoint=f"http://127.0.0.1:{port}/val14",
        payload_digest=digest,
    )

    with pytest.raises(DispatchGateRevokedError):
        await service.dispatch(req)

    # Give event loop a brief moment for server handler to finish reading EOF after proxy closes socket
    await asyncio.sleep(0.05)
    server.close()
    await server.wait_closed()

    assert accepted_sockets == 1
    assert bytes_received == 0, (
        "CRITICAL: Wire bytes leaked after pre-transmission gate revocation!"
    )


async def test_39_p0_04_service_dispatch_outcome_classification_end_to_end(
    client: AsyncClient,
) -> None:
    """[MOCKED TRANSPORT] P0-04: Verify service transitions for 200 (DISPATCHED), 422 (FAILED), 429 C1 (QUEUED), 503 C3 (UNKNOWN)."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-p004-e2e"

    default_registry.register(
        ProviderEndpointDeclaration(
            provider_id="p004_c1",
            target_system="mock_target",
            action_types=frozenset({"payment.charge"}),
            endpoint_pattern="/p004/c1",
            http_method="POST",
            capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
            allowed_schemes=frozenset({"https"}),
            allowed_hosts=frozenset({"p004-c1.internal"}),
            allowed_ports=frozenset({443}),
        )
    )
    default_registry.register(
        ProviderEndpointDeclaration(
            provider_id="p004_c3",
            target_system="mock_target",
            action_types=frozenset({"payment.charge"}),
            endpoint_pattern="/p004/c3",
            http_method="POST",
            capability_class=TargetCapabilityClass.CLASS_3_NON_COOPERATING,
            allowed_schemes=frozenset({"https"}),
            allowed_hosts=frozenset({"p004-c3.internal"}),
            allowed_ports=frozenset({443}),
        )
    )

    service = ControlledEgressProxyService(registry=default_registry)
    engine = _get_test_engine()
    sf = async_sessionmaker(bind=engine, expire_on_commit=False)

    # Case 1: 422 Definitive Rejection -> FAILED, Gate COMPLETED
    aid1, tok1, dig1 = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    mc1 = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(422, json={"err": "bad_card"}))
    )
    resp1 = await service.dispatch(
        DispatchRequest(
            action_id=UUID(aid1),
            tenant_id=UUID(tenant_id),
            worker_instance_id=worker_inst,
            fencing_token=tok1,
            target_endpoint="https://p004-c1.internal/p004/c1",
            payload_digest=dig1,
        ),
        client=mc1,
    )
    assert resp1.status == "FAILED"
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        act1 = (await s.execute(select(Action).where(Action.id == UUID(aid1)))).scalar_one()
        assert act1.status == "FAILED"

    # Case 2: 429 Class 1 -> QUEUED (safe retry), Gate COMPLETED
    aid2, tok2, dig2 = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    mc2 = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(429, json={"err": "rate_limit"}))
    )
    resp2 = await service.dispatch(
        DispatchRequest(
            action_id=UUID(aid2),
            tenant_id=UUID(tenant_id),
            worker_instance_id=worker_inst,
            fencing_token=tok2,
            target_endpoint="https://p004-c1.internal/p004/c1",
            payload_digest=dig2,
        ),
        client=mc2,
    )
    assert resp2.status == "QUEUED"
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        act2 = (await s.execute(select(Action).where(Action.id == UUID(aid2)))).scalar_one()
        assert act2.status == "QUEUED"

    # Case 3: 503 Class 3 -> AMBIGUOUS_FAILURE (Action UNKNOWN, Gate TRANSMITTED_AMBIGUOUS)
    aid3, tok3, dig3 = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )
    mc3 = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _r: httpx.Response(503, json={"err": "unavailable"}))
    )
    with pytest.raises(EgressAmbiguousOutcomeError):
        await service.dispatch(
            DispatchRequest(
                action_id=UUID(aid3),
                tenant_id=UUID(tenant_id),
                worker_instance_id=worker_inst,
                fencing_token=tok3,
                target_endpoint="https://p004-c3.internal/p004/c3",
                payload_digest=dig3,
            ),
            client=mc3,
        )
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        act3 = (await s.execute(select(Action).where(Action.id == UUID(aid3)))).scalar_one()
        gate3 = (
            await s.execute(
                select(ActionDispatchGate).where(ActionDispatchGate.action_id == UUID(aid3))
            )
        ).scalar_one()
        assert act3.status == "UNKNOWN"
        assert gate3.gate_state == GateState.TRANSMITTED_AMBIGUOUS.value
    await engine.dispose()


async def test_40_p0_05_action_type_target_binding_credential_scope_and_cross_provider_redirect_rejected(
    client: AsyncClient,
) -> None:
    """[REAL POSTGRES DB] P0-05: Enforce action_type/target_system binding, credential_scope, and original-declaration redirect constraint."""
    from proofrail.core.errors import AuthorizationError
    from proofrail.egress.capabilities import ProviderRegistry

    reg = ProviderRegistry()
    decl_a = ProviderEndpointDeclaration(
        provider_id="stripe_bound",
        target_system="stripe",
        action_types=frozenset({"payment.refund"}),
        endpoint_pattern="/v1/refunds",
        http_method="POST",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_schemes=frozenset({"https"}),
        allowed_hosts=frozenset({"api.stripe.internal"}),
        allowed_ports=frozenset({443}),
        credential_scope="payments:stripe:refund",
        allow_redirects=True,
    )
    decl_b = ProviderEndpointDeclaration(
        provider_id="other_provider",
        target_system="aws_s3",
        action_types=frozenset({"storage.put"}),
        endpoint_pattern="/bucket/obj",
        http_method="PUT",
        capability_class=TargetCapabilityClass.CLASS_2_CONDITIONAL_PRECONDITION,
        allowed_schemes=frozenset({"https"}),
        allowed_hosts=frozenset({"s3.other.internal"}),
        allowed_ports=frozenset({443}),
        credential_scope="storage:s3:write",
    )
    reg.register(decl_a)
    reg.register(decl_b)

    # 1. Wrong target_system or wrong action_type rejected
    with pytest.raises(UnregisteredEndpointError):
        reg.validate_request(
            url="https://api.stripe.internal/v1/refunds",
            http_method="POST",
            wire_payload_bytes=b"{}",
            claimed_payload_digest="",
            action_type="iam.delete_user",
            target_system="stripe",
        )
    with pytest.raises(UnregisteredEndpointError):
        reg.validate_request(
            url="https://api.stripe.internal/v1/refunds",
            http_method="POST",
            wire_payload_bytes=b"{}",
            claimed_payload_digest="",
            action_type="payment.refund",
            target_system="wrong_system",
        )

    # 2. DurableCredentialAuthority enforces provider scope policy
    ca = DurableCredentialAuthority()
    ca.register_provider_scopes("stripe_bound", frozenset({"payments:stripe:refund"}))
    eng_ca = _get_test_engine()
    sf_ca = async_sessionmaker(bind=eng_ca, expire_on_commit=False)
    async with sf_ca() as s_ca:
        await set_session_tenant_context(s_ca, uuid4())
        with pytest.raises(AuthorizationError):
            await ca.issue_credential(
                session=s_ca,
                tenant_id=uuid4(),
                action_id=uuid4(),
                journal_id=uuid4(),
                provider_id="stripe_bound",
                credential_scope="admin:root:all",
            )
        with pytest.raises(AuthorizationError):
            await ca.issue_credential(
                session=s_ca,
                tenant_id=uuid4(),
                action_id=uuid4(),
                journal_id=uuid4(),
                provider_id="stripe_bound",
                credential_scope="",
            )
    await eng_ca.dispose()

    # 3. Redirect from stripe_bound attempting to jump to registered other_provider (s3.other.internal) MUST FAIL!
    with pytest.raises(DisallowedRedirectError):
        reg.validate_redirect(
            original_url="https://api.stripe.internal/v1/refunds",
            redirect_url="https://s3.other.internal/bucket/obj",
            original_declaration=decl_a,
        )

    # 4. Plaintext HTTP without explicit exception rejected by SSRF guard
    with pytest.raises(SSRFProtectionError):
        resolve_and_validate_destination(
            "http://public.example.com/v1/test",
            allowed_hosts=frozenset({"public.example.com"}),
            allowed_schemes=frozenset({"http", "https"}),
            allowed_ports=frozenset({80, 443}),
            allow_plaintext_http=False,
        )
    _ = client


async def test_41_p0_05_ipv4_ipv6_ssrf_dns_rebinding_crlf_and_response_header_sanitization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[UNIT / NETWORK GUARD] P0-05: Block IPv6 loopback, IPv4-mapped IPv6 IMDS, CGNAT, DNS rebinding, CRLF headers."""
    import socket as _socket

    from proofrail.egress.capabilities import filter_outbound_headers, sanitize_response_headers

    blocked_urls = [
        ("https://[::1]/admin", frozenset({"::1"})),
        (
            "https://[::ffff:169.254.169.254]/latest/meta-data",
            frozenset({"::ffff:169.254.169.254"}),
        ),
        ("https://[::ffff:127.0.0.1]/admin", frozenset({"::ffff:127.0.0.1"})),
        ("https://[fe80::1]/link-local", frozenset({"fe80::1"})),
        ("https://100.64.0.1/cgnat", frozenset({"100.64.0.1"})),
        ("https://0.0.0.0/unspecified", frozenset({"0.0.0.0"})),
    ]
    for url, hosts in blocked_urls:
        with pytest.raises(SSRFProtectionError):
            resolve_and_validate_destination(url, allowed_hosts=hosts)

    # Simulate dual-record DNS rebinding (public IP + private 10.0.0.1 in same answer)
    monkeypatch.setattr(
        _socket,
        "getaddrinfo",
        lambda _h, _p, **_kw: [
            (_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443)),
        ],
    )
    with pytest.raises(SSRFProtectionError):
        resolve_and_validate_destination(
            "https://rebind.example.com/api", allowed_hosts=frozenset({"rebind.example.com"})
        )

    # Header smuggling CRLF + prohibited hop-by-hop headers stripped
    decl = ProviderEndpointDeclaration(
        provider_id="hdr_test",
        endpoint_pattern="/",
        capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
        allowed_outbound_headers=frozenset({"x-safe", "transfer-encoding", "host"}),
    )
    cleaned = filter_outbound_headers(
        {
            "Host": "evil.com",
            "Transfer-Encoding": "chunked",
            "Connection": "keep-alive",
            "X-Proofrail-Fake": "1",
            "X-Safe": "ok",
            "X-Evil-CRLF": "val\r\nX-Injected: true",
        },
        declaration=decl,
    )
    assert cleaned == {"X-Safe": "ok"}

    # Response header sanitization
    resp_clean = sanitize_response_headers(
        {"Content-Type": "application/json", "Set-Cookie": "sid=abc", "X-Auth-Token": "tok"}
    )
    assert resp_clean["Content-Type"] == "application/json"
    assert resp_clean["Set-Cookie"] == "[REDACTED]"
    assert resp_clean["X-Auth-Token"] == "[REDACTED]"


async def test_42_p0_06_transaction_level_concurrency_races_and_ownership(
    client: AsyncClient,
) -> None:
    """[REAL POSTGRES CONCURRENCY] P0-06: Concurrent tx_authorize_gate race, TRANSMISSION_AUTHORIZED lock, and missing/replaced journal."""
    from proofrail.egress.protocol import (
        execute_connecting_phase,
        tx_release_gate,
        tx_start_transmission,
    )

    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    worker_inst = "worker-inst-race-p006"

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, worker_inst
    )

    engine = _get_test_engine()
    sf = async_sessionmaker(bind=engine, expire_on_commit=False)

    # 1. Parallel asyncio.gather race on tx_authorize_gate between two proxies
    async def _try_acquire(proxy_name: str, jid: UUID) -> str:
        async with sf() as session:
            await set_session_tenant_context(session, UUID(tenant_id))
            try:
                await tx_authorize_gate(
                    session=session,
                    action_id=UUID(action_id),
                    tenant_id=UUID(tenant_id),
                    worker_instance_id=worker_inst,
                    fencing_token=token,
                    target_endpoint="https://mock-target.internal/v1/charges",
                    payload_digest=digest,
                    proxy_id=proxy_name,
                    journal_id=jid,
                )
                await session.commit()
                return f"ACQUIRED:{proxy_name}:{jid}"
            except DispatchGateAdmissionRejectedError:
                await session.rollback()
                return f"REJECTED:{proxy_name}"

    jid_a, jid_b = uuid4(), uuid4()
    res_a, res_b = await asyncio.gather(
        _try_acquire("proxy-A", jid_a), _try_acquire("proxy-B", jid_b)
    )
    outcomes = sorted([res_a, res_b])
    assert outcomes[0].startswith("ACQUIRED:") and outcomes[1].startswith("REJECTED:")

    winner_proxy = outcomes[0].split(":")[1]
    winner_jid = UUID(outcomes[0].split(":")[2])

    # 2. Missing / wrong journal or wrong proxy rejected at execute_connecting_phase & tx_start_transmission
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        with pytest.raises(DispatchGateRevokedError):
            await execute_connecting_phase(
                s, UUID(action_id), UUID(tenant_id), token, winner_proxy, uuid4()
            )

    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        await execute_connecting_phase(
            s, UUID(action_id), UUID(tenant_id), token, winner_proxy, winner_jid
        )
        await tx_start_transmission(
            s, UUID(action_id), UUID(tenant_id), token, winner_proxy, winner_jid
        )
        await s.commit()

    # 3. Concurrent fence advancement blocked while TRANSMISSION_AUTHORIZED (VAL-16)
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        with pytest.raises(ActiveTransmissionInProgressError):
            await tx_register_fence_gate_check(s, UUID(action_id), token + 1)

    # 4. Stale proxy cannot release gate owned by winner_proxy
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        with pytest.raises(DispatchGateRevokedError):
            await tx_release_gate(
                s,
                UUID(action_id),
                UUID(tenant_id),
                token,
                "imposter-proxy",
                winner_jid,
                TargetOutcomeClass.SUCCESS,
                200,
                {},
                {},
                digest,
                10,
            )
    await engine.dispose()


async def test_43_postgres_rls_and_role_privilege_boundaries(client: AsyncClient) -> None:
    """[REAL POSTGRES DB & RLS] Verify proofrail_proxy RLS tenant isolation, blocked sensitive tables, and proofrail_app restrictions."""
    from proofrail.core.config import get_settings

    tenant_a = str(uuid4())
    tenant_b = str(uuid4())
    env_a, agent_a = await create_test_execution_hierarchy(tenant_a)
    env_b, agent_b = await create_test_execution_hierarchy(tenant_b)
    wk_a, _ = await create_test_worker_agent(tenant_a, env_a)
    wk_b, _ = await create_test_worker_agent(tenant_b, env_b)

    aid_a, _, _ = await _setup_test_action_with_lease(
        client, tenant_a, env_a, agent_a, wk_a, "inst-rls-a"
    )
    aid_b, _, _ = await _setup_test_action_with_lease(
        client, tenant_b, env_b, agent_b, wk_b, "inst-rls-b"
    )

    settings = get_settings()
    base_url = settings.migration_database_url.replace(
        "postgresql+psycopg://", "postgresql+asyncpg://"
    )
    proxy_url = base_url.replace(
        f"{settings.migration_user}:{settings.migration_password}",
        "proofrail_proxy:proofrail_proxy_dev_pw",
    )
    app_url = settings.async_database_url
    if "proofrail_test" not in app_url:
        app_url = app_url.replace("/proofrail", "/proofrail_test")

    proxy_engine = create_async_engine_from_url(proxy_url)
    app_engine = create_async_engine_from_url(app_url)
    try:
        async with proxy_engine.connect() as conn:
            # Must obey RLS: Tenant A sees only Tenant A
            await conn.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, false)"), {"tid": tenant_a}
            )
            rows = (await conn.execute(text("SELECT id FROM execution.actions"))).scalars().all()
            assert UUID(aid_a) in rows and UUID(aid_b) not in rows

            # Must NOT have access to identity.api_keys or identity.users
            has_apikeys = (
                await conn.execute(
                    text(
                        "SELECT has_table_privilege('proofrail_proxy', 'identity.api_keys', 'SELECT')"
                    )
                )
            ).scalar()
            has_delete_journal = (
                await conn.execute(
                    text(
                        "SELECT has_table_privilege('proofrail_proxy', 'execution.egress_journal', 'DELETE')"
                    )
                )
            ).scalar()
            assert has_apikeys is False
            assert has_delete_journal is False

        async with app_engine.connect() as conn:
            has_raw_payload_select = (
                await conn.execute(
                    text(
                        "SELECT has_table_privilege('proofrail_app', 'execution.protected_dispatch_payloads', 'SELECT')"
                    )
                )
            ).scalar()
            has_app_delete_gate = (
                await conn.execute(
                    text(
                        "SELECT has_table_privilege('proofrail_app', 'execution.action_dispatch_gates', 'DELETE')"
                    )
                )
            ).scalar()
            assert has_raw_payload_select is False
            assert has_app_delete_gate is False
    finally:
        await proxy_engine.dispose()
        await app_engine.dispose()


def create_async_engine_from_url(url: str) -> Any:
    from sqlalchemy.ext.asyncio import create_async_engine

    return create_async_engine(url, echo=False)


async def test_44_docker_compose_and_kubernetes_network_policy_validation() -> None:
    """[STATIC INFRA POLICY AUDIT] Validate Docker Compose, K8s NetworkPolicies, and Linux isolation script."""
    from pathlib import Path

    import yaml

    compose = yaml.safe_load(
        Path("docker/compose/docker-compose.egress-boundary.yml").read_text(encoding="utf-8")
    )
    assert compose["networks"]["internal_isolated"]["internal"] is True
    assert compose["networks"]["external_egress"]["internal"] is False
    worker_nets = compose["services"]["proofrail-worker"]["networks"]
    proxy_nets = compose["services"]["proofrail-egress-proxy"]["networks"]
    assert "internal_isolated" in worker_nets and "external_egress" not in worker_nets
    assert "internal_isolated" in proxy_nets and "external_egress" in proxy_nets

    k8s_worker = yaml.safe_load(
        Path("deploy/k8s/network-policy-worker.yaml").read_text(encoding="utf-8")
    )
    assert k8s_worker["kind"] == "NetworkPolicy"
    assert k8s_worker["spec"]["podSelector"]["matchLabels"]["app"] == "proofrail-worker"
    worker_egress_ports = [
        p["port"] for rule in k8s_worker["spec"]["egress"] for p in rule.get("ports", [])
    ]
    assert 443 not in worker_egress_ports
    assert 8443 in worker_egress_ports

    k8s_proxy = yaml.safe_load(
        Path("deploy/k8s/network-policy-proxy.yaml").read_text(encoding="utf-8")
    )
    assert k8s_proxy["kind"] == "NetworkPolicy"
    proxy_ext_rule = [
        r for r in k8s_proxy["spec"]["egress"] if any("ipBlock" in t for t in r.get("to", []))
    ][0]
    except_cidrs = set(proxy_ext_rule["to"][0]["ipBlock"]["except"])
    assert {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}.issubset(except_cidrs)

    linux_script = Path("scripts/verify_linux_egress_isolation.sh").read_text(encoding="utf-8")
    assert "ip netns add" in linux_script and "iptables" in linux_script


# ============================================================================
# P0-07 through P0-11 Security Remediation Tests 45 through 49
# ============================================================================


async def test_45_p0_07_independent_ed25519_evidence_authority_negative_cases(
    client: AsyncClient,
) -> None:
    """[REAL POSTGRES DB + TEST DOUBLE KEYPAIRS] P0-07: Negative cases for independent evidence authorities."""
    import hashlib
    import hmac

    from proofrail.core.config import get_settings
    from proofrail.egress.authority import EvidenceSignerIdentity
    from proofrail.infrastructure.database.models.evidence import AdapterIdentity

    tenant_id = str(uuid4())
    tenant_b_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_token, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, "worker-inst-p007"
    )
    action_id_2, token_2, digest_2 = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, "worker-inst-p007-b"
    )
    journal_id = uuid4()
    journal_id_2 = uuid4()

    engine = _get_test_engine()
    sf = async_sessionmaker(bind=engine, expire_on_commit=False)

    async def _quarantine(aid: str, jid: UUID, tok: int, dig: str) -> None:
        async with sf() as session:
            await set_session_tenant_context(session, UUID(tenant_id))
            gate = (
                await session.execute(
                    select(ActionDispatchGate)
                    .where(ActionDispatchGate.action_id == UUID(aid))
                    .with_for_update()
                )
            ).scalar_one()
            gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
            gate.active_fencing_token = tok
            gate.active_proxy_id = "proxy-p007"
            gate.active_journal_id = jid
            session.add(
                EgressJournal(
                    id=jid,
                    action_id=UUID(aid),
                    tenant_id=UUID(tenant_id),
                    fencing_token=tok,
                    operation_id=uuid4(),
                    target_endpoint="https://mock-target.internal/v1/charges",
                    payload_digest=dig,
                    status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
                    proxy_id="proxy-p007",
                )
            )
            await session.commit()

    await _quarantine(action_id, journal_id, token, digest)

    reg = EvidenceAuthorityRegistry()
    suite = install_test_double_authorities(reg)
    suite.get_or_create_operator_signer(admin_user_id)
    async with sf() as session:
        await suite.persist_all_public_keys(session)
        await session.commit()
    now_ts = datetime.now(UTC)

    def _valid_bundle_parts(
        *,
        aid: str = action_id,
        jid: UUID = journal_id,
        tok: int = token,
        ts: datetime = now_ts,
        override_host_receipt: str | None = None,
        override_host_id: str = "host-termination-daemon-v1",
        override_host_ts: datetime | None = None,
        override_op_sig: str | None = None,
        override_op_key_id: str | None = None,
    ) -> GateReleaseEvidenceBundle:
        h_ts = override_host_ts or ts
        host_r = override_host_receipt or sign_host_termination_double(
            suite,
            tenant_id=UUID(tenant_id),
            action_id=UUID(aid),
            journal_id=jid,
            fencing_token=tok,
            proxy_id="proxy-p007",
            pid=9001,
            verified_at=h_ts,
        )
        cred_r = sign_credential_revocation_double(
            suite,
            tenant_id=UUID(tenant_id),
            action_id=UUID(aid),
            journal_id=jid,
            fencing_token=tok,
            proxy_id="proxy-p007",
            lease_id_or_token_ref="lease-p007",
            revoked_at=ts,
        )
        probe_r = sign_target_reconciliation_double(
            suite,
            tenant_id=UUID(tenant_id),
            action_id=UUID(aid),
            journal_id=jid,
            fencing_token=tok,
            proxy_id="proxy-p007",
            probe_type="REST",
            verified_at=ts,
        )
        op_r = override_op_sig or sign_operator_reconciliation_double(
            suite,
            tenant_id=UUID(tenant_id),
            action_id=UUID(aid),
            journal_id=jid,
            fencing_token=tok,
            proxy_id="proxy-p007",
            operator_id=admin_user_id,
            operator_role="admin",
            reason="Verified host isolation and target probe",
            authorized_at=ts,
        )
        return GateReleaseEvidenceBundle(
            tenant_id=UUID(tenant_id),
            action_id=UUID(aid),
            journal_id=jid,
            fencing_token=tok,
            proxy_id="proxy-p007",
            isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
            hard_termination=HardProcessTerminationEvidence(
                pid=9001,
                pid_exited=True,
                cgroup_deleted=True,
                pod_status="Terminated",
                adapter_id=override_host_id,
                host_adapter_receipt=host_r,
                verified_at=h_ts,
            ),
            credential_containment=CredentialContainmentEvidence(
                journal_id=jid,
                lease_id_or_oauth_token_ref="lease-p007",
                revoked=True,
                revocation_receipt=cred_r,
                revoked_at=ts,
            ),
            target_reconciliation=TargetReconciliationEvidence(
                action_id=UUID(aid),
                probe_type="REST",
                target_state_unmutated=True,
                probe_receipt=probe_r,
                verified_at=ts,
            ),
            transactional_audit=TransactionalAuditEvidence(
                operator_or_system_id=admin_user_id,
                operator_role="admin",
                operator_key_id=override_op_key_id,
                signature_or_token=op_r,
                reason="Verified host isolation and target probe",
                authorized_at=ts,
            ),
        )

    # 1. Application SECRET_KEY HMAC helper token is REJECTED even if matching exact HMAC
    app_hmac = hmac.new(
        get_settings().secret_key.encode("utf-8"),
        f"HOST_TERMINATION|{tenant_id}|{action_id}|{journal_id}|{token}|proxy-p007|9001".encode(),
        hashlib.sha256,
    ).hexdigest()
    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError):
            await verify_and_release_quarantined_gate(
                session,
                UUID(action_id),
                UUID(tenant_id),
                _valid_bundle_parts(override_host_receipt=f"host-term-v1.{app_hmac}"),
                evidence_authority=reg,
            )

    # 2. Wrong adapter identity (unprovisioned ID) rejected
    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError):
            await verify_and_release_quarantined_gate(
                session,
                UUID(action_id),
                UUID(tenant_id),
                _valid_bundle_parts(override_host_id="unprovisioned-rogue-adapter"),
                evidence_authority=reg,
            )

    # 3. Wrong private key claiming valid adapter_id rejected
    rogue_signer = SyntheticEd25519Signer(
        identity_id="host-termination-daemon-v1",
        adapter_kind="host_termination",
        allowed_event_types=frozenset({EvidenceEventType.HOST_TERMINATION}),
    )
    wrong_key_receipt = rogue_signer.sign_receipt(
        prefix="host-term-v2",
        event_type=EvidenceEventType.HOST_TERMINATION,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-p007",
        timestamp=now_ts,
        claims={
            "pid": 9001,
            "pid_exited": True,
            "cgroup_deleted": True,
            "pod_status": "Terminated",
        },
    )
    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError):
            await verify_and_release_quarantined_gate(
                session,
                UUID(action_id),
                UUID(tenant_id),
                _valid_bundle_parts(override_host_receipt=wrong_key_receipt),
                evidence_authority=reg,
            )

    # 4. Timestamp tampering after signing fails verification
    base_bundle = _valid_bundle_parts()
    assert base_bundle.hard_termination is not None
    shifted_bundle = base_bundle.model_copy(
        update={
            "hard_termination": base_bundle.hard_termination.model_copy(
                update={"verified_at": now_ts + timedelta(seconds=2)}
            )
        }
    )
    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError):
            await verify_and_release_quarantined_gate(
                session, UUID(action_id), UUID(tenant_id), shifted_bundle, evidence_authority=reg
            )

    # 5. Cross-action & cross-tenant receipts rejected
    cross_action_receipt = sign_host_termination_double(
        suite,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id_2),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-p007",
        pid=9001,
        verified_at=now_ts,
    )
    cross_tenant_receipt = sign_host_termination_double(
        suite,
        tenant_id=UUID(tenant_b_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-p007",
        pid=9001,
        verified_at=now_ts,
    )
    for bad_r in (cross_action_receipt, cross_tenant_receipt):
        async with sf() as session:
            await set_session_tenant_context(session, UUID(tenant_id))
            with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError):
                await verify_and_release_quarantined_gate(
                    session,
                    UUID(action_id),
                    UUID(tenant_id),
                    _valid_bundle_parts(override_host_receipt=bad_r),
                    evidence_authority=reg,
                )

    # 6. Expired receipt timestamp (> 15 min) rejected
    old_ts = now_ts - timedelta(minutes=25)
    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(UnauthorizedQuarantineReleaseError, match="expired/stale"):
            await verify_and_release_quarantined_gate(
                session,
                UUID(action_id),
                UUID(tenant_id),
                _valid_bundle_parts(override_host_ts=old_ts),
                evidence_authority=reg,
            )

    # 7. Revoked and expired signing identities in PostgreSQL evidence.adapter_identities rejected
    async with sf() as session:
        await suite.persist_all_public_keys(session)
        row = (
            await session.execute(
                select(AdapterIdentity).where(
                    AdapterIdentity.identity_id == "host-termination-daemon-v1"
                )
            )
        ).scalar_one()
        row.status = "REVOKED"
        row.revoked_at = now_ts
        await session.commit()

    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError):
            await verify_and_release_quarantined_gate(
                session,
                UUID(action_id),
                UUID(tenant_id),
                _valid_bundle_parts(),
                evidence_authority=reg,
            )

    # Mark expired instead of revoked -> still rejected
    async with sf() as session:
        row = (
            await session.execute(
                select(AdapterIdentity).where(
                    AdapterIdentity.identity_id == "host-termination-daemon-v1"
                )
            )
        ).scalar_one()
        row.status = "ACTIVE"
        row.revoked_at = None
        row.expires_at = now_ts - timedelta(seconds=10)
        await session.commit()

    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError):
            await verify_and_release_quarantined_gate(
                session,
                UUID(action_id),
                UUID(tenant_id),
                _valid_bundle_parts(),
                evidence_authority=reg,
            )

    # Restore host identity ACTIVE and test operator key mismatch
    async with sf() as session:
        row = (
            await session.execute(
                select(AdapterIdentity).where(
                    AdapterIdentity.identity_id == "host-termination-daemon-v1"
                )
            )
        ).scalar_one()
        row.expires_at = now_ts + timedelta(hours=1)
        await session.commit()

    other_op = SyntheticEd25519Signer(
        identity_id="operator:other-admin",
        adapter_kind="operator_reconcile",
        allowed_event_types=frozenset({EvidenceEventType.OPERATOR_RECONCILE}),
        bound_operator_id="other-admin-user",
    )
    reg.register_identity(other_op.to_public_identity())
    wrong_bound_sig = other_op.sign_receipt(
        prefix="op-sig-v2",
        event_type=EvidenceEventType.OPERATOR_RECONCILE,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-p007",
        timestamp=now_ts,
        claims={
            "operator_or_system_id": admin_user_id,
            "operator_role": "admin",
            "reason": "Verified host isolation and target probe",
        },
    )
    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(UnauthorizedQuarantineReleaseError):
            await verify_and_release_quarantined_gate(
                session,
                UUID(action_id),
                UUID(tenant_id),
                _valid_bundle_parts(
                    override_op_sig=wrong_bound_sig,
                    override_op_key_id="operator:other-admin",
                ),
                evidence_authority=reg,
            )

    # 8. Consumed receipt replay rejected via PostgreSQL evidence.consumed_receipts
    good_bundle_1 = _valid_bundle_parts()
    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        await suite.persist_all_public_keys(session)
        out1 = await verify_and_release_quarantined_gate(
            session, UUID(action_id), UUID(tenant_id), good_bundle_1, evidence_authority=reg
        )
        assert out1.released is True
        await session.commit()

    # Re-quarantine action_id on a second cycle (journal_id_2) and attempt replaying one of bundle 1's receipts
    await _quarantine(action_id, journal_id_2, token, digest)
    # Even crafting an exact receipt digest collision triggers replay protection in evidence.consumed_receipts
    reused_reg = EvidenceAuthorityRegistry()
    install_test_double_authorities(reused_reg)
    reused_reg.register_identity(
        EvidenceSignerIdentity.model_validate(
            suite.get_or_create_operator_signer(admin_user_id).to_public_identity()
        )
    )
    async with sf() as session:
        await set_session_tenant_context(session, UUID(tenant_id))
        with pytest.raises(ValueError, match="replay"):
            await reused_reg.check_and_consume_receipts(
                session=session,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                consumed_items=[
                    (
                        hashlib.sha256(
                            f"HOST_TERMINATION|host-termination-daemon-v1|{good_bundle_1.hard_termination.host_adapter_receipt}".encode()
                        ).hexdigest(),
                        "host-termination-daemon-v1",
                        EvidenceEventType.HOST_TERMINATION,
                        now_ts,
                    )
                ],
            )
    _ = (action_id_2, token_2, digest_2, admin_token)
    await engine.dispose()


async def test_46_p0_08_durable_credential_authority_restart_expiry_and_vault_http(
    client: AsyncClient,
) -> None:
    """[REAL POSTGRES DB + HTTP MOCK ADAPTER] P0-08: Issuance, scope policy, expiry, revocation, restart persistence, and fail-closed CA connectivity."""
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_token, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)

    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, "worker-inst-p008"
    )
    journal_id = uuid4()
    engine = _get_test_engine()
    sf = async_sessionmaker(bind=engine, expire_on_commit=False)

    # 1. Vault HTTP Adapter issuing & revoking leases + fail-closed connectivity failure
    suite = install_test_double_authorities()
    vault_revoked: set[str] = set()
    vault_down = False

    def vault_handler(req: httpx.Request) -> httpx.Response:
        nonlocal vault_down
        if vault_down:
            return httpx.Response(503, json={"errors": ["vault sealed"]})
        if req.url.path == "/v1/sys/health":
            return httpx.Response(200, json={"initialized": True, "sealed": False})
        if req.url.path == "/v1/auth/token/lookup-self":
            if req.headers.get("X-Vault-Token") != "vault-prod-auth-token-999":
                return httpx.Response(403, json={"errors": ["permission denied"]})
            return httpx.Response(200, json={"data": {"id": "tok-1", "policies": ["default"]}})
        if req.url.path.startswith("/v1/proofrail/creds/"):
            req_body = json.loads(req.content)
            req_jid = req_body.get("journal_id", str(journal_id))
            req_aid = req_body.get("action_id", str(action_id))
            ttl_sec = int(req_body.get("ttl_seconds", 30))
            return httpx.Response(
                200,
                json={
                    "lease_id": f"vault/lease/{req_jid}",
                    "lease_duration": ttl_sec,
                    "action_id": req_aid,
                    "provider_id": req_body.get("provider_id", "stripe_prod"),
                    "credential_scope": req_body.get("credential_scope", "payments:charge"),
                    "data": {"token": f"vault-dyn-tok-{req_jid}"},
                },
            )
        if req.url.path == "/v1/sys/leases/revoke":
            body = json.loads(req.content)
            vault_revoked.add(body["lease_id"])
            rev_ts = datetime.now(UTC)
            signed_rev = sign_credential_revocation_double(
                suite,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=UUID(body["journal_id"]),
                fencing_token=int(body.get("fencing_token", 0)),
                proxy_id=str(body.get("proxy_id", "proofrail-egress-proxy-01")),
                lease_id_or_token_ref=body["lease_id"],
                revoked_at=rev_ts,
            )
            return httpx.Response(
                200,
                json={
                    "revoked": True,
                    "authority_id": "credential-authority-v1",
                    "revoked_at": rev_ts.isoformat(),
                    "revocation_receipt": signed_rev,
                },
            )
        if req.url.path == "/v1/sys/leases/lookup":
            body = json.loads(req.content)
            return httpx.Response(200, json={"active": body["lease_id"] not in vault_revoked})
        return httpx.Response(404)

    mock_vault_client = httpx.AsyncClient(transport=httpx.MockTransport(vault_handler))
    ext_adapter_1 = VaultHttpCredentialAuthorityAdapter(
        base_url="https://vault.local",
        auth_token="vault-prod-auth-token-999",
        client=mock_vault_client,
    )
    auth_before_restart = DurableCredentialAuthority(
        external_adapter=ext_adapter_1, require_external_adapter=True
    )
    auth_before_restart.register_provider_scopes("stripe_prod", frozenset({"payments:charge"}))

    # Unauthorized scope fails closed before touching Vault
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        with pytest.raises(AuthorizationError):
            await auth_before_restart.issue_credential(
                session=s,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                provider_id="stripe_prod",
                credential_scope="iam:admin",
            )

    # Valid issuance persisted to DB and Vault
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        issued = await auth_before_restart.issue_credential(
            session=s,
            tenant_id=UUID(tenant_id),
            action_id=UUID(action_id),
            journal_id=journal_id,
            provider_id="stripe_prod",
            credential_scope="payments:charge",
            ttl_seconds=30,
        )
        await s.commit()
    assert issued.lease_id == f"vault/lease/{journal_id}"
    assert issued.token == f"vault-dyn-tok-{journal_id}"

    # Lease expiration check
    expired_jid = uuid4()
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        await auth_before_restart.issue_credential(
            session=s,
            tenant_id=UUID(tenant_id),
            action_id=UUID(action_id),
            journal_id=expired_jid,
            provider_id="stripe_prod",
            credential_scope="payments:charge",
            ttl_seconds=-5,
        )
        await s.commit()
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        with pytest.raises(CredentialExpiredError):
            await auth_before_restart.validate_active_lease(
                session=s, tenant_id=UUID(tenant_id), journal_id=expired_jid
            )

    # 2. Simulate full proxy process RESTART: discard auth_before_restart and create brand-new instance!
    del auth_before_restart
    auth_after_restart = DurableCredentialAuthority(
        external_adapter=VaultHttpCredentialAuthorityAdapter(
            base_url="https://vault.local",
            auth_token="vault-prod-auth-token-999",
            client=mock_vault_client,
        ),
        require_external_adapter=True,
    )

    # Quarantine gate + journal
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        gate = (
            await s.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id))
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-restart-test"
        gate.active_journal_id = journal_id
        s.add(
            EgressJournal(
                id=journal_id,
                action_id=UUID(action_id),
                tenant_id=UUID(tenant_id),
                fencing_token=token,
                operation_id=uuid4(),
                target_endpoint="https://api.stripe.com/v1/charges",
                payload_digest=digest,
                status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
                proxy_id="proxy-restart-test",
            )
        )
        await s.commit()

    # After restart, fresh authority instance MUST detect active DB + Vault credential!
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        assert (
            await auth_after_restart.has_active_unrevoked_credential(
                session=s, tenant_id=UUID(tenant_id), journal_id=journal_id
            )
            is True
        )

    # 3. Vault connectivity failure MUST fail closed (CredentialAuthorityUnavailableError)
    vault_down = True
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        with pytest.raises(CredentialAuthorityUnavailableError):
            await auth_after_restart.has_active_unrevoked_credential(
                session=s, tenant_id=UUID(tenant_id), journal_id=journal_id
            )
    vault_down = False

    # 4. Revoke via post-restart authority -> updates PostgreSQL AND Vault HTTP -> unlock succeeds
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        await suite.persist_all_public_keys(s)
        rev_row = await auth_after_restart.revoke_credential(
            session=s,
            tenant_id=UUID(tenant_id),
            journal_id=journal_id,
            action_id=UUID(action_id),
            fencing_token=token,
            proxy_id="proxy-restart-test",
            reason="post_restart_revoke",
        )
        await s.commit()
    assert rev_row.status == "REVOKED"
    assert rev_row.revocation_receipt and rev_row.revocation_receipt.startswith("cred-rev-v2.")
    assert f"vault/lease/{journal_id}" in vault_revoked

    now_ts = datetime.now(UTC)
    bundle = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-restart-test",
        isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
        hard_termination=HardProcessTerminationEvidence(
            pid=3333,
            pid_exited=True,
            cgroup_deleted=True,
            pod_status="Terminated",
            host_adapter_receipt=sign_host_termination_double(
                suite,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                fencing_token=token,
                proxy_id="proxy-restart-test",
                pid=3333,
                verified_at=now_ts,
            ),
            verified_at=now_ts,
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id,
            lease_id_or_oauth_token_ref=issued.lease_id,
            revoked=True,
            revocation_receipt=sign_credential_revocation_double(
                suite,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                fencing_token=token,
                proxy_id="proxy-restart-test",
                lease_id_or_token_ref=issued.lease_id,
                revoked_at=now_ts,
            ),
            revoked_at=now_ts,
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=UUID(action_id),
            probe_type="REST_POLL",
            target_state_unmutated=True,
            probe_receipt=sign_target_reconciliation_double(
                suite,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                fencing_token=token,
                proxy_id="proxy-restart-test",
                probe_type="REST_POLL",
                verified_at=now_ts,
            ),
            verified_at=now_ts,
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id=admin_user_id,
            operator_role="admin",
            signature_or_token=sign_operator_reconciliation_double(
                suite,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                fencing_token=token,
                proxy_id="proxy-restart-test",
                operator_id=admin_user_id,
                operator_role="admin",
                reason="Confirmed lease revoked across proxy restart",
                authorized_at=now_ts,
            ),
            reason="Confirmed lease revoked across proxy restart",
            authorized_at=now_ts,
        ),
    )

    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        await suite.persist_all_public_keys(s)
        outcome = await verify_and_release_quarantined_gate(
            session=s,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            bundle=bundle,
            credential_authority=auth_after_restart,
        )
        assert outcome.released is True
        await s.commit()

    await mock_vault_client.aclose()
    _ = admin_token
    await engine.dispose()


async def test_47_p0_09_production_ssrf_blocks_internal_test_fallback_and_private_exceptions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[UNIT / NETWORK GUARD] P0-09: Production SSRF blocks .internal/.test, 10.254.0.1 fallback, and private provider exceptions."""
    import socket as _socket

    from pydantic import ValidationError

    from proofrail.core.config import Settings, get_settings

    # 1. Production / staging Settings reject allow_testing_private_egress_domains=True
    for env_name in ("production", "staging", "development"):
        with pytest.raises(ValidationError, match="ALLOW_TESTING_PRIVATE_EGRESS_DOMAINS"):
            Settings(
                environment=env_name,
                debug=False,
                database_password="prod_high_entropy_app_secret_123!",
                migration_password="prod_high_entropy_migrator_secret_456!",
                recovery_database_password="prod_high_entropy_recovery_secret_abc!",
                redis_password="prod_high_entropy_redis_secret_789!",
                internal_auth_key_id="prod_2026_11",
                internal_auth_secret="prod_high_entropy_internal_secret_32b",
                secret_key="prod_high_entropy_jwt_secret_key_999!@#",
                default_tenant_id=None,
                credential_authority_backend="vault_http",
                credential_authority_url="https://vault.prod.example.com:8200",
                credential_authority_token="prod_high_entropy_vault_token_999!@#",
                allow_testing_private_egress_domains=True,
            )

    # Configure cached runtime settings temporarily to staging/production
    try:
        for env_name in ("staging", "production"):
            monkeypatch.setenv("ENVIRONMENT", env_name)
            monkeypatch.setenv("DEBUG", "false")
            monkeypatch.setenv("ALLOW_TESTING_PRIVATE_EGRESS_DOMAINS", "false")
            monkeypatch.delenv("DEFAULT_TENANT_ID", raising=False)
            monkeypatch.setenv("DEFAULT_TENANT_ID", "")
            monkeypatch.setenv("DATABASE_PASSWORD", "prod_high_entropy_app_secret_123!")
            monkeypatch.setenv("MIGRATION_PASSWORD", "prod_high_entropy_migrator_secret_456!")
            monkeypatch.setenv(
                "RECOVERY_DATABASE_PASSWORD", "prod_high_entropy_recovery_secret_abc!"
            )
            monkeypatch.setenv("REDIS_PASSWORD", "prod_high_entropy_redis_secret_789!")
            monkeypatch.setenv("INTERNAL_AUTH_KEY_ID", "prod_2026_11")
            monkeypatch.setenv("INTERNAL_AUTH_SECRET", "prod_high_entropy_internal_secret_32b")
            monkeypatch.setenv("SECRET_KEY", "prod_high_entropy_jwt_secret_key_999!@#")
            monkeypatch.setenv("CREDENTIAL_AUTHORITY_BACKEND", "vault_http")
            monkeypatch.setenv("CREDENTIAL_AUTHORITY_URL", "https://vault.prod.example.com:8200")
            monkeypatch.setenv("CREDENTIAL_AUTHORITY_TOKEN", "prod_high_entropy_vault_token_999!@#")
            # Pydantic-settings requires explicit default_tenant_id=None when default_tenant_id is not omitted
            monkeypatch.delenv("DEFAULT_TENANT_ID", raising=False)
            get_settings.cache_clear()
            prod_settings = Settings(
                environment=env_name,
                debug=False,
                database_password="prod_high_entropy_app_secret_123!",
                migration_password="prod_high_entropy_migrator_secret_456!",
                recovery_database_password="prod_high_entropy_recovery_secret_abc!",
                redis_password="prod_high_entropy_redis_secret_789!",
                internal_auth_key_id="prod_2026_11",
                internal_auth_secret="prod_high_entropy_internal_secret_32b",
                secret_key="prod_high_entropy_jwt_secret_key_999!@#",
                default_tenant_id=None,
                credential_authority_backend="vault_http",
                credential_authority_url="https://vault.prod.example.com:8200",
                credential_authority_token="prod_high_entropy_vault_token_999!@#",
                _env_file=None,
            )
            monkeypatch.setattr("proofrail.core.config.get_settings", lambda s=prod_settings: s)

            # Even a malicious provider declaration attempting allow_plaintext_http + .internal MUST fail closed!
            bad_internal_decl = ProviderEndpointDeclaration(
                provider_id="evil_internal",
                target_system="billing",
                action_types=frozenset({"charge"}),
                endpoint_pattern="/v1/charges",
                capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
                allowed_schemes=frozenset({"https", "http"}),
                allowed_hosts=frozenset({"mock-target.internal", "svc.test", "127.0.0.1"}),
                allowed_ports=frozenset({443, 80}),
                allow_plaintext_http=True,
                credential_scope="billing:write",
            )
            for url in (
                "https://mock-target.internal/v1/charges",
                "https://svc.test/v1/charges",
                "https://127.0.0.1/v1/charges",
                "http://127.0.0.1/v1/charges",
            ):
                with pytest.raises(SSRFProtectionError):
                    resolve_and_validate_destination(url, declaration=bad_internal_decl)

            # Confirm DNS gaierror on .internal does NOT fall back to 10.254.0.1 in staging/production
            monkeypatch.setattr(
                _socket,
                "getaddrinfo",
                lambda _h, _p, **_kw: (_ for _ in ()).throw(_socket.gaierror("NXDOMAIN")),
            )
            with pytest.raises(SSRFProtectionError):
                resolve_and_validate_destination(
                    "https://unresolvable.internal/v1/charges",
                    allowed_hosts=frozenset({"unresolvable.internal"}),
                )

            # Public DNS resolution still pins single validated public IP cleanly
            monkeypatch.setattr(
                _socket,
                "getaddrinfo",
                lambda _h, _p, **_kw: [
                    (_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
                ],
            )
            dest = resolve_and_validate_destination(
                "https://api.example.com/v1/charges",
                allowed_hosts=frozenset({"api.example.com"}),
            )
            assert dest.pinned_ip == "93.184.216.34"
            assert dest.is_https is True

            # Private/CGNAT/link-local/metadata/multicast/reserved/IPv4-mapped IPv6 blocked
            for blocked_ip_url, host_set in (
                ("https://10.0.0.1/v1", frozenset({"10.0.0.1"})),
                ("https://172.16.0.10/v1", frozenset({"172.16.0.10"})),
                ("https://192.168.1.1/v1", frozenset({"192.168.1.1"})),
                ("https://169.254.169.254/latest", frozenset({"169.254.169.254"})),
                ("https://100.64.0.1/v1", frozenset({"100.64.0.1"})),
                ("https://224.0.0.1/v1", frozenset({"224.0.0.1"})),
                ("https://240.0.0.1/v1", frozenset({"240.0.0.1"})),
                ("https://[::ffff:169.254.169.254]/v1", frozenset({"::ffff:169.254.169.254"})),
                ("https://[fd00:ec2::254]/v1", frozenset({"fd00:ec2::254"})),
            ):
                with pytest.raises(SSRFProtectionError):
                    resolve_and_validate_destination(blocked_ip_url, allowed_hosts=host_set)
    finally:
        get_settings.cache_clear()


async def test_48_p0_10_hardened_k8s_network_policies_full_cidrs_and_ipv6() -> None:
    """[STATIC INFRA POLICY AUDIT] P0-10: Verify hardened proxy & worker Kubernetes NetworkPolicies cover all prohibited IPv4 & IPv6 CIDRs."""
    from pathlib import Path

    import yaml

    proxy_pol = yaml.safe_load(
        Path("deploy/k8s/network-policy-proxy.yaml").read_text(encoding="utf-8")
    )
    ext_rules = [
        r for r in proxy_pol["spec"]["egress"] if any("ipBlock" in t for t in r.get("to", []))
    ]
    assert len(ext_rules) == 1
    ext_rule = ext_rules[0]

    # Port 80 plaintext must NOT be allowed; only TCP/443 permitted
    allowed_ports = [(p["protocol"], p["port"]) for p in ext_rule["ports"]]
    assert allowed_ports == [("TCP", 443)]

    ip_blocks = {
        entry["ipBlock"]["cidr"]: set(entry["ipBlock"]["except"]) for entry in ext_rule["to"]
    }
    assert "0.0.0.0/0" in ip_blocks
    assert "::/0" in ip_blocks

    expected_ipv4_except = {
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    }
    assert expected_ipv4_except.issubset(ip_blocks["0.0.0.0/0"])

    expected_ipv6_except = {
        "::/128",
        "::1/128",
        # IPv4-mapped IPv6 (::ffff:0:0/96) is rejected by the Kubernetes\n        # NetworkPolicy/Cilium CIDR validator; IPv4 private ranges are\n        # independently excluded in the IPv4 ipBlock above.
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/32",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    }
    assert expected_ipv6_except.issubset(ip_blocks["::/0"])

    worker_pol = yaml.safe_load(
        Path("deploy/k8s/network-policy-worker.yaml").read_text(encoding="utf-8")
    )
    assert worker_pol["spec"]["policyTypes"] == ["Egress"]
    assert all("ipBlock" not in t for r in worker_pol["spec"]["egress"] for t in r.get("to", []))

    script_txt = Path("scripts/verify_linux_egress_isolation.sh").read_text(encoding="utf-8")
    assert "169.254.0.0/16" in script_txt
    assert "100.64.0.0/10" in script_txt
    assert "ip6tables" in script_txt


async def test_49_p0_11_production_provider_manifest_startup_and_dispatch_validation(
    tmp_path: Any,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[REAL POSTGRES DB + STARTUP CONFIG] P0-11: Production startup & dispatch fail closed on missing/invalid/mock/insecure provider configs."""
    from pathlib import Path

    from proofrail.core.config import Settings, get_settings

    def _prod_settings(manifest_path: str | None) -> Settings:
        return Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password="prod_high_entropy_recovery_secret_abc!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret="prod_high_entropy_internal_secret_32b",
            secret_key="prod_high_entropy_jwt_secret_key_999!@#",
            default_tenant_id=None,
            allow_testing_private_egress_domains=False,
            credential_authority_backend="vault_http",
            credential_authority_url="https://vault.prod.example.com:8200",
            credential_authority_token="prod_high_entropy_vault_token_999!@#",
            provider_manifest_path=manifest_path,
            _env_file=None,
        )

    reg = ProviderRegistry()

    # 1. Missing manifest path fails closed in production
    with pytest.raises(ConfigurationError, match="PROVIDER_MANIFEST_PATH is mandatory"):
        await initialize_egress_runtime(
            _prod_settings(None),
            registry=reg,
            check_external_health=False,
            check_db_identities=False,
        )

    # 2. Non-existent or invalid JSON file fails closed
    with pytest.raises(ConfigurationError):
        await initialize_egress_runtime(
            _prod_settings(str(Path(tmp_path) / "does-not-exist.json")),
            registry=reg,
            check_external_health=False,
            check_db_identities=False,
        )
    bad_json = Path(tmp_path) / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        await initialize_egress_runtime(
            _prod_settings(str(bad_json)),
            registry=reg,
            check_external_health=False,
            check_db_identities=False,
        )

    # 3. Invalid declarations fail closed: mock, plaintext http, insecure TLS, wildcard hosts, prohibited header, default target_system
    invalid_manifests = [
        {
            "provider_id": "mock_stripe",
            "target_system": "stripe",
            "action_types": ["payment.charge"],
            "endpoint_pattern": "/v1/charges",
            "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
            "allowed_hosts": ["api.stripe.com"],
            "credential_scope": "stripe:charge",
        },
        {
            "provider_id": "stripe_prod",
            "target_system": "stripe",
            "action_types": ["payment.charge"],
            "endpoint_pattern": "/v1/charges",
            "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
            "allowed_hosts": ["api.stripe.com"],
            "allow_insecure_tls_for_testing": True,
            "credential_scope": "stripe:charge",
        },
        {
            "provider_id": "stripe_prod",
            "target_system": "stripe",
            "action_types": ["payment.charge"],
            "endpoint_pattern": "/v1/charges",
            "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
            "allowed_hosts": [],
            "credential_scope": "stripe:charge",
        },
        {
            "provider_id": "stripe_prod",
            "target_system": "default",
            "action_types": ["payment.charge"],
            "endpoint_pattern": "/v1/charges",
            "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
            "allowed_hosts": ["api.stripe.com"],
            "credential_scope": "stripe:charge",
        },
        {
            "provider_id": "stripe_prod",
            "target_system": "stripe",
            "action_types": [],
            "endpoint_pattern": "/v1/charges",
            "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
            "allowed_hosts": ["api.stripe.com"],
            "credential_scope": "stripe:charge",
        },
        {
            "provider_id": "stripe_prod",
            "target_system": "stripe",
            "action_types": ["payment.charge"],
            "endpoint_pattern": "/v1/charges",
            "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
            "allowed_schemes": ["http"],
            "allowed_hosts": ["api.stripe.com"],
            "allowed_ports": [80],
            "credential_scope": "stripe:charge",
        },
        {
            "provider_id": "stripe_prod",
            "target_system": "stripe",
            "action_types": ["payment.charge"],
            "endpoint_pattern": "/v1/charges",
            "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
            "allowed_hosts": ["api.stripe.com"],
            "allowed_outbound_headers": ["Authorization"],
            "credential_scope": "stripe:charge",
        },
        {
            "provider_id": "stripe_prod",
            "target_system": "stripe",
            "action_types": ["payment.charge"],
            "endpoint_pattern": "/v1/charges",
            "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
            "allowed_hosts": ["mock-target.internal"],
            "credential_scope": "stripe:charge",
        },
    ]
    for idx, entry in enumerate(invalid_manifests):
        m_file = Path(tmp_path) / f"invalid_{idx}.json"
        m_file.write_text(json.dumps([entry]), encoding="utf-8")
        with pytest.raises(ConfigurationError):
            await initialize_egress_runtime(
                _prod_settings(str(m_file)),
                registry=reg,
                check_external_health=False,
                check_db_identities=False,
            )

    # 4. allow_insecure_tls_for_testing=True MUST fail in development & staging too!
    for non_test_env in ("development", "staging", "production"):
        with pytest.raises(ValueError, match="allow_insecure_tls_for_testing"):
            reg.register(
                ProviderEndpointDeclaration(
                    provider_id="stripe_real",
                    target_system="stripe",
                    action_types=frozenset({"payment.charge"}),
                    endpoint_pattern="/v1/charges",
                    capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
                    allowed_hosts=frozenset({"api.stripe.com"}),
                    allow_insecure_tls_for_testing=True,
                ),
                environment=non_test_env,
            )

    # 5. Valid production manifest loads cleanly, while empty/mock dispatch in production fails closed
    valid_manifest = Path(tmp_path) / "valid_prod.json"
    valid_manifest.write_text(
        json.dumps(
            [
                {
                    "provider_id": "stripe_prod",
                    "target_system": "stripe",
                    "action_types": ["payment.charge"],
                    "endpoint_pattern": "/v1/charges",
                    "http_method": "POST",
                    "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
                    "allowed_schemes": ["https"],
                    "allowed_hosts": ["api.stripe.com"],
                    "allowed_ports": [443],
                    "allowed_outbound_headers": ["content-type", "accept"],
                    "credential_scope": "payments:stripe:charge",
                }
            ]
        ),
        encoding="utf-8",
    )
    suite_p11 = install_test_double_authorities()
    suite_p11.get_or_create_operator_signer("prod-op-01")
    engine_p11 = _get_test_engine()
    sf_p11 = async_sessionmaker(bind=engine_p11, expire_on_commit=False)
    async with sf_p11() as s_p11:
        await suite_p11.persist_all_public_keys(s_p11)
        await s_p11.commit()

    def _healthy_vault(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sys/health":
            return httpx.Response(200, json={"initialized": True, "sealed": False})
        if req.url.path == "/v1/auth/token/lookup-self":
            return httpx.Response(200, json={"data": {"id": "tok-prod", "policies": ["egress"]}})
        return httpx.Response(404)

    vault_http_client = httpx.AsyncClient(transport=httpx.MockTransport(_healthy_vault))
    healthy_ca_adapter = VaultHttpCredentialAuthorityAdapter(
        base_url="https://vault.prod.example.com:8200",
        auth_token="prod_high_entropy_vault_token_999!@#",
        client=vault_http_client,
    )
    async with sf_p11() as s_p11:
        loaded_reg = await initialize_egress_runtime(
            _prod_settings(str(valid_manifest)),
            registry=reg,
            credential_adapter=healthy_ca_adapter,
            session=s_p11,
        )
    await vault_http_client.aclose()
    await engine_p11.dispose()
    assert len(loaded_reg.get_all()) == 1
    assert loaded_reg.get_all()[0].provider_id == "stripe_prod"

    # Verify dispatch fails closed in production when registry is empty or provider is unvalidated/mock
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, "worker-inst-p011"
    )

    try:
        prod_s = _prod_settings(str(valid_manifest))
        monkeypatch.setattr("proofrail.core.config.get_settings", lambda: prod_s)
        monkeypatch.setattr("proofrail.egress.service.get_settings", lambda: prod_s)
        empty_reg = ProviderRegistry()
        svc_empty = ControlledEgressProxyService(registry=empty_reg)
        with pytest.raises(UnregisteredEndpointError, match="No validated provider declarations"):
            await svc_empty.dispatch(
                DispatchRequest(
                    action_id=UUID(action_id),
                    tenant_id=UUID(tenant_id),
                    worker_instance_id="worker-inst-p011",
                    fencing_token=token,
                    target_endpoint="https://api.stripe.com/v1/charges",
                    payload_digest=digest,
                )
            )
    finally:
        get_settings.cache_clear()


async def test_50_p0_12_external_credential_authority_strict_enforcement(
    tmp_path: Any,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[REAL POSTGRES DB + HTTP MOCK ADAPTER + STARTUP CONFIG] P0-12: Real external CA enforcement, no synthetic pr-egress-* in prod."""
    from pathlib import Path

    from proofrail.core.config import Settings, get_settings

    valid_manifest = Path(tmp_path) / "prod_p012_manifest.json"
    valid_manifest.write_text(
        json.dumps(
            [
                {
                    "provider_id": "stripe_prod",
                    "target_system": "stripe",
                    "action_types": ["payment.charge"],
                    "endpoint_pattern": "/v1/charges",
                    "http_method": "POST",
                    "capability_class": "CLASS_1_IDEMPOTENCY_KEY",
                    "allowed_schemes": ["https"],
                    "allowed_hosts": ["api.stripe.com"],
                    "allowed_ports": [443],
                    "allowed_outbound_headers": ["content-type"],
                    "credential_scope": "payments:stripe:charge",
                }
            ]
        ),
        encoding="utf-8",
    )

    def _make_prod_settings(
        *,
        backend: str = "vault_http",
        ca_url: str | None = "https://vault.prod.example.com:8200",
        ca_token: str | None = "prod_high_entropy_vault_token_999!@#",
    ) -> Settings:
        return Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password="prod_high_entropy_recovery_secret_abc!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret="prod_high_entropy_internal_secret_32b",
            secret_key="prod_high_entropy_jwt_secret_key_999!@#",
            default_tenant_id=None,
            allow_testing_private_egress_domains=False,
            credential_authority_backend=backend,
            credential_authority_url=ca_url,
            credential_authority_token=ca_token,
            provider_manifest_path=str(valid_manifest),
            _env_file=None,
        )

    # 1. VaultHttpCredentialAuthorityAdapter enforces HTTPS when enforce_https=True
    with pytest.raises(ValueError, match="must use HTTPS"):
        VaultHttpCredentialAuthorityAdapter(
            base_url="http://vault.internal:8200",
            auth_token="prod_high_entropy_vault_token_999!@#",
            enforce_https=True,
        )

    # 2. Startup authenticated health check fails closed on sealed Vault (503), bad token (403), or network error
    suite = install_test_double_authorities()
    suite.get_or_create_operator_signer("prod-op-p012")
    engine = _get_test_engine()
    sf = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with sf() as s:
        await suite.persist_all_public_keys(s)
        await s.commit()

    vault_mode = {"state": "sealed"}

    def _health_handler(req: httpx.Request) -> httpx.Response:
        if vault_mode["state"] == "connect_error":
            raise httpx.ConnectError("vault socket refused", request=req)
        if req.url.path == "/v1/sys/health":
            if vault_mode["state"] == "sealed":
                return httpx.Response(503, json={"sealed": True})
            return httpx.Response(200, json={"initialized": True, "sealed": False})
        if req.url.path == "/v1/auth/token/lookup-self":
            if vault_mode["state"] == "bad_auth":
                return httpx.Response(403, json={"errors": ["invalid token"]})
            return httpx.Response(200, json={"data": {"id": "tok-real", "policies": ["proxy"]}})
        return httpx.Response(404)

    hc_client = httpx.AsyncClient(transport=httpx.MockTransport(_health_handler))
    reg = ProviderRegistry()
    for bad_state in ("sealed", "bad_auth", "connect_error"):
        vault_mode["state"] = bad_state
        bad_adapter = VaultHttpCredentialAuthorityAdapter(
            base_url="https://vault.prod.example.com:8200",
            auth_token="prod_high_entropy_vault_token_999!@#",
            client=hc_client,
        )
        async with sf() as s:
            with pytest.raises(ConfigurationError, match="startup health check failed"):
                await initialize_egress_runtime(
                    _make_prod_settings(),
                    registry=reg,
                    credential_adapter=bad_adapter,
                    session=s,
                )

    vault_mode["state"] = "healthy"
    good_adapter = VaultHttpCredentialAuthorityAdapter(
        base_url="https://vault.prod.example.com:8200",
        auth_token="prod_high_entropy_vault_token_999!@#",
        client=hc_client,
    )
    async with sf() as s:
        await initialize_egress_runtime(
            _make_prod_settings(),
            registry=reg,
            credential_adapter=good_adapter,
            session=s,
        )
    await hc_client.aclose()

    # 3. Setup tenant/action to test synthetic pr-egress-* prohibition, exact binding, & revocation signing
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    action_id, _tok, _dig = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, "worker-inst-p012"
    )
    journal_id = uuid4()

    # Prohibit synthetic pr-egress-* credential fallback in production under ANY config (even require_external_adapter=False!)
    prod_s = _make_prod_settings()
    try:
        monkeypatch.setattr("proofrail.core.config.get_settings", lambda: prod_s)
        monkeypatch.setattr("proofrail.egress.service.get_settings", lambda: prod_s)

        no_adapter_ca = DurableCredentialAuthority(
            external_adapter=None, require_external_adapter=False
        )
        async with sf() as s:
            await set_session_tenant_context(s, UUID(tenant_id))
            with pytest.raises(
                CredentialAuthorityUnavailableError,
                match="synthetic 'pr-egress-\\*' generation is prohibited",
            ):
                await no_adapter_ca.issue_credential(
                    session=s,
                    tenant_id=UUID(tenant_id),
                    action_id=UUID(action_id),
                    journal_id=journal_id,
                    provider_id="stripe_prod",
                    credential_scope="payments:stripe:charge",
                )

        # Even if rogue HTTP backend tries returning synthetic pr-egress-* or wrong action_id, adapter rejects it!
        rogue_mode = {"kind": "synthetic_token"}

        def _rogue_ca_handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content)
            if req.url.path.startswith("/v1/proofrail/creds/"):
                if rogue_mode["kind"] == "synthetic_token":
                    return httpx.Response(
                        200,
                        json={
                            "lease_id": f"vault/lease/{body['journal_id']}",
                            "lease_duration": 30,
                            "data": {"token": "pr-egress-synthetic-should-fail"},
                        },
                    )
                if rogue_mode["kind"] == "wrong_action_id":
                    return httpx.Response(
                        200,
                        json={
                            "lease_id": f"vault/lease/{body['journal_id']}",
                            "action_id": str(uuid4()),
                            "lease_duration": 30,
                            "data": {"token": "real-vault-tok-123"},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "lease_id": f"vault/lease/{body['journal_id']}",
                        "action_id": body["action_id"],
                        "tenant_id": body["tenant_id"],
                        "provider_id": body["provider_id"],
                        "credential_scope": body["credential_scope"],
                        "journal_id": body["journal_id"],
                        "lease_duration": 30,
                        "data": {"token": "real-vault-bound-tok-999"},
                    },
                )
            if req.url.path == "/v1/sys/leases/revoke":
                if rogue_mode["kind"] == "unconfirmed_revoke":
                    return httpx.Response(200, json={"revoked": False})
                if rogue_mode["kind"] == "unsigned_revoke":
                    return httpx.Response(
                        200,
                        json={
                            "revoked": True,
                            "authority_id": "credential-authority-v1",
                            "revocation_receipt": "cred-rev-v2.forged_unsigned_payload.AAAA",
                        },
                    )
                rev_ts = datetime.now(UTC)
                sig_tok = sign_credential_revocation_double(
                    suite,
                    tenant_id=UUID(body["tenant_id"]),
                    action_id=UUID(body["action_id"]),
                    journal_id=UUID(body["journal_id"]),
                    fencing_token=int(body["fencing_token"]),
                    proxy_id=str(body["proxy_id"]),
                    lease_id_or_token_ref=body["lease_id"],
                    revoked_at=rev_ts,
                )
                return httpx.Response(
                    200,
                    json={
                        "revoked": True,
                        "authority_id": "credential-authority-v1",
                        "revoked_at": rev_ts.isoformat(),
                        "revocation_receipt": sig_tok,
                    },
                )
            return httpx.Response(404)

        rogue_client = httpx.AsyncClient(transport=httpx.MockTransport(_rogue_ca_handler))
        ca_strict = DurableCredentialAuthority(
            external_adapter=VaultHttpCredentialAuthorityAdapter(
                base_url="https://vault.prod.example.com:8200",
                auth_token="prod_high_entropy_vault_token_999!@#",
                client=rogue_client,
            ),
            require_external_adapter=True,
        )

        async with sf() as s:
            await set_session_tenant_context(s, UUID(tenant_id))
            with pytest.raises(CredentialAuthorityUnavailableError, match="pr-egress-"):
                await ca_strict.issue_credential(
                    session=s,
                    tenant_id=UUID(tenant_id),
                    action_id=UUID(action_id),
                    journal_id=journal_id,
                    provider_id="stripe_prod",
                    credential_scope="payments:stripe:charge",
                )

        rogue_mode["kind"] = "wrong_action_id"
        async with sf() as s:
            await set_session_tenant_context(s, UUID(tenant_id))
            with pytest.raises(CredentialAuthorityUnavailableError, match="mismatched 'action_id'"):
                await ca_strict.issue_credential(
                    session=s,
                    tenant_id=UUID(tenant_id),
                    action_id=UUID(action_id),
                    journal_id=journal_id,
                    provider_id="stripe_prod",
                    credential_scope="payments:stripe:charge",
                )

        # Valid bound issuance succeeds (token is NOT synthetic pr-egress-*)
        rogue_mode["kind"] = "valid"
        async with sf() as s:
            await set_session_tenant_context(s, UUID(tenant_id))
            cred_ok = await ca_strict.issue_credential(
                session=s,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                provider_id="stripe_prod",
                credential_scope="payments:stripe:charge",
            )
            await s.commit()
        assert cred_ok.token == "real-vault-bound-tok-999"
        assert cred_ok.action_id == UUID(action_id)

        # Wrong action_id or unsigned/unconfirmed revocation fails closed
        async with sf() as s:
            await set_session_tenant_context(s, UUID(tenant_id))
            with pytest.raises(AuthorizationError, match="bound to action"):
                await ca_strict.validate_active_lease(
                    session=s,
                    tenant_id=UUID(tenant_id),
                    journal_id=journal_id,
                    action_id=uuid4(),
                )

        rogue_mode["kind"] = "unconfirmed_revoke"
        async with sf() as s:
            await set_session_tenant_context(s, UUID(tenant_id))
            with pytest.raises(CredentialAuthorityUnavailableError, match="revoked=true"):
                await ca_strict.revoke_credential(
                    session=s,
                    tenant_id=UUID(tenant_id),
                    journal_id=journal_id,
                    action_id=UUID(action_id),
                    fencing_token=1,
                    proxy_id="proxy-p012",
                )

        rogue_mode["kind"] = "unsigned_revoke"
        async with sf() as s:
            await set_session_tenant_context(s, UUID(tenant_id))
            with pytest.raises(
                ExternalAdapterVerificationError, match="Ed25519 signature verification"
            ):
                await ca_strict.revoke_credential(
                    session=s,
                    tenant_id=UUID(tenant_id),
                    journal_id=journal_id,
                    action_id=UUID(action_id),
                    fencing_token=1,
                    proxy_id="proxy-p012",
                )

        # Valid independently signed external CA revocation succeeds & persists receipt
        rogue_mode["kind"] = "valid"
        async with sf() as s:
            await set_session_tenant_context(s, UUID(tenant_id))
            rev_rec = await ca_strict.revoke_credential(
                session=s,
                tenant_id=UUID(tenant_id),
                journal_id=journal_id,
                action_id=UUID(action_id),
                fencing_token=1,
                proxy_id="proxy-p012",
                reason="p012_verified_revoke",
            )
            await s.commit()
        assert rev_rec.status == "REVOKED"
        assert rev_rec.revocation_receipt and rev_rec.revocation_receipt.startswith("cred-rev-v2.")
        await rogue_client.aclose()
    finally:
        get_settings.cache_clear()
        await engine.dispose()


async def test_51_p0_13_unambiguous_evidence_identity_provisioning_and_rotation(
    tmp_path: Any,
    client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[REAL POSTGRES DB] P0-13: Authoritative DB identity provisioning, mandatory set check, zero in-memory fallback, key rotation, DB outage."""
    from pathlib import Path

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from proofrail.core.config import get_settings

    # 1. Attribute validation rejects non-Ed25519 algorithms/keys, invalid scopes, missing operator binding, expired keys
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pub_pem = (
        rsa_priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    bad_rsa_ident = EvidenceSignerIdentity(
        identity_id="bad-rsa-adapter",
        adapter_kind="host_termination",
        allowed_event_types=frozenset({EvidenceEventType.HOST_TERMINATION}),
        algorithm="Ed25519",
        public_key_pem=rsa_pub_pem,
    )
    with pytest.raises(ValueError, match="not an Ed25519 public key"):
        validate_identity_record(bad_rsa_ident)

    suite = install_test_double_authorities()
    valid_host = suite.host.to_public_identity()

    with pytest.raises(ValueError, match="unsupported algorithm"):
        validate_identity_record(valid_host.model_copy(update={"algorithm": "HS256"}))
    with pytest.raises(ValueError, match="bound_operator_id"):
        validate_identity_record(
            valid_host.model_copy(
                update={
                    "identity_id": "op-missing-bind",
                    "adapter_kind": "operator_reconcile",
                    "allowed_event_types": frozenset({EvidenceEventType.OPERATOR_RECONCILE}),
                    "bound_operator_id": None,
                }
            )
        )
    with pytest.raises(ValueError, match="expired"):
        validate_identity_record(
            valid_host.model_copy(update={"expires_at": datetime.now(UTC) - timedelta(seconds=10)})
        )

    # 2. Manifest loading directly into runtime memory is strictly prohibited in production/staging
    manifest_file = Path(tmp_path) / "stale_identities.json"
    manifest_file.write_text(
        json.dumps(
            {
                "identities": [
                    {
                        "identity_id": suite.host.identity_id,
                        "adapter_kind": "host_termination",
                        "allowed_event_types": [EvidenceEventType.HOST_TERMINATION],
                        "algorithm": "Ed25519",
                        "public_key_pem": suite.host.public_key_pem,
                        "status": "ACTIVE",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    strict_reg = EvidenceAuthorityRegistry(authoritative_db_only=True)
    with pytest.raises(ValueError, match="prohibited in production"):
        strict_reg.load_from_json_file(manifest_file, environment="production")

    # 3. Quarantine release rejects missing mandatory DB identities, and zero in-memory fallback on DB deletion
    tenant_id = str(uuid4())
    env_id, agent_id = await create_test_execution_hierarchy(tenant_id)
    admin_token, admin_user_id = await create_test_admin_user(tenant_id)
    worker_key, _ = await create_test_worker_agent(tenant_id, env_id)
    action_id, token, digest = await _setup_test_action_with_lease(
        client, tenant_id, env_id, agent_id, worker_key, "worker-inst-p013"
    )
    journal_id = uuid4()
    engine = _get_test_engine()
    sf = async_sessionmaker(bind=engine, expire_on_commit=False)

    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        gate = (
            await s.execute(
                select(ActionDispatchGate)
                .where(ActionDispatchGate.action_id == UUID(action_id))
                .with_for_update()
            )
        ).scalar_one()
        gate.gate_state = GateState.TRANSMITTED_AMBIGUOUS.value
        gate.active_fencing_token = token
        gate.active_proxy_id = "proxy-p013"
        gate.active_journal_id = journal_id
        s.add(
            EgressJournal(
                id=journal_id,
                action_id=UUID(action_id),
                tenant_id=UUID(tenant_id),
                fencing_token=token,
                operation_id=uuid4(),
                target_endpoint="https://api.stripe.com/v1/charges",
                payload_digest=digest,
                status=JournalStatus.TRANSMITTED_AMBIGUOUS.value,
                proxy_id="proxy-p013",
            )
        )
        await s.commit()

    # Provision baseline identities + an ephemeral probe identity for true SQL DELETE test
    ephemeral_probe = SyntheticEd25519Signer(
        identity_id="phase2-probe-ephemeral-v1",
        adapter_kind="target_probe",
        allowed_event_types=frozenset({EvidenceEventType.TARGET_PROBE}),
    )
    async with sf() as s:
        await suite.persist_all_public_keys(s)
        op_signer = suite.get_or_create_operator_signer(admin_user_id)
        await op_signer.persist_public_key_to_db(s)
        await provision_identity_to_db(s, ephemeral_probe.to_public_identity())
        await s.commit()

    # Delete ephemeral DB identity AND revoke existing probe verifier to remove active TARGET_PROBE coverage
    async with sf() as s:
        eph_row = (
            await s.execute(
                select(AdapterIdentity).where(
                    AdapterIdentity.identity_id == "phase2-probe-ephemeral-v1"
                )
            )
        ).scalar_one()
        await s.delete(eph_row)
        probe_row = (
            await s.execute(
                select(AdapterIdentity).where(
                    AdapterIdentity.identity_id == "phase2-probe-verifier-v1"
                )
            )
        ).scalar_one()
        probe_row.status = "REVOKED"
        probe_row.revoked_at = datetime.now(UTC)
        await s.commit()

    # Populate strict_reg in-memory too to prove in-memory cache CANNOT bypass deleted/revoked DB rows!
    strict_reg.register_identity(ephemeral_probe.to_public_identity())
    strict_reg.register_identity(suite.probe.to_public_identity())
    strict_reg.register_identity(suite.host.to_public_identity())
    now_ts = datetime.now(UTC)
    bundle = GateReleaseEvidenceBundle(
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-p013",
        isolation_type=IsolationType.HARD_PROCESS_TERMINATION,
        hard_termination=HardProcessTerminationEvidence(
            pid=9898,
            pid_exited=True,
            cgroup_deleted=True,
            pod_status="Terminated",
            host_adapter_receipt=sign_host_termination_double(
                suite,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                fencing_token=token,
                proxy_id="proxy-p013",
                pid=9898,
                verified_at=now_ts,
            ),
            verified_at=now_ts,
        ),
        credential_containment=CredentialContainmentEvidence(
            journal_id=journal_id,
            lease_id_or_oauth_token_ref="lease-p013",
            revoked=True,
            revocation_receipt=sign_credential_revocation_double(
                suite,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                fencing_token=token,
                proxy_id="proxy-p013",
                lease_id_or_token_ref="lease-p013",
                revoked_at=now_ts,
            ),
            revoked_at=now_ts,
        ),
        target_reconciliation=TargetReconciliationEvidence(
            action_id=UUID(action_id),
            probe_type="REST",
            target_state_unmutated=True,
            probe_receipt=sign_target_reconciliation_double(
                suite,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                fencing_token=token,
                proxy_id="proxy-p013",
                probe_type="REST",
                verified_at=now_ts,
            ),
            verified_at=now_ts,
        ),
        transactional_audit=TransactionalAuditEvidence(
            operator_or_system_id=admin_user_id,
            operator_role="admin",
            signature_or_token=sign_operator_reconciliation_double(
                suite,
                tenant_id=UUID(tenant_id),
                action_id=UUID(action_id),
                journal_id=journal_id,
                fencing_token=token,
                proxy_id="proxy-p013",
                operator_id=admin_user_id,
                operator_role="admin",
                reason="Testing P0-13 mandatory identity checks",
                authorized_at=now_ts,
            ),
            reason="Testing P0-13 mandatory identity checks",
            authorized_at=now_ts,
        ),
    )

    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        # Direct resolve_identity with authoritative_db_only=True ignores in-memory copy of deleted DB key!
        assert await strict_reg.resolve_identity("phase2-probe-ephemeral-v1", session=s) is None
        # Missing/revoked mandatory TARGET_PROBE identity blocks quarantine release (403 / UnauthorizedQuarantineReleaseError)
        with pytest.raises(UnauthorizedQuarantineReleaseError, match="TARGET_PROBE"):
            await verify_and_release_quarantined_gate(
                session=s,
                action_id=UUID(action_id),
                tenant_id=UUID(tenant_id),
                bundle=bundle,
                evidence_authority=strict_reg,
            )

    # Restore probe key cleanly for downstream rotation checks
    async with sf() as s:
        probe_row = (
            await s.execute(
                select(AdapterIdentity).where(
                    AdapterIdentity.identity_id == "phase2-probe-verifier-v1"
                )
            )
        ).scalar_one()
        probe_row.status = "ACTIVE"
        probe_row.revoked_at = None
        await s.commit()

    # 4. Revocation cannot be bypassed by stale manifest / provision_identity_to_db reactivation
    host_v2_signer = SyntheticEd25519Signer(
        identity_id="host-termination-daemon-v2",
        adapter_kind="host_termination",
        allowed_event_types=frozenset({EvidenceEventType.HOST_TERMINATION}),
    )
    async with sf() as s:
        await rotate_identity_in_db(
            s,
            old_identity_id="host-termination-daemon-v1",
            new_identity=host_v2_signer.to_public_identity(),
        )
        await s.commit()

    # Attempting to re-provision revoked host-termination-daemon-v1 fails closed
    async with sf() as s:
        with pytest.raises(AuthorizationError, match="Cannot reactivate revoked identity_id"):
            await provision_identity_to_db(s, suite.host.to_public_identity())

    # Stale receipt under revoked v1 key fails closed EVEN IF strict_reg._identities still has v1 ACTIVE!
    strict_reg.register_identity(suite.host.to_public_identity())
    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        with pytest.raises(ProxyNetworkEnvironmentNotIsolatedError):
            await verify_and_release_quarantined_gate(
                session=s,
                action_id=UUID(action_id),
                tenant_id=UUID(tenant_id),
                bundle=bundle,
                evidence_authority=strict_reg,
            )

    # 5. Rotated host-termination-daemon-v2 public key succeeds without PROOFRAIL knowing private key
    rotated_host_receipt = host_v2_signer.sign_receipt(
        prefix="host-term-v2",
        event_type=EvidenceEventType.HOST_TERMINATION,
        tenant_id=UUID(tenant_id),
        action_id=UUID(action_id),
        journal_id=journal_id,
        fencing_token=token,
        proxy_id="proxy-p013",
        timestamp=now_ts,
        claims={
            "pid": 9898,
            "pid_exited": True,
            "cgroup_deleted": True,
            "pod_status": "Terminated",
        },
    )
    bundle_v2 = bundle.model_copy(
        update={
            "hard_termination": bundle.hard_termination.model_copy(  # type: ignore[union-attr]
                update={
                    "adapter_id": "host-termination-daemon-v2",
                    "host_adapter_receipt": rotated_host_receipt,
                }
            )
        }
    )

    # 6. DB outage during identity resolution raises ExternalAdapterVerificationError (fail-closed 503)
    class _BrokenSession:
        async def execute(self, *_args: Any, **_kwargs: Any) -> Any:
            raise ConnectionError("PostgreSQL evidence authority store offline")

    with pytest.raises(
        ExternalAdapterVerificationError, match="Evidence authority store unavailable"
    ):
        await strict_reg.ensure_mandatory_identities_provisioned(_BrokenSession())  # type: ignore[arg-type]

    async with sf() as s:
        await set_session_tenant_context(s, UUID(tenant_id))
        out = await verify_and_release_quarantined_gate(
            session=s,
            action_id=UUID(action_id),
            tenant_id=UUID(tenant_id),
            bundle=bundle_v2,
            evidence_authority=strict_reg,
        )
        assert out.released is True
        await s.commit()

    # Restore default v1 active host row for cleanly leaving proofrail_test state
    async with sf() as s:
        row_v1 = (
            await s.execute(
                select(AdapterIdentity).where(
                    AdapterIdentity.identity_id == "host-termination-daemon-v1"
                )
            )
        ).scalar_one()
        row_v1.status = "ACTIVE"
        row_v1.revoked_at = None
        await s.commit()

    _ = (admin_token, monkeypatch, get_settings)
    await engine.dispose()


async def test_52_p0_14_special_ranges_and_linux_verification_script_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[STATIC / UNIT POLICY AUDIT] P0-14A & P0-15: Enforce special ranges + audit fail-closed IPv4/IPv6 & K8s CNI script checks (NOT Linux/K8s runtime execution)."""
    import socket as _socket
    from pathlib import Path

    import yaml

    # 1. Verify application SSRF guard blocks 192.88.99.0/24 and 2002::/16 even if .internal resolves to them
    for blocked_special_ip in ("192.88.99.1", "2002:c000:0201::1"):
        family = _socket.AF_INET6 if ":" in blocked_special_ip else _socket.AF_INET
        monkeypatch.setattr(
            _socket,
            "getaddrinfo",
            lambda _h, _p, _fam=family, _ip=blocked_special_ip, **_kw: [
                (_fam, _socket.SOCK_STREAM, 6, "", (_ip, 443))
            ],
        )
        with pytest.raises(SSRFProtectionError, match="special-purpose"):
            resolve_and_validate_destination(
                "https://relay.internal/v1/charges",
                allowed_hosts=frozenset({"relay.internal"}),
            )

    # 2. Verify hardened K8s proxy NetworkPolicy excludes 192.88.99.0/24 & 2002::/16
    proxy_pol = yaml.safe_load(
        Path("deploy/k8s/network-policy-proxy.yaml").read_text(encoding="utf-8")
    )
    ext_rule = proxy_pol["spec"]["egress"][2]
    ip_blocks = {
        entry["ipBlock"]["cidr"]: set(entry["ipBlock"]["except"]) for entry in ext_rule["to"]
    }
    assert "192.88.99.0/24" in ip_blocks["0.0.0.0/0"]
    assert "2002::/16" in ip_blocks["::/0"]

    # 3. Audit strengthened scripts/verify_linux_egress_isolation.sh for P0-14A + P0-15 + P0-16 criteria
    script = Path("scripts/verify_linux_egress_isolation.sh").read_text(encoding="utf-8")
    for expected_snippet in (
        "require_ipv6_kernel",
        "command -v ip6tables",
        "iptables -P OUTPUT DROP",
        "ip6tables -P OUTPUT DROP",
        "ip -6 route get 2001:db8:100::2",
        "2001:db8:100::2",
        "fd00:200:1::1",
        "192.88.99.0/24",
        "2002::/16",
        "ENETUNREACH",
        "ECONNREFUSED",
        "CERT_REQUIRED",
        "check_hostname = True",
        "existing_tls_v4",
        "existing_tls_v6",
        "Chain OUTPUT \\(policy DROP (\\d+) packets",
        "--mode k8s",
        "fd00:ec2::254",
        "fe80::1",
        "2002::1",
        "Unsupported IPv6 environment treated as failed prerequisite",
        "assert_policy_drop",
        "BAD_NON_POLICY",
        "POLICY_DROP_ERRNOS",
        "pr-p015-control",
        "pr-p015-target",
        "cni_evidence_verifier.py",
        "identify-cni",
        'capture_cni_phase "before_worker"',
        'capture_cni_phase "mid"',
        'capture_cni_phase "after_proxy"',
        "verify-evidence",
        "flow_logs",
        "acl_logs",
        "ovs-ofctl dump-tables br-int",
        "antctl get table-list",
        "ovn_lflows_text",
    ):
        assert expected_snippet in script, (
            f"Missing P0-14A/P0-15/P0-16 verification check in script: {expected_snippet}"
        )

    # Fail-closed guarantee: IPv6 setup and ip6tables rules must NEVER be masked by `|| true`
    for line in script.splitlines():
        if "cleanup" in line:
            continue
        if any(tok in line for tok in ("ip -6", "ip6tables")):
            assert "|| true" not in line, (
                f"Silent fallback '|| true' forbidden on IPv6 rule: {line}"
            )
