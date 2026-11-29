"""PROOFRAIL Standardized 4-Part Evidence Bundle Reconciler (DEC-17 / P0-02 / P0-07 / P0-08).

Enforces mandatory four-part authoritative evidence verification before releasing
any quarantined dispatch gate:
1. Positive Execution-Environment Isolation (Hard Process Termination, Live Network Isolation, or Node STONITH).
2. Credential Containment Evidence (Dynamic lease revoked and verified against DurableCredentialAuthority + external adapter identity).
3. Target Reconciliation Evidence (Phase 2 out-of-band probe confirms ground truth is 100% unmutated).
4. Transactional Authorization & Audit Evidence (Authenticated human operator + independent Ed25519 operator key signature).

Fail-Closed Security Invariants (P0-07 / P0-08):
- Heartbeat expiration is NEVER proof of process death.
- Application-wide SECRET_KEY HMAC helpers are NEVER accepted for adapter/operator receipts.
- Every receipt binds tenant_id, action_id, journal_id, fencing_token, proxy_id, adapter_identity,
  event_type, timestamp, nonce, and claims using independent Ed25519 public keys registered
  in EvidenceAuthorityRegistry / evidence.adapter_identities.
- Consumed receipt digests are atomically persisted in evidence.consumed_receipts to block replay.
- Credential Authority containment queries PostgreSQL execution.egress_credentials (and external HTTP CA
  when configured), never treating missing in-memory state after restart as proof of revocation, and
  failing closed when the authority is unreachable.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.errors import AuthorizationError
from proofrail.core.logging import get_logger
from proofrail.egress.authority import (
    CredentialAuthorityUnavailableError,
    DurableCredentialAuthority,
    EvidenceAuthorityRegistry,
    EvidenceEventType,
    ExternalAdapterVerificationError,
    default_credential_authority,
    default_evidence_authority,
)
from proofrail.egress.protocol import (
    CredentialContainmentMissingError,
    GateState,
    JournalStatus,
    ProxyNetworkEnvironmentNotIsolatedError,
    TargetReconciliationStateMismatchError,
    UnauthorizedQuarantineReleaseError,
)
from proofrail.infrastructure.database.models.evidence import PendingEvent
from proofrail.infrastructure.database.models.execution import (
    Action,
    ActionDispatchGate,
    DispatchOutbox,
    EgressJournal,
)

logger = get_logger(__name__)

_DEFAULT_MAX_RECEIPT_AGE = timedelta(minutes=15)


class IsolationType(StrEnum):
    """Supported physical isolation mechanisms."""

    HARD_PROCESS_TERMINATION = "HARD_PROCESS_TERMINATION"
    LIVE_NETWORK_ISOLATION = "LIVE_NETWORK_ISOLATION"
    NODE_STONITH = "NODE_STONITH"


# =============================================================================
# Evidence Models
# =============================================================================


class HardProcessTerminationEvidence(BaseModel):
    """Condition 1 Type A: Authoritative operating system process termination proof."""

    model_config = ConfigDict(frozen=True)

    pid: int = Field(description="Operating system process ID")
    pid_exited: bool = Field(description="Verified PID non-existence")
    cgroup_deleted: bool = Field(description="Verified container cgroup removal")
    pod_status: str = Field(description="Pod lifecycle status (Terminated/137)")
    host_adapter_receipt: str = Field(
        description="Ed25519 receipt signed by independently provisioned host termination adapter"
    )
    adapter_id: str = Field(
        default="host-termination-daemon-v1", description="Authoritative adapter provenance ID"
    )
    verified_at: datetime = Field(description="Timestamp of verified process termination")


class LiveNetworkIsolationEvidence(BaseModel):
    """Condition 1 Type B: Authoritative Cilium/eBPF live network isolation proof."""

    model_config = ConfigDict(frozen=True)

    pod_uid: str = Field(description="Unique orchestrator Pod UID")
    cep_id: str = Field(description="Cilium/eBPF Endpoint ID")
    ebpf_quarantined: bool = Field(description="DropAll policy active on endpoint")
    forward_drop_active: bool = Field(description="Host netfilter FORWARD drop confirmed")
    conntrack_flushed: bool = Field(description="Kernel connection tracking flushed")
    tcp_rst_injected: bool = Field(description="TCP RST packets injected into active sockets")
    boundary_drop_count: int = Field(gt=0, description="Verified boundary packet drop count (>0)")
    cilium_adapter_receipt: str = Field(
        description="Ed25519 receipt signed by independently provisioned Cilium eBPF agent"
    )
    adapter_id: str = Field(
        default="cilium-ebpf-agent-v1", description="Authoritative adapter provenance ID"
    )
    verified_at: datetime = Field(description="Timestamp of verified network isolation")


class NodeStonithEvidence(BaseModel):
    """Condition 1 Type C: Authoritative hardware Shoot-The-Other-Node-In-The-Head fencing confirmation."""

    model_config = ConfigDict(frozen=True)

    node_id: str = Field(description="Identifier of partitioned/fenced node")
    stonith_receipt: str = Field(
        description="Ed25519 hardware power-cut confirmation receipt signed by BMC controller"
    )
    adapter_id: str = Field(
        default="ipmi-bmc-fence-v1", description="Authoritative fence controller provenance ID"
    )
    fenced_at: datetime = Field(description="Timestamp of physical node power cut")


class CredentialContainmentEvidence(BaseModel):
    """Condition 2: Dynamic credential containment evidence."""

    model_config = ConfigDict(frozen=True)

    journal_id: UUID = Field(description="Bound egress journal ID")
    lease_id_or_oauth_token_ref: str = Field(
        description="Dynamic Vault lease ID or OAuth session token identifier"
    )
    revoked: bool = Field(description="Confirmation of credential revocation")
    revocation_receipt: str = Field(
        description="Ed25519 revocation receipt signed by independent Credential Authority"
    )
    authority_id: str = Field(
        default="credential-authority-v1", description="Authoritative credential authority ID"
    )
    revoked_at: datetime = Field(description="Timestamp of authoritative revocation")


class TargetReconciliationEvidence(BaseModel):
    """Condition 3: Authoritative ground-truth target reconciliation evidence."""

    model_config = ConfigDict(frozen=True)

    action_id: UUID = Field(description="Target action ID")
    probe_type: str = Field(description="Out-of-band verification probe mechanism")
    target_state_unmutated: bool = Field(
        description="Confirmation that target ground truth is 100% unmutated"
    )
    probe_receipt: str = Field(
        description="Ed25519 probe verification receipt signed by independent verifier identity"
    )
    verifier_id: str = Field(
        default="phase2-probe-verifier-v1", description="Authoritative verifier provenance ID"
    )
    verified_at: datetime = Field(description="Timestamp of out-of-band probe execution")


class TransactionalAuditEvidence(BaseModel):
    """Condition 4: Transactional audit authorization for gate release."""

    model_config = ConfigDict(frozen=True)

    operator_or_system_id: str = Field(description="Identity of authenticated human operator")
    operator_role: str = Field(description="Verified human operator role (admin or security_lead)")
    operator_key_id: str | None = Field(
        default=None,
        description="Independent public-key signing identity ID registered for the operator",
    )
    signature_or_token: str = Field(
        description="Ed25519 signature over canonical release payload signed by operator hardware/key identity"
    )
    reason: str = Field(min_length=10, description="Auditable justification for quarantine release")
    authorized_at: datetime = Field(description="Timestamp of audit authorization")


class GateReleaseEvidenceBundle(BaseModel):
    """Canonical Standardized 4-Part Evidence Bundle required by DEC-17."""

    model_config = ConfigDict(frozen=True)

    tenant_id: UUID
    action_id: UUID
    journal_id: UUID
    fencing_token: int
    proxy_id: str

    isolation_type: IsolationType
    hard_termination: HardProcessTerminationEvidence | None = None
    live_network: LiveNetworkIsolationEvidence | None = None
    node_stonith: NodeStonithEvidence | None = None

    credential_containment: CredentialContainmentEvidence
    target_reconciliation: TargetReconciliationEvidence
    transactional_audit: TransactionalAuditEvidence


class GateReleaseOutcome(BaseModel):
    """Result of verified quarantined gate release."""

    model_config = ConfigDict(frozen=True)

    released: bool
    action_id: UUID
    previous_gate_state: str
    new_gate_state: str
    reconciled_at: datetime
    audit_summary: str


# =============================================================================
# Verification Adapters & Timestamp/Provenance Validation
# =============================================================================


def _validate_evidence_timestamp(
    ts: datetime,
    label: str,
    journal_created_at: datetime,
    now: datetime,
    max_age: timedelta = _DEFAULT_MAX_RECEIPT_AGE,
) -> None:
    """Validate that an evidence timestamp is timezone-aware, bounded in age, and post-incident."""
    if ts.tzinfo is None:
        raise UnauthorizedQuarantineReleaseError(
            f"Evidence timestamp '{label}' must be timezone-aware UTC."
        )
    if ts > now + timedelta(seconds=60):
        raise UnauthorizedQuarantineReleaseError(
            f"Evidence timestamp '{label}' ({ts.isoformat()}) is in the future."
        )
    if ts < now - max_age:
        raise UnauthorizedQuarantineReleaseError(
            f"Evidence timestamp '{label}' ({ts.isoformat()}) is expired/stale."
        )
    if ts < journal_created_at - timedelta(seconds=60):
        raise UnauthorizedQuarantineReleaseError(
            f"Evidence timestamp '{label}' ({ts.isoformat()}) predates incident journal creation ({journal_created_at.isoformat()})."
        )


async def verify_host_termination_receipt(
    evidence: HardProcessTerminationEvidence,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    *,
    evidence_authority: EvidenceAuthorityRegistry | None = None,
    session: AsyncSession | None = None,
) -> str | None:
    """Verify independent Ed25519 host termination receipt; returns consumed digest or None."""
    if not evidence.adapter_id or not evidence.adapter_id.strip():
        return None
    if not evidence.pid_exited or not evidence.cgroup_deleted:
        return None
    if evidence.pod_status not in ("Terminated", "Failed", "137", "exit code 137"):
        return None

    registry = evidence_authority or default_evidence_authority
    ok, digest = await registry.verify_receipt(
        receipt_token=evidence.host_adapter_receipt,
        expected_prefix="host-term-v2",
        event_type=EvidenceEventType.HOST_TERMINATION,
        adapter_identity=evidence.adapter_id,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=evidence.verified_at,
        claims={
            "pid": evidence.pid,
            "pid_exited": True,
            "cgroup_deleted": True,
            "pod_status": evidence.pod_status,
        },
        session=session,
    )
    return digest if ok else None


async def verify_cilium_isolation_receipt(
    evidence: LiveNetworkIsolationEvidence,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    *,
    evidence_authority: EvidenceAuthorityRegistry | None = None,
    session: AsyncSession | None = None,
) -> str | None:
    """Verify independent Ed25519 Cilium eBPF network isolation receipt; returns digest or None."""
    if not evidence.adapter_id or not evidence.adapter_id.strip():
        return None
    if not (
        evidence.ebpf_quarantined
        and evidence.forward_drop_active
        and evidence.conntrack_flushed
        and evidence.tcp_rst_injected
        and evidence.boundary_drop_count > 0
        and bool(evidence.pod_uid.strip())
        and bool(evidence.cep_id.strip())
    ):
        return None

    registry = evidence_authority or default_evidence_authority
    ok, digest = await registry.verify_receipt(
        receipt_token=evidence.cilium_adapter_receipt,
        expected_prefix="cilium-ebpf-v2",
        event_type=EvidenceEventType.CILIUM_ISOLATION,
        adapter_identity=evidence.adapter_id,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=evidence.verified_at,
        claims={
            "pod_uid": evidence.pod_uid,
            "cep_id": evidence.cep_id,
            "ebpf_quarantined": True,
            "forward_drop_active": True,
            "conntrack_flushed": True,
            "tcp_rst_injected": True,
            "boundary_drop_count": evidence.boundary_drop_count,
        },
        session=session,
    )
    return digest if ok else None


async def verify_node_stonith_receipt(
    evidence: NodeStonithEvidence,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    *,
    evidence_authority: EvidenceAuthorityRegistry | None = None,
    session: AsyncSession | None = None,
) -> str | None:
    """Verify independent Ed25519 hardware node STONITH receipt; returns digest or None."""
    if not evidence.adapter_id or not evidence.node_id.strip():
        return None

    registry = evidence_authority or default_evidence_authority
    ok, digest = await registry.verify_receipt(
        receipt_token=evidence.stonith_receipt,
        expected_prefix="stonith-ipmi-v2",
        event_type=EvidenceEventType.NODE_STONITH,
        adapter_identity=evidence.adapter_id,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=evidence.fenced_at,
        claims={"node_id": evidence.node_id},
        session=session,
    )
    return digest if ok else None


async def verify_credential_revocation_receipt(
    evidence: CredentialContainmentEvidence,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    *,
    session: AsyncSession,
    credential_authority: DurableCredentialAuthority | None = None,
    evidence_authority: EvidenceAuthorityRegistry | None = None,
) -> str | None:
    """Verify durable revocation in CredentialAuthority AND independent Ed25519 revocation receipt."""
    authority = credential_authority or default_credential_authority
    registry = evidence_authority or default_evidence_authority

    if (
        not evidence.revoked
        or not evidence.authority_id.strip()
        or not evidence.lease_id_or_oauth_token_ref.strip()
    ):
        return None
    if evidence.journal_id != journal_id:
        return None

    # 1. Fail closed if durable store or external CA reports an active/unrevoked credential or connectivity loss
    is_revoked_in_store = await authority.verify_lease_revoked_in_store(
        session=session,
        tenant_id=tenant_id,
        journal_id=journal_id,
        lease_id_ref=evidence.lease_id_or_oauth_token_ref,
    )
    if not is_revoked_in_store:
        return None

    # 2. Verify cryptographic Ed25519 revocation receipt from independent Credential Authority identity
    ok, digest = await registry.verify_receipt(
        receipt_token=evidence.revocation_receipt,
        expected_prefix="cred-rev-v2",
        event_type=EvidenceEventType.CRED_REVOKED,
        adapter_identity=evidence.authority_id,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=evidence.revoked_at,
        claims={
            "lease_id_or_oauth_token_ref": evidence.lease_id_or_oauth_token_ref,
            "revoked": True,
        },
        session=session,
    )
    return digest if ok else None


async def verify_target_reconciliation_receipt(
    evidence: TargetReconciliationEvidence,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    *,
    evidence_authority: EvidenceAuthorityRegistry | None = None,
    session: AsyncSession | None = None,
) -> str | None:
    """Verify independent Ed25519 target ground-truth probe receipt; returns digest or None."""
    if not evidence.verifier_id or not evidence.verifier_id.strip():
        return None
    if not evidence.target_state_unmutated:
        return None
    if evidence.action_id != action_id:
        return None

    registry = evidence_authority or default_evidence_authority
    ok, digest = await registry.verify_receipt(
        receipt_token=evidence.probe_receipt,
        expected_prefix="probe-digest-v2",
        event_type=EvidenceEventType.TARGET_PROBE,
        adapter_identity=evidence.verifier_id,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=evidence.verified_at,
        claims={"probe_type": evidence.probe_type, "target_state_unmutated": True},
        session=session,
    )
    return digest if ok else None


async def verify_operator_reconciliation_signature(
    evidence: TransactionalAuditEvidence,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    *,
    evidence_authority: EvidenceAuthorityRegistry | None = None,
    session: AsyncSession | None = None,
) -> tuple[str | None, str]:
    """Verify independent Ed25519 operator signature bound to authenticated operator identity."""
    if evidence.operator_role not in ("admin", "security_lead"):
        return None, ""
    if not evidence.operator_or_system_id.strip():
        return None, ""

    signer_key_id = (
        evidence.operator_key_id.strip()
        if evidence.operator_key_id and evidence.operator_key_id.strip()
        else f"operator:{evidence.operator_or_system_id}"
    )

    registry = evidence_authority or default_evidence_authority
    ok, digest = await registry.verify_receipt(
        receipt_token=evidence.signature_or_token,
        expected_prefix="op-sig-v2",
        event_type=EvidenceEventType.OPERATOR_RECONCILE,
        adapter_identity=signer_key_id,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=evidence.authorized_at,
        claims={
            "operator_or_system_id": evidence.operator_or_system_id,
            "operator_role": evidence.operator_role,
            "reason": evidence.reason,
        },
        session=session,
        expected_operator_id=evidence.operator_or_system_id,
    )
    return (digest, signer_key_id) if ok else (None, signer_key_id)


# =============================================================================
# Core Reconciliation Function
# =============================================================================


async def verify_and_release_quarantined_gate(
    session: AsyncSession,
    action_id: UUID,
    tenant_id: UUID,
    bundle: GateReleaseEvidenceBundle,
    credential_authority: DurableCredentialAuthority | None = None,
    evidence_authority: EvidenceAuthorityRegistry | None = None,
) -> GateReleaseOutcome:
    """Validate all 4 mandatory parts of the evidence bundle, prevent replays, and release gate."""
    now = datetime.now(UTC)
    registry = evidence_authority or default_evidence_authority

    # 1. Lock ActionDispatchGate FOR UPDATE (tenant-scoped)
    gate_stmt = (
        select(ActionDispatchGate)
        .where(
            ActionDispatchGate.action_id == action_id,
            ActionDispatchGate.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    gate = (await session.execute(gate_stmt)).scalar_one_or_none()

    if gate is None:
        raise UnauthorizedQuarantineReleaseError(
            f"Dispatch gate for action '{action_id}' in tenant '{tenant_id}' not found."
        )
    if gate.gate_state != GateState.TRANSMITTED_AMBIGUOUS.value:
        raise UnauthorizedQuarantineReleaseError(
            f"Gate for action '{action_id}' is in state '{gate.gate_state}', "
            f"not '{GateState.TRANSMITTED_AMBIGUOUS.value}'. Only quarantined gates can be reconciled."
        )

    # 2. Lock EgressJournal FOR UPDATE and verify exact ownership & status
    journal_stmt = (
        select(EgressJournal)
        .where(
            EgressJournal.id == bundle.journal_id,
            EgressJournal.action_id == action_id,
            EgressJournal.tenant_id == tenant_id,
        )
        .with_for_update()
    )
    journal = (await session.execute(journal_stmt)).scalar_one_or_none()

    if journal is None:
        raise UnauthorizedQuarantineReleaseError(
            f"Egress journal '{bundle.journal_id}' for action '{action_id}' and tenant '{tenant_id}' not found."
        )
    if journal.status != JournalStatus.TRANSMITTED_AMBIGUOUS.value:
        raise UnauthorizedQuarantineReleaseError(
            f"Egress journal '{bundle.journal_id}' is in status '{journal.status}', "
            f"not '{JournalStatus.TRANSMITTED_AMBIGUOUS.value}'. Cannot reconcile non-quarantined journal."
        )

    # 3. Verify exact entity bindings across bundle, gate, and journal
    if bundle.tenant_id != tenant_id:
        raise UnauthorizedQuarantineReleaseError(
            f"Bundle tenant '{bundle.tenant_id}' does not match authenticated tenant '{tenant_id}'."
        )
    if bundle.action_id != action_id:
        raise UnauthorizedQuarantineReleaseError(
            f"Bundle action '{bundle.action_id}' does not match target action '{action_id}'."
        )
    if gate.active_journal_id is None or gate.active_journal_id != bundle.journal_id:
        raise UnauthorizedQuarantineReleaseError(
            f"Gate active journal '{gate.active_journal_id}' does not match bundle journal '{bundle.journal_id}'."
        )
    if gate.active_fencing_token != journal.fencing_token:
        raise UnauthorizedQuarantineReleaseError(
            f"Journal fencing token {journal.fencing_token} does not match gate fencing token {gate.active_fencing_token}."
        )
    if bundle.fencing_token != gate.active_fencing_token:
        raise UnauthorizedQuarantineReleaseError(
            f"Bundle fencing token {bundle.fencing_token} does not match gate fencing token {gate.active_fencing_token}."
        )
    if (
        not gate.active_proxy_id
        or gate.active_proxy_id != bundle.proxy_id
        or journal.proxy_id != bundle.proxy_id
    ):
        raise UnauthorizedQuarantineReleaseError(
            f"Bundle proxy_id '{bundle.proxy_id}' does not match gate ('{gate.active_proxy_id}') / journal ('{journal.proxy_id}')."
        )

    # 4. Validate timestamps and provenance across all evidence components
    cond1_ts: datetime
    cond1_identity: str
    cond1_event_type: str
    if bundle.isolation_type == IsolationType.HARD_PROCESS_TERMINATION:
        if bundle.hard_termination is None:
            raise ProxyNetworkEnvironmentNotIsolatedError(
                "Condition 1 Failed: Missing hard_termination evidence."
            )
        cond1_ts = bundle.hard_termination.verified_at
        cond1_identity = bundle.hard_termination.adapter_id
        cond1_event_type = EvidenceEventType.HOST_TERMINATION
        _validate_evidence_timestamp(
            cond1_ts, "hard_termination.verified_at", journal.created_at, now
        )
    elif bundle.isolation_type == IsolationType.LIVE_NETWORK_ISOLATION:
        if bundle.live_network is None:
            raise ProxyNetworkEnvironmentNotIsolatedError(
                "Condition 1 Failed: Missing live_network evidence."
            )
        cond1_ts = bundle.live_network.verified_at
        cond1_identity = bundle.live_network.adapter_id
        cond1_event_type = EvidenceEventType.CILIUM_ISOLATION
        _validate_evidence_timestamp(cond1_ts, "live_network.verified_at", journal.created_at, now)
    else:
        if bundle.node_stonith is None:
            raise ProxyNetworkEnvironmentNotIsolatedError(
                "Condition 1 Failed: Missing node_stonith evidence."
            )
        cond1_ts = bundle.node_stonith.fenced_at
        cond1_identity = bundle.node_stonith.adapter_id
        cond1_event_type = EvidenceEventType.NODE_STONITH
        _validate_evidence_timestamp(cond1_ts, "node_stonith.fenced_at", journal.created_at, now)

    _validate_evidence_timestamp(
        bundle.credential_containment.revoked_at,
        "credential_containment.revoked_at",
        journal.created_at,
        now,
    )
    _validate_evidence_timestamp(
        bundle.target_reconciliation.verified_at,
        "target_reconciliation.verified_at",
        journal.created_at,
        now,
    )
    _validate_evidence_timestamp(
        bundle.transactional_audit.authorized_at,
        "transactional_audit.authorized_at",
        journal.created_at,
        now,
    )

    # 4b. Unambiguous Evidence Authority Readiness Gate: require mandatory active Ed25519 identities in DB (P0-13)
    try:
        await registry.ensure_mandatory_identities_provisioned(session, now=now)
    except AuthorizationError as err:
        logger.error(
            "Quarantine release rejected for action %s: mandatory evidence identities unprovisioned/invalid: %s",
            action_id,
            err,
        )
        raise UnauthorizedQuarantineReleaseError(str(err)) from err

    # 5. Authoritative Condition 1 Verification: Positive Execution-Environment Isolation
    cond1_digest: str | None = None
    if bundle.isolation_type == IsolationType.HARD_PROCESS_TERMINATION and bundle.hard_termination:
        cond1_digest = await verify_host_termination_receipt(
            evidence=bundle.hard_termination,
            tenant_id=tenant_id,
            action_id=action_id,
            journal_id=bundle.journal_id,
            fencing_token=bundle.fencing_token,
            proxy_id=bundle.proxy_id,
            evidence_authority=registry,
            session=session,
        )
    elif bundle.isolation_type == IsolationType.LIVE_NETWORK_ISOLATION and bundle.live_network:
        cond1_digest = await verify_cilium_isolation_receipt(
            evidence=bundle.live_network,
            tenant_id=tenant_id,
            action_id=action_id,
            journal_id=bundle.journal_id,
            fencing_token=bundle.fencing_token,
            proxy_id=bundle.proxy_id,
            evidence_authority=registry,
            session=session,
        )
    elif bundle.isolation_type == IsolationType.NODE_STONITH and bundle.node_stonith:
        cond1_digest = await verify_node_stonith_receipt(
            evidence=bundle.node_stonith,
            tenant_id=tenant_id,
            action_id=action_id,
            journal_id=bundle.journal_id,
            fencing_token=bundle.fencing_token,
            proxy_id=bundle.proxy_id,
            evidence_authority=registry,
            session=session,
        )

    if cond1_digest is None:
        logger.error(
            "Quarantine release rejected for action %s: Condition 1 (Positive Isolation) failed (%s).",
            action_id,
            bundle.isolation_type,
        )
        raise ProxyNetworkEnvironmentNotIsolatedError(
            f"Condition 1 Failed: Authoritative execution-environment isolation ({bundle.isolation_type}) "
            "receipt is invalid, unsigned by provisioned adapter key, revoked, or mismatched. Gate remains quarantined."
        )

    # 6. Authoritative Condition 2 Verification: Durable Credential Containment
    cond2_digest = await verify_credential_revocation_receipt(
        evidence=bundle.credential_containment,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=bundle.journal_id,
        fencing_token=bundle.fencing_token,
        proxy_id=bundle.proxy_id,
        session=session,
        credential_authority=credential_authority,
        evidence_authority=registry,
    )
    if cond2_digest is None:
        logger.error(
            "Quarantine release rejected for action %s: Condition 2 (Credential Containment) failed.",
            action_id,
        )
        raise CredentialContainmentMissingError(
            "Condition 2 Failed: Dynamic credential containment must confirm durable revocation in "
            "CredentialAuthority and valid independent revocation receipt. Gate remains quarantined."
        )

    # 7. Authoritative Condition 3 Verification: Target Ground-Truth Reconciliation
    cond3_digest = await verify_target_reconciliation_receipt(
        evidence=bundle.target_reconciliation,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=bundle.journal_id,
        fencing_token=bundle.fencing_token,
        proxy_id=bundle.proxy_id,
        evidence_authority=registry,
        session=session,
    )
    if cond3_digest is None:
        logger.error(
            "Quarantine release rejected for action %s: Condition 3 (Target Reconciliation) failed.",
            action_id,
        )
        raise TargetReconciliationStateMismatchError(
            "Condition 3 Failed: Target state is not verified 100% unmutated via provisioned verifier receipt. "
            "Gate remains quarantined."
        )

    # 8. Authoritative Condition 4 Verification: Transactional Operator Audit Authorization
    cond4_digest, operator_key_id = await verify_operator_reconciliation_signature(
        evidence=bundle.transactional_audit,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=bundle.journal_id,
        fencing_token=bundle.fencing_token,
        proxy_id=bundle.proxy_id,
        evidence_authority=registry,
        session=session,
    )
    if cond4_digest is None:
        logger.error(
            "Quarantine release rejected for action %s: Condition 4 (Transactional Audit) failed.",
            action_id,
        )
        raise UnauthorizedQuarantineReleaseError(
            "Condition 4 Failed: Operator authorization lacks a valid cryptographic signature from a provisioned active operator identity."
        )

    # 9. Single-use anti-replay check & persistence into evidence.consumed_receipts
    consumed_items = [
        (cond1_digest, cond1_identity, cond1_event_type, cond1_ts),
        (
            cond2_digest,
            bundle.credential_containment.authority_id,
            EvidenceEventType.CRED_REVOKED,
            bundle.credential_containment.revoked_at,
        ),
        (
            cond3_digest,
            bundle.target_reconciliation.verifier_id,
            EvidenceEventType.TARGET_PROBE,
            bundle.target_reconciliation.verified_at,
        ),
        (
            cond4_digest,
            operator_key_id,
            EvidenceEventType.OPERATOR_RECONCILE,
            bundle.transactional_audit.authorized_at,
        ),
    ]
    try:
        await registry.check_and_consume_receipts(
            session=session,
            tenant_id=tenant_id,
            action_id=action_id,
            journal_id=bundle.journal_id,
            consumed_items=consumed_items,
        )
    except ValueError as err:
        raise UnauthorizedQuarantineReleaseError(str(err)) from err

    # -------------------------------------------------------------------------
    # All 4 conditions verified -> Commit gate release and complete audit trail
    # -------------------------------------------------------------------------
    prev_state = gate.gate_state

    gate.gate_state = GateState.IDLE.value
    gate.active_proxy_id = None
    gate.active_journal_id = None
    gate.updated_at = now

    journal.status = JournalStatus.RECONCILED.value
    audit_summary = (
        f"Quarantine released via verified 4-part evidence bundle by "
        f"{bundle.transactional_audit.operator_or_system_id} ({bundle.transactional_audit.operator_role}): "
        f"{bundle.transactional_audit.reason}"
    )
    bundle_dict = bundle.model_dump(mode="json")
    audit_record = {
        "audit_summary": audit_summary,
        "isolation_type": bundle.isolation_type.value,
        "credential_ref": bundle.credential_containment.lease_id_or_oauth_token_ref,
        "probe_type": bundle.target_reconciliation.probe_type,
        "operator_id": bundle.transactional_audit.operator_or_system_id,
        "reconciled_at": now.isoformat(),
        "verified_evidence_bundle": bundle_dict,
    }
    audit_json = json.dumps(audit_record, sort_keys=True)
    journal.error_summary = audit_json
    journal.updated_at = now

    # Flush gate (IDLE) and journal (RECONCILED) BEFORE resetting action from UNKNOWN -> QUEUED
    await session.flush()

    action_stmt = (
        select(Action)
        .where(Action.tenant_id == tenant_id, Action.id == action_id)
        .with_for_update()
    )
    action = (await session.execute(action_stmt)).scalar_one_or_none()
    if action and action.status in ("DISPATCHING", "UNKNOWN"):
        action.status = "QUEUED"
        action.worker_id = None
        action.worker_instance_id = None
        action.lease_expires_at = None
        action.error_summary = None
        action.updated_at = now

    outbox_stmt = (
        select(DispatchOutbox)
        .where(DispatchOutbox.tenant_id == tenant_id, DispatchOutbox.action_id == action_id)
        .with_for_update()
    )
    outbox = (await session.execute(outbox_stmt)).scalar_one_or_none()
    if outbox and outbox.status in ("DISPATCHING", "AMBIGUOUS"):
        outbox.status = "PENDING"
        outbox.error_summary = None
        outbox.updated_at = now

    # Stage durable tamper-evident event in evidence.pending_events
    bundle_hash = hashlib.sha256(audit_json.encode("utf-8")).hexdigest()
    event_sig_digest = hashlib.sha256(
        f"QUARANTINE_RELEASED|{tenant_id}|{action_id}|{bundle_hash}|{cond4_digest}".encode()
    ).hexdigest()
    pending_event = PendingEvent(
        id=uuid4(),
        tenant_id=tenant_id,
        action_id=action_id,
        event_type="QUARANTINE_GATE_RELEASED",
        payload_hash=bundle_hash,
        platform_signature=f"sha256-bundle:{event_sig_digest}",
        created_at=now,
    )
    session.add(pending_event)

    await session.flush()
    logger.info(
        "Successfully released quarantined dispatch gate for action %s (from %s to IDLE) "
        "via verified 4-part independent evidence bundle.",
        action_id,
        prev_state,
    )

    return GateReleaseOutcome(
        released=True,
        action_id=action_id,
        previous_gate_state=prev_state,
        new_gate_state=GateState.IDLE.value,
        reconciled_at=now,
        audit_summary=audit_summary,
    )


__all__ = [
    "CredentialAuthorityUnavailableError",
    "CredentialContainmentEvidence",
    "CredentialContainmentMissingError",
    "ExternalAdapterVerificationError",
    "GateReleaseEvidenceBundle",
    "GateReleaseOutcome",
    "HardProcessTerminationEvidence",
    "IsolationType",
    "LiveNetworkIsolationEvidence",
    "NodeStonithEvidence",
    "ProxyNetworkEnvironmentNotIsolatedError",
    "TargetReconciliationEvidence",
    "TargetReconciliationStateMismatchError",
    "TransactionalAuditEvidence",
    "UnauthorizedQuarantineReleaseError",
    "verify_and_release_quarantined_gate",
    "verify_cilium_isolation_receipt",
    "verify_credential_revocation_receipt",
    "verify_host_termination_receipt",
    "verify_node_stonith_receipt",
    "verify_operator_reconciliation_signature",
    "verify_target_reconciliation_receipt",
]
