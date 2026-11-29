"""TEST DOUBLES ONLY: Independent Ed25519 Adapter & Operator Signing Keypairs for Egress Tests.

Explicit Honest Distinction (P0-07):
- In production, private signing keys reside exclusively inside external infrastructure
  daemons (host agent, Cilium agent, BMC controller, Vault Credential Authority, Phase-2 probe
  verifier, and hardware operator keys). PROOFRAIL verification code ONLY receives public keys.
- These test doubles generate asymmetric Ed25519 keypairs strictly in the test suite so tests
  verify real cryptographic receipt verification, identity scoping, revocation, expiry, and replay
  rejection WITHOUT sharing application SECRET_KEY or symmetric helpers.
"""

from __future__ import annotations

import base64
import secrets
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.egress.authority import (
    EvidenceAuthorityRegistry,
    EvidenceEventType,
    EvidenceSignerIdentity,
    build_canonical_receipt_payload,
    default_evidence_authority,
)
from proofrail.infrastructure.database.models.evidence import AdapterIdentity


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class SyntheticEd25519Signer:
    """Test double simulating an independent external daemon/operator holding a private Ed25519 key."""

    def __init__(
        self,
        *,
        identity_id: str,
        adapter_kind: str,
        allowed_event_types: frozenset[str],
        bound_operator_id: str | None = None,
        status: str = "ACTIVE",
        expires_at: datetime | None = None,
    ) -> None:
        self.identity_id = identity_id
        self.adapter_kind = adapter_kind
        self.allowed_event_types = allowed_event_types
        self.bound_operator_id = bound_operator_id
        self.status = status
        self.expires_at = expires_at
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key_pem = (
            self.private_key.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("utf-8")
        )

    def to_public_identity(self) -> EvidenceSignerIdentity:
        """Export strictly the public-key descriptor (never private key material)."""
        return EvidenceSignerIdentity(
            identity_id=self.identity_id,
            adapter_kind=self.adapter_kind,
            allowed_event_types=self.allowed_event_types,
            public_key_pem=self.public_key_pem,
            bound_operator_id=self.bound_operator_id,
            status=self.status,
            expires_at=self.expires_at,
        )

    async def persist_public_key_to_db(self, session: AsyncSession) -> None:
        """Upsert this signer's public key identity in evidence.adapter_identities."""
        existing = (
            await session.execute(
                select(AdapterIdentity).where(AdapterIdentity.identity_id == self.identity_id)
            )
        ).scalar_one_or_none()
        if existing is None:
            session.add(
                AdapterIdentity(
                    identity_id=self.identity_id,
                    adapter_kind=self.adapter_kind,
                    allowed_event_types=sorted(self.allowed_event_types),
                    algorithm="Ed25519",
                    public_key_pem=self.public_key_pem,
                    bound_operator_id=self.bound_operator_id,
                    status=self.status,
                    expires_at=self.expires_at,
                )
            )
        else:
            existing.public_key_pem = self.public_key_pem
            existing.allowed_event_types = sorted(self.allowed_event_types)
            existing.bound_operator_id = self.bound_operator_id
            existing.status = self.status
            existing.expires_at = self.expires_at
            existing.revoked_at = None if self.status == "ACTIVE" else existing.revoked_at
        await session.flush()

    def sign_receipt(
        self,
        *,
        prefix: str,
        event_type: str,
        tenant_id: UUID,
        action_id: UUID,
        journal_id: UUID,
        fencing_token: int,
        proxy_id: str,
        timestamp: datetime,
        claims: dict[str, Any],
        nonce: str | None = None,
    ) -> str:
        """Produce a domain-separated Ed25519 receipt string verifiable solely by public key."""
        nonce_val = nonce or secrets.token_urlsafe(12)
        payload = build_canonical_receipt_payload(
            event_type=event_type,
            adapter_identity=self.identity_id,
            tenant_id=tenant_id,
            action_id=action_id,
            journal_id=journal_id,
            fencing_token=fencing_token,
            proxy_id=proxy_id,
            timestamp=timestamp,
            nonce=nonce_val,
            claims=claims,
        )
        sig = self.private_key.sign(payload)
        return f"{prefix}.{nonce_val}.{_b64url_encode(sig)}"


class TestAdapterDoubleSuite:
    """Provisioned set of independent test-double adapter signers + operator registrar."""

    def __init__(self, registry: EvidenceAuthorityRegistry | None = None) -> None:
        self.registry = registry or default_evidence_authority
        self.host = SyntheticEd25519Signer(
            identity_id="host-termination-daemon-v1",
            adapter_kind="host_termination",
            allowed_event_types=frozenset({EvidenceEventType.HOST_TERMINATION}),
        )
        self.cilium = SyntheticEd25519Signer(
            identity_id="cilium-ebpf-agent-v1",
            adapter_kind="cilium_ebpf",
            allowed_event_types=frozenset({EvidenceEventType.CILIUM_ISOLATION}),
        )
        self.stonith = SyntheticEd25519Signer(
            identity_id="ipmi-bmc-fence-v1",
            adapter_kind="node_stonith",
            allowed_event_types=frozenset({EvidenceEventType.NODE_STONITH}),
        )
        self.cred = SyntheticEd25519Signer(
            identity_id="credential-authority-v1",
            adapter_kind="credential_authority",
            allowed_event_types=frozenset({EvidenceEventType.CRED_REVOKED}),
        )
        self.probe = SyntheticEd25519Signer(
            identity_id="phase2-probe-verifier-v1",
            adapter_kind="target_probe",
            allowed_event_types=frozenset({EvidenceEventType.TARGET_PROBE}),
        )
        self._operators: dict[str, SyntheticEd25519Signer] = {}

    def register_all_public_keys(self) -> None:
        """Register ONLY public keys in the verifier registry (never private keys)."""
        for signer in (self.host, self.cilium, self.stonith, self.cred, self.probe):
            self.registry.register_identity(signer.to_public_identity())

    async def persist_all_public_keys(self, session: AsyncSession) -> None:
        """Persist public keys into evidence.adapter_identities."""
        for signer in (self.host, self.cilium, self.stonith, self.cred, self.probe):
            await signer.persist_public_key_to_db(session)
        for op_signer in self._operators.values():
            await op_signer.persist_public_key_to_db(session)

    def get_or_create_operator_signer(self, operator_id: str) -> SyntheticEd25519Signer:
        """Create and register an independent Ed25519 public key bound to operator_id."""
        key_id = f"operator:{operator_id}"
        signer = self._operators.get(key_id)
        if signer is None:
            signer = SyntheticEd25519Signer(
                identity_id=key_id,
                adapter_kind="operator_reconcile",
                allowed_event_types=frozenset({EvidenceEventType.OPERATOR_RECONCILE}),
                bound_operator_id=operator_id,
            )
            self._operators[key_id] = signer
        self.registry.register_identity(signer.to_public_identity())
        return signer


def install_test_double_authorities(
    registry: EvidenceAuthorityRegistry | None = None,
) -> TestAdapterDoubleSuite:
    """Register baseline test-double Ed25519 adapter public keys into verifier registry."""
    suite = TestAdapterDoubleSuite(registry=registry or default_evidence_authority)
    suite.register_all_public_keys()
    return suite


def sign_host_termination_double(
    suite: TestAdapterDoubleSuite,
    *,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    pid: int,
    verified_at: datetime,
    pod_status: str = "Terminated",
) -> str:
    return suite.host.sign_receipt(
        prefix="host-term-v2",
        event_type=EvidenceEventType.HOST_TERMINATION,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=verified_at,
        claims={
            "pid": pid,
            "pid_exited": True,
            "cgroup_deleted": True,
            "pod_status": pod_status,
        },
    )


def sign_cilium_isolation_double(
    suite: TestAdapterDoubleSuite,
    *,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    pod_uid: str,
    cep_id: str,
    boundary_drop_count: int,
    verified_at: datetime,
) -> str:
    return suite.cilium.sign_receipt(
        prefix="cilium-ebpf-v2",
        event_type=EvidenceEventType.CILIUM_ISOLATION,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=verified_at,
        claims={
            "pod_uid": pod_uid,
            "cep_id": cep_id,
            "ebpf_quarantined": True,
            "forward_drop_active": True,
            "conntrack_flushed": True,
            "tcp_rst_injected": True,
            "boundary_drop_count": boundary_drop_count,
        },
    )


def sign_credential_revocation_double(
    suite: TestAdapterDoubleSuite,
    *,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    lease_id_or_token_ref: str,
    revoked_at: datetime,
) -> str:
    return suite.cred.sign_receipt(
        prefix="cred-rev-v2",
        event_type=EvidenceEventType.CRED_REVOKED,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=revoked_at,
        claims={
            "lease_id_or_oauth_token_ref": lease_id_or_token_ref,
            "revoked": True,
        },
    )


def sign_target_reconciliation_double(
    suite: TestAdapterDoubleSuite,
    *,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    probe_type: str,
    verified_at: datetime,
) -> str:
    return suite.probe.sign_receipt(
        prefix="probe-digest-v2",
        event_type=EvidenceEventType.TARGET_PROBE,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=verified_at,
        claims={"probe_type": probe_type, "target_state_unmutated": True},
    )


def sign_operator_reconciliation_double(
    suite: TestAdapterDoubleSuite,
    *,
    tenant_id: UUID,
    action_id: UUID,
    journal_id: UUID,
    fencing_token: int,
    proxy_id: str,
    operator_id: str,
    operator_role: str,
    reason: str,
    authorized_at: datetime,
) -> str:
    op_signer = suite.get_or_create_operator_signer(operator_id)
    return op_signer.sign_receipt(
        prefix="op-sig-v2",
        event_type=EvidenceEventType.OPERATOR_RECONCILE,
        tenant_id=tenant_id,
        action_id=action_id,
        journal_id=journal_id,
        fencing_token=fencing_token,
        proxy_id=proxy_id,
        timestamp=authorized_at,
        claims={
            "operator_or_system_id": operator_id,
            "operator_role": operator_role,
            "reason": reason,
        },
    )


def fixed_timestamp_now() -> datetime:
    return datetime.now(UTC)
