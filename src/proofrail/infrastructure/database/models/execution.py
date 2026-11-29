"""PROOFRAIL Execution Schema Models (execution.*).

Authoritative fencing coordination, action states, attempts, dispatch gates, egress journaling, and transactional outbox.
"""

from datetime import UTC, datetime
from typing import Any, Optional
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from proofrail.infrastructure.database.base import Base


class FencingCoordination(Base):
    """Authoritative transactionally-updated fencing counters.

    Includes the global cluster counter ('global_action_fencing') and per-action rows ('action:{action_id}').
    """

    __tablename__ = "fencing_coordination"
    __table_args__ = {"schema": "execution"}

    counter_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    current_token: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    cursor_tenant_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=True,
        default=None,
    )
    last_reseeded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )


class Action(Base):
    """Core proposed action lifecycle record governed by authoritative fencing and idempotency."""

    __tablename__ = "actions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "operation_id", name="uq_actions_tenant_operation"),
        UniqueConstraint("tenant_id", "invocation_id", name="uq_actions_tenant_invocation"),
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_tenant_idempotency"),
        UniqueConstraint("tenant_id", "id", name="uq_actions_tenant_id"),
        {"schema": "execution"},
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    environment_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.environments.id", ondelete="RESTRICT"),
        nullable=False,
    )
    agent_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.agents.id", ondelete="RESTRICT"),
        nullable=False,
    )
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    invocation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operation_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=False,
    )  # UUIDv7 generated authoritatively by Ingress Handler
    action_type: Mapped[str] = mapped_column(String(128), nullable=False)
    target_system: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(64), nullable=False, default="PROPOSED")
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    worker_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    worker_instance_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    fingerprint_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=2, server_default="1"
    )
    sanitizer_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    request_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    authorization_ref: Mapped[str | None] = mapped_column(String(256), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dispatched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_fencing_token: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    sanitized_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    wire_payload_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    ephemeral_vault_uri: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    expected_outcome: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    sanitized_expected_outcome: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    correlation_id: Mapped[str] = mapped_column(String(255), nullable=False)
    temporal_workflow_id: Mapped[str | None] = mapped_column(
        String(255), nullable=True, unique=True
    )
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    failure_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    attempts: Mapped[list["ActionAttempt"]] = relationship(
        "ActionAttempt",
        back_populates="action",
        cascade="all, delete-orphan",
        primaryjoin="and_(Action.tenant_id == ActionAttempt.tenant_id, Action.id == ActionAttempt.action_id)",
    )
    dispatch_gate: Mapped[Optional["ActionDispatchGate"]] = relationship(
        "ActionDispatchGate",
        back_populates="action",
        uselist=False,
        cascade="all, delete-orphan",
        primaryjoin="and_(Action.tenant_id == ActionDispatchGate.tenant_id, Action.id == ActionDispatchGate.action_id)",
    )
    egress_entries: Mapped[list["EgressJournal"]] = relationship(
        "EgressJournal",
        back_populates="action",
        cascade="all, delete-orphan",
        primaryjoin="and_(Action.tenant_id == EgressJournal.tenant_id, Action.id == EgressJournal.action_id)",
    )
    outbox_item: Mapped[Optional["DispatchOutbox"]] = relationship(
        "DispatchOutbox",
        back_populates="action",
        uselist=False,
        cascade="all, delete-orphan",
        primaryjoin="and_(Action.tenant_id == DispatchOutbox.tenant_id, Action.id == DispatchOutbox.action_id)",
    )
    authorization_evidence: Mapped[Optional["AuthorizationEvidence"]] = relationship(
        "AuthorizationEvidence",
        back_populates="action",
        uselist=False,
        primaryjoin="and_(Action.tenant_id == AuthorizationEvidence.tenant_id, Action.id == AuthorizationEvidence.action_id)",
    )
    protected_payload: Mapped[Optional["ProtectedDispatchPayload"]] = relationship(
        "ProtectedDispatchPayload",
        back_populates="action",
        uselist=False,
        cascade="all, delete-orphan",
        primaryjoin="and_(Action.tenant_id == ProtectedDispatchPayload.tenant_id, Action.id == ProtectedDispatchPayload.action_id)",
        lazy="noload",
    )


class ProtectedDispatchPayload(Base):
    """Protected execution payload and expected outcome isolated behind dispatcher role boundary."""

    __tablename__ = "protected_dispatch_payloads"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "action_id", name="pk_protected_dispatch_payloads"),
        ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_protected_dispatch_payloads_tenant_action",
            ondelete="CASCADE",
        ),
        {"schema": "execution"},
    )

    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    action_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=False,
    )
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    raw_expected_outcome: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    action: Mapped["Action"] = relationship(
        "Action",
        back_populates="protected_payload",
        primaryjoin="and_(ProtectedDispatchPayload.tenant_id == Action.tenant_id, ProtectedDispatchPayload.action_id == Action.id)",
    )


class DispatchOutbox(Base):
    """Transactional outbox record coupled to an action execution."""

    __tablename__ = "dispatch_outbox"
    __table_args__ = (
        UniqueConstraint("tenant_id", "action_id", name="uq_dispatch_outbox_tenant_action"),
        ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_dispatch_outbox_tenant_action",
            ondelete="CASCADE",
        ),
        {"schema": "execution"},
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    action_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=False,
    )
    fencing_token: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="UNAUTHORIZED")
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    next_attempt_after: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    action: Mapped["Action"] = relationship(
        "Action",
        back_populates="outbox_item",
        primaryjoin="and_(DispatchOutbox.tenant_id == Action.tenant_id, DispatchOutbox.action_id == Action.id)",
    )


class ActionAttempt(Base):
    """Discrete execution attempt record for an action."""

    __tablename__ = "action_attempts"
    __table_args__ = (
        UniqueConstraint("action_id", "attempt_number", name="uq_action_attempt"),
        ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_action_attempts_tenant_action",
            ondelete="CASCADE",
        ),
        {"schema": "execution"},
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    action_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=False,
    )
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False)
    worker_instance_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    fencing_token: Mapped[int] = mapped_column(BigInteger, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    http_status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sanitizer_version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default="1",
    )
    sanitized_request_headers: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    sanitized_request: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    sanitized_response_headers: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    sanitized_response: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    wire_payload_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    ephemeral_vault_uri: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    completed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    action: Mapped["Action"] = relationship(
        "Action",
        back_populates="attempts",
        primaryjoin="and_(ActionAttempt.tenant_id == Action.tenant_id, ActionAttempt.action_id == Action.id)",
    )


class ActionDispatchGate(Base):
    """Durable per-action dispatch gate coordinating dispatch authorization with fence registration."""

    __tablename__ = "action_dispatch_gates"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_action_dispatch_gates_tenant_action",
            ondelete="CASCADE",
        ),
        {"schema": "execution"},
    )

    action_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
    )
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    gate_state: Mapped[str] = mapped_column(String(32), nullable=False, default="IDLE")
    active_fencing_token: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    active_journal_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), nullable=True)
    active_proxy_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    gate_acquired_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    heartbeat_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    action: Mapped["Action"] = relationship(
        "Action",
        back_populates="dispatch_gate",
        primaryjoin="and_(ActionDispatchGate.tenant_id == Action.tenant_id, ActionDispatchGate.action_id == Action.id)",
    )


class EgressJournal(Base):
    """Durable egress journal tracking every outbound transmission across discrete states."""

    __tablename__ = "egress_journal"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_egress_journal_tenant_action",
            ondelete="CASCADE",
        ),
        {"schema": "execution"},
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    action_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=False,
    )
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    fencing_token: Mapped[int] = mapped_column(BigInteger, nullable=False)
    operation_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    target_endpoint: Mapped[str] = mapped_column(String(512), nullable=False)
    payload_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ADMITTED")
    proxy_id: Mapped[str] = mapped_column(String(64), nullable=False)
    dispatched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    action: Mapped["Action"] = relationship(
        "Action",
        back_populates="egress_entries",
        primaryjoin="and_(EgressJournal.tenant_id == Action.tenant_id, EgressJournal.action_id == Action.id)",
    )


class AuthorizationEvidence(Base):
    """Immutable authoritative cryptographic authorization evidence for executed actions."""

    __tablename__ = "authorization_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_auth_evidence_tenant_action",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["nonce"],
            ["identity.consumed_assertion_nonces.nonce"],
            name="fk_auth_evidence_consumed_nonce",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("tenant_id", "action_id", name="uq_auth_evidence_action"),
        {"schema": "execution"},
    )

    reference: Mapped[str] = mapped_column(String(256), primary_key=True)
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    action_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    caller_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    operation_digest: Mapped[str] = mapped_column(Text, nullable=False)
    authorized_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    action: Mapped["Action"] = relationship(
        "Action",
        back_populates="authorization_evidence",
        primaryjoin="and_(Action.tenant_id == AuthorizationEvidence.tenant_id, Action.id == AuthorizationEvidence.action_id)",
    )


class EgressCredential(Base):
    """Durable credential lease and revocation record persisting across proxy restarts (P0-08)."""

    __tablename__ = "egress_credentials"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_egress_credentials_tenant_action",
            ondelete="CASCADE",
        ),
        {"schema": "execution"},
    )

    journal_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    action_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    provider_id: Mapped[str] = mapped_column(String(128), nullable=False)
    credential_scope: Mapped[str] = mapped_column(String(256), nullable=False)
    lease_id: Mapped[str] = mapped_column(String(256), nullable=False)
    authority_id: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_receipt: Mapped[str | None] = mapped_column(Text, nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
