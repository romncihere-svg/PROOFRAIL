"""PROOFRAIL Evidence Schema Models (evidence.*).

Two-stream evidence staging, chained cryptographic ledger, Merkle anchors, and destroyable crypto-shredding keys.
"""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from proofrail.infrastructure.database.base import Base


class PendingEvent(Base):
    """High-throughput unbatched event staging table protecting tenant sequential chains."""

    __tablename__ = "pending_events"
    __table_args__ = {"schema": "evidence"}

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    action_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    platform_signature: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )


class EvidenceRecord(Base):
    """Cryptographically chained append-only audit record partitioned by created_at."""

    __tablename__ = "evidence_records"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "created_at", "id", name="pk_evidence_records"),
        {"schema": "evidence", "postgresql_partition_by": "RANGE (created_at)"},
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        default=uuid4,
    )
    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    action_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    sequence_number: Mapped[int] = mapped_column(BigInteger, nullable=False)
    prev_block_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    block_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    platform_signature: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )


class MerkleAnchor(Base):
    """Batched Merkle tree root signed by Cloud HSM / Vault and exported to WORM storage."""

    __tablename__ = "merkle_anchors"
    __table_args__ = {"schema": "evidence"}

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    tenant_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    key_version: Mapped[str] = mapped_column(String(32), nullable=False, default="v1")
    start_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    end_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    total_events: Mapped[int] = mapped_column(Integer, nullable=False)
    signed_manifest_uri: Mapped[str] = mapped_column(String(1024), nullable=False)
    signature: Mapped[str] = mapped_column(String(512), nullable=False)
    anchor_scope: Mapped[str] = mapped_column(String(16), nullable=False, default="MICRO_BATCH")
    anchored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )


class EphemeralVaultKey(Base):
    """Per-record crypto-shredding key registry tracking two-stage erasure lifecycle."""

    __tablename__ = "ephemeral_vault_keys"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "action_id", "attempt_number", name="uq_ephemeral_vault_record"
        ),
        {"schema": "evidence"},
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
        ForeignKey("execution.actions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    kms_key_path: Mapped[str] = mapped_column(String(512), nullable=False)
    s3_uri: Mapped[str] = mapped_column(String(1024), nullable=False)
    iv: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    auth_tag: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    erasure_stage: Mapped[str] = mapped_column(String(64), nullable=False, default="ACTIVE")
    # Enum: ACTIVE, ACTIVE_SYSTEM_ERASURE_COMPLETE, PERMANENT_CRYPTOGRAPHIC_DESTRUCTION
    is_shredded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    active_erasure_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    backup_retention_expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    permanent_destruction_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )


class AdapterIdentity(Base):
    """Independently provisioned public-key identity for external evidence adapters & operators (P0-07)."""

    __tablename__ = "adapter_identities"
    __table_args__ = {"schema": "evidence"}

    identity_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    adapter_kind: Mapped[str] = mapped_column(String(64), nullable=False)
    allowed_event_types: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False, default="Ed25519")
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    bound_operator_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )


class ConsumedEvidenceReceipt(Base):
    """Anti-replay ledger of consumed external evidence receipts under forced tenant RLS (P0-07)."""

    __tablename__ = "consumed_receipts"
    __table_args__ = {"schema": "evidence"}

    receipt_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="RESTRICT"),
        nullable=False,
    )
    action_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    journal_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    identity_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("evidence.adapter_identities.identity_id", ondelete="RESTRICT"),
        nullable=False,
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    receipt_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
