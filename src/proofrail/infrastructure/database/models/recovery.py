"""PROOFRAIL Recovery Schema Models (recovery.*).

3-Tier compensation reconciliation jobs and quarantined entities awaiting human operator exit.
"""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import DateTime, ForeignKey, ForeignKeyConstraint, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from proofrail.infrastructure.database.base import Base


class ReconciliationJob(Base):
    """3-Tier compensation execution record (SAFE_CLEANUP, GATED_COMPENSATION, QUARANTINE_AND_ISOLATE)."""

    __tablename__ = "reconciliation_jobs"
    __table_args__ = {"schema": "recovery"}

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    action_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("execution.actions.id", ondelete="CASCADE"),
        nullable=False,
    )
    trigger_reason: Mapped[str] = mapped_column(String(64), nullable=False)
    compensation_classification: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="QUARANTINE_AND_ISOLATE",
    )  # SAFE_CLEANUP, GATED_COMPENSATION, QUARANTINE_AND_ISOLATE
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="IN_PROGRESS")
    compensation_strategy: Mapped[str] = mapped_column(String(64), nullable=False)
    compensation_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    execution_result: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class QuarantinedEntity(Base):
    """Isolated stateful entity suspended in MANUAL_INTERVENTION_REQUIRED awaiting operator resolution."""

    __tablename__ = "quarantined_entities"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_quarantined_entities_tenant_action",
            ondelete="CASCADE",
        ),
        {"schema": "recovery"},
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    tenant_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    action_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=False,
    )
    entity_urn: Mapped[str] = mapped_column(String(255), nullable=False)
    quarantine_reason: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )  # VERIFICATION_TIMED_OUT, VERIFICATION_FAILED_DESTRUCTIVE, COMPENSATION_FAILED
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="QUARANTINED",
    )  # QUARANTINED, RESOLVED_REVERIFIED, RESOLVED_COMPENSATED, RESOLVED_MANUALLY
    resolved_by: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.users.id", ondelete="SET NULL"),
        nullable=True,
    )
    resolution_action: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )  # OPERATOR_REVERIFY, OPERATOR_COMPENSATE, OPERATOR_RECONCILE_MANUAL
    resolution_audit_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    quarantined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
