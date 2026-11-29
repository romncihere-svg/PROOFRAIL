"""PROOFRAIL Verification Schema Models (verification.*).

Out-of-band verification probes detecting target ground truth and state anomalies.
"""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from proofrail.infrastructure.database.base import Base


class VerificationProbe(Base):
    """Independent Phase 2 verification probe recording observed target system ground truth."""

    __tablename__ = "verification_probes"
    __table_args__ = (
        UniqueConstraint("action_id", "probe_number", name="uq_action_probe"),
        {"schema": "verification"},
    )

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
    probe_number: Mapped[int] = mapped_column(Integer, nullable=False)
    verification_mode: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )  # DIRECT_QUERY, POLLING, WEBHOOK_ATTESTATION, UNVERIFIABLE_ATTESTATION
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
    )  # PENDING, MATCHED, MISMATCH, TIMEOUT, ERROR
    probe_query: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    observed_state: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    assertion_passed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    probed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False)
