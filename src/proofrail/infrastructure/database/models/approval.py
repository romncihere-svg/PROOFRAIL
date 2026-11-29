"""PROOFRAIL Approval Schema Models (approval.*).

Human-in-the-loop approvals and multi-party voting records.
"""

from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from proofrail.infrastructure.database.base import Base


class ApprovalRequest(Base):
    """Pending human approval request required by policy before mutation execution."""

    __tablename__ = "approval_requests"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "action_id"],
            ["execution.actions.tenant_id", "execution.actions.id"],
            name="fk_approval_requests_tenant_action",
            ondelete="CASCADE",
        ),
        {"schema": "approval"},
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
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    required_approvals: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    approver_roles: Mapped[list[str]] = mapped_column(
        JSONB,
        nullable=False,
        default=lambda: ["admin", "security_lead"],
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    votes: Mapped[list["ApprovalVote"]] = relationship(
        "ApprovalVote",
        back_populates="approval_request",
        cascade="all, delete-orphan",
    )


class ApprovalVote(Base):
    """Individual human approver vote and signature record."""

    __tablename__ = "approval_votes"
    __table_args__ = (
        UniqueConstraint("approval_request_id", "user_id", name="uq_approval_user_vote"),
        {"schema": "approval"},
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )
    approval_request_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("approval.approval_requests.id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("identity.users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    decision: Mapped[str] = mapped_column(String(32), nullable=False)  # APPROVE, REJECT
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    signature: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    approval_request: Mapped["ApprovalRequest"] = relationship(
        "ApprovalRequest", back_populates="votes"
    )
