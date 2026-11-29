"""PROOFRAIL Human-in-the-Loop (HITL) Approvals Package."""

from proofrail.approval.notifications import (
    ApprovalNotification,
    ApprovalNotificationDispatcher,
    NotificationSink,
    WebhookNotificationSink,
)
from proofrail.approval.schemas import (
    ApprovalDecisionRequest,
    ApprovalRequestResponse,
    ApprovalVoteResponse,
)
from proofrail.approval.service import (
    ApprovalNotFoundError,
    ApprovalService,
    auto_authorize_action_from_policy,
    serialize_approval,
)

__all__ = [
    "ApprovalDecisionRequest",
    "ApprovalNotFoundError",
    "ApprovalNotification",
    "ApprovalNotificationDispatcher",
    "ApprovalRequestResponse",
    "ApprovalService",
    "ApprovalVoteResponse",
    "NotificationSink",
    "WebhookNotificationSink",
    "auto_authorize_action_from_policy",
    "serialize_approval",
]
