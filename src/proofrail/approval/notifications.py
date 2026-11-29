"""Approval Notification Dispatchers (Dashboard SSE, Webhooks, Slack/Teams payloads)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

import httpx

from proofrail.core.logging import get_logger

logger = get_logger(__name__)


@dataclass(frozen=True)
class ApprovalNotification:
    """Structured notification payload emitted when an action suspends in PENDING_APPROVAL."""

    approval_request_id: UUID
    action_id: UUID
    tenant_id: UUID
    action_type: str
    target_system: str
    risk_score: float
    approver_roles: tuple[str, ...]
    reason: str


class NotificationSink(Protocol):
    """Pluggable asynchronous approval notification sink."""

    async def notify(self, notification: ApprovalNotification) -> None: ...


class WebhookNotificationSink:
    """Delivers Slack/Teams/Webhook JSON notifications on approval creation."""

    def __init__(self, webhook_url: str, timeout_seconds: float = 3.0) -> None:
        self.webhook_url = webhook_url
        self.timeout_seconds = timeout_seconds

    async def notify(self, notification: ApprovalNotification) -> None:
        payload = {
            "event": "proofrail.approval_requested",
            "approval_request_id": str(notification.approval_request_id),
            "action_id": str(notification.action_id),
            "tenant_id": str(notification.tenant_id),
            "action_type": notification.action_type,
            "target_system": notification.target_system,
            "risk_score": notification.risk_score,
            "approver_roles": list(notification.approver_roles),
            "reason": notification.reason,
        }
        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            resp = await client.post(self.webhook_url, json=payload)
            resp.raise_for_status()


class ApprovalNotificationDispatcher:
    """Dispatches HITL notifications reliably without failing the underlying DB transaction."""

    def __init__(self, sinks: list[NotificationSink] | None = None) -> None:
        self._sinks: list[NotificationSink] = sinks or []
        self.sent_events: list[ApprovalNotification] = []

    def add_sink(self, sink: NotificationSink) -> None:
        self._sinks.append(sink)

    async def dispatch(self, notification: ApprovalNotification) -> None:
        self.sent_events.append(notification)
        for sink in self._sinks:
            try:
                await sink.notify(notification)
            except Exception as exc:
                logger.warning("Approval notification sink delivery failed: %s", exc)
