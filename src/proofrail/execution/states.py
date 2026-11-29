"""PROOFRAIL Execution Lifecycle States and Transition Matrix.

Defines the durable state machine governing action execution, outbox dispatching,
and terminal lifecycle resolution.
"""

from enum import StrEnum

from proofrail.core.errors import InvalidStateTransitionError


class ActionStatus(StrEnum):
    """Authoritative execution lifecycle states."""

    PROPOSED = "PROPOSED"
    AUTHORIZED = "AUTHORIZED"
    QUEUED = "QUEUED"
    DISPATCHING = "DISPATCHING"
    DISPATCHED = "DISPATCHED"
    AWAITING_VERIFICATION = "AWAITING_VERIFICATION"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"


class OutboxStatus(StrEnum):
    """Authoritative transactional dispatch outbox statuses."""

    UNAUTHORIZED = "UNAUTHORIZED"
    PENDING = "PENDING"
    DISPATCHING = "DISPATCHING"
    PROCESSED = "PROCESSED"
    FAILED = "FAILED"
    AMBIGUOUS = "AMBIGUOUS"


# Matrix of permitted forward lifecycle state transitions
ALLOWED_STATE_TRANSITIONS: dict[ActionStatus, set[ActionStatus]] = {
    ActionStatus.PROPOSED: {
        ActionStatus.AUTHORIZED,
        ActionStatus.CANCELLED,
        ActionStatus.EXPIRED,
    },
    ActionStatus.AUTHORIZED: {
        ActionStatus.QUEUED,
        ActionStatus.DISPATCHING,
        ActionStatus.CANCELLED,
        ActionStatus.EXPIRED,
    },
    ActionStatus.QUEUED: {
        ActionStatus.DISPATCHING,
        ActionStatus.CANCELLED,
        ActionStatus.EXPIRED,
    },
    ActionStatus.DISPATCHING: {
        ActionStatus.DISPATCHED,
        ActionStatus.SUCCEEDED,
        ActionStatus.QUEUED,
        ActionStatus.FAILED,
        ActionStatus.UNKNOWN,
        ActionStatus.CANCELLED,
        ActionStatus.EXPIRED,
    },
    ActionStatus.DISPATCHED: {
        ActionStatus.AWAITING_VERIFICATION,
        ActionStatus.SUCCEEDED,
        ActionStatus.FAILED,
        ActionStatus.UNKNOWN,
    },
    ActionStatus.AWAITING_VERIFICATION: {
        ActionStatus.SUCCEEDED,
        ActionStatus.FAILED,
        ActionStatus.UNKNOWN,
    },
    ActionStatus.UNKNOWN: {
        ActionStatus.SUCCEEDED,
        ActionStatus.FAILED,
    },
    # Terminal states have zero allowed transitions
    ActionStatus.SUCCEEDED: set(),
    ActionStatus.FAILED: set(),
    ActionStatus.CANCELLED: set(),
    ActionStatus.EXPIRED: set(),
}

TERMINAL_STATES: set[ActionStatus] = {
    ActionStatus.SUCCEEDED,
    ActionStatus.FAILED,
    ActionStatus.CANCELLED,
    ActionStatus.EXPIRED,
}


def validate_state_transition(
    current: str | ActionStatus,
    target: str | ActionStatus,
    action_id: str | None = None,
) -> None:
    """Validate whether transitioning from current to target status is permitted.

    Permits self-transitions (no state change) for heartbeats and idempotent updates.
    Raises InvalidStateTransitionError if the transition is prohibited or the current
    state is terminal.
    """
    try:
        curr_enum = ActionStatus(current)
    except ValueError as err:
        raise InvalidStateTransitionError(str(current), str(target), action_id) from err

    try:
        target_enum = ActionStatus(target)
    except ValueError as err:
        raise InvalidStateTransitionError(str(current), str(target), action_id) from err

    # Self-transition is a no-op state change
    if curr_enum == target_enum:
        return

    # Check terminal state immutability
    if curr_enum in TERMINAL_STATES:
        raise InvalidStateTransitionError(
            curr_enum.value,
            target_enum.value,
            action_id,
        )

    # Check transition matrix
    allowed = ALLOWED_STATE_TRANSITIONS.get(curr_enum, set())
    if target_enum not in allowed:
        raise InvalidStateTransitionError(
            curr_enum.value,
            target_enum.value,
            action_id,
        )
