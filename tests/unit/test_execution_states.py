"""Unit tests for PROOFRAIL execution state machine and lifecycle transitions."""

import pytest

from proofrail.core.errors import InvalidStateTransitionError
from proofrail.execution.states import (
    ALLOWED_STATE_TRANSITIONS,
    TERMINAL_STATES,
    ActionStatus,
    validate_state_transition,
)


def test_terminal_states_have_zero_allowed_transitions() -> None:
    """Verify that all terminal states have an empty set of outgoing transitions."""
    for state in TERMINAL_STATES:
        allowed = ALLOWED_STATE_TRANSITIONS.get(state, set())
        assert allowed == set(), (
            f"Terminal state {state} has unexpected allowed transitions: {allowed}"
        )


def test_terminal_states_cannot_transition_to_any_state() -> None:
    """Verify validate_state_transition forbids moving out of terminal states."""
    for terminal in TERMINAL_STATES:
        for target in ActionStatus:
            if target == terminal:
                # Self-transition is a no-op
                validate_state_transition(terminal, target)
            else:
                with pytest.raises(InvalidStateTransitionError):
                    validate_state_transition(terminal, target)


def test_proposed_valid_transitions() -> None:
    """Verify PROPOSED can transition to AUTHORIZED, CANCELLED, and EXPIRED."""
    valid_targets = {ActionStatus.AUTHORIZED, ActionStatus.CANCELLED, ActionStatus.EXPIRED}
    for target in valid_targets:
        validate_state_transition(ActionStatus.PROPOSED, target)

    invalid_targets = set(ActionStatus) - valid_targets - {ActionStatus.PROPOSED}
    for target in invalid_targets:
        with pytest.raises(InvalidStateTransitionError):
            validate_state_transition(ActionStatus.PROPOSED, target)


def test_authorized_valid_transitions() -> None:
    """Verify AUTHORIZED can transition to QUEUED, DISPATCHING, CANCELLED, and EXPIRED."""
    valid_targets = {
        ActionStatus.QUEUED,
        ActionStatus.DISPATCHING,
        ActionStatus.CANCELLED,
        ActionStatus.EXPIRED,
    }
    for target in valid_targets:
        validate_state_transition(ActionStatus.AUTHORIZED, target)

    invalid_targets = set(ActionStatus) - valid_targets - {ActionStatus.AUTHORIZED}
    for target in invalid_targets:
        with pytest.raises(InvalidStateTransitionError):
            validate_state_transition(ActionStatus.AUTHORIZED, target)


def test_dispatching_valid_transitions() -> None:
    """Verify DISPATCHING can transition to DISPATCHED, SUCCEEDED, QUEUED, FAILED, UNKNOWN, CANCELLED, and EXPIRED."""
    valid_targets = {
        ActionStatus.DISPATCHED,
        ActionStatus.SUCCEEDED,
        ActionStatus.QUEUED,
        ActionStatus.FAILED,
        ActionStatus.UNKNOWN,
        ActionStatus.CANCELLED,
        ActionStatus.EXPIRED,
    }
    for target in valid_targets:
        validate_state_transition(ActionStatus.DISPATCHING, target)

    invalid_targets = set(ActionStatus) - valid_targets - {ActionStatus.DISPATCHING}
    for target in invalid_targets:
        with pytest.raises(InvalidStateTransitionError):
            validate_state_transition(ActionStatus.DISPATCHING, target)


def test_dispatched_valid_transitions() -> None:
    """Verify DISPATCHED can transition to AWAITING_VERIFICATION, SUCCEEDED, FAILED, and UNKNOWN."""
    valid_targets = {
        ActionStatus.AWAITING_VERIFICATION,
        ActionStatus.SUCCEEDED,
        ActionStatus.FAILED,
        ActionStatus.UNKNOWN,
    }
    for target in valid_targets:
        validate_state_transition(ActionStatus.DISPATCHED, target)

    invalid_targets = set(ActionStatus) - valid_targets - {ActionStatus.DISPATCHED}
    for target in invalid_targets:
        with pytest.raises(InvalidStateTransitionError):
            validate_state_transition(ActionStatus.DISPATCHED, target)


def test_unknown_ambiguous_reconciliation_transitions() -> None:
    """Verify UNKNOWN ambiguous outcome can transition to terminal SUCCEEDED or FAILED upon reconciliation."""
    validate_state_transition(ActionStatus.UNKNOWN, ActionStatus.SUCCEEDED)
    validate_state_transition(ActionStatus.UNKNOWN, ActionStatus.FAILED)

    prohibited = {
        ActionStatus.PROPOSED,
        ActionStatus.AUTHORIZED,
        ActionStatus.QUEUED,
        ActionStatus.DISPATCHING,
        ActionStatus.DISPATCHED,
        ActionStatus.AWAITING_VERIFICATION,
        ActionStatus.CANCELLED,
        ActionStatus.EXPIRED,
    }
    for target in prohibited:
        with pytest.raises(InvalidStateTransitionError):
            validate_state_transition(ActionStatus.UNKNOWN, target)


def test_self_transitions_are_permitted_as_no_ops() -> None:
    """Verify transitioning to the identical state is a valid no-op for all states."""
    for state in ActionStatus:
        validate_state_transition(state, state)
        validate_state_transition(state.value, state.value)
