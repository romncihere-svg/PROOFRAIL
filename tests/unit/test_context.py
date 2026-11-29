"""Unit tests for contextvars execution context."""

from uuid import UUID

from proofrail.core.context import (
    clear_context,
    get_correlation_id,
    get_current_agent_id,
    get_current_tenant_id,
    set_correlation_id,
    set_current_agent_id,
    set_current_tenant_id,
)


def test_context_vars_lifecycle() -> None:
    """Verify context variable set, get, and clear behavior."""
    clear_context()
    assert get_correlation_id() is None
    assert get_current_tenant_id() is None
    assert get_current_agent_id() is None

    test_tid = UUID("12345678-1234-5678-1234-567812345678")
    test_aid = UUID("87654321-4321-8765-4321-876543210987")

    set_correlation_id("test-corr-abc")
    set_current_tenant_id(test_tid)
    set_current_agent_id(test_aid)

    assert get_correlation_id() == "test-corr-abc"
    assert get_current_tenant_id() == test_tid
    assert get_current_agent_id() == test_aid

    clear_context()
    assert get_correlation_id() is None
    assert get_current_tenant_id() is None
    assert get_current_agent_id() is None
