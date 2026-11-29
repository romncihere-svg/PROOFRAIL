"""Unit tests for structured logging and context enrichment."""

import json
import logging
from uuid import UUID

from proofrail.core.context import clear_context, set_correlation_id, set_current_tenant_id
from proofrail.core.logging import DevelopmentFormatter, JSONFormatter


def test_json_formatter_with_context() -> None:
    """Verify JSON log formatter extracts contextvars correlation and tenant IDs."""
    clear_context()
    set_correlation_id("test-corr-12345")
    set_current_tenant_id(UUID("00000000-1111-2222-3333-444455556666"))

    record = logging.LogRecord(
        name="test_logger",
        level=logging.INFO,
        pathname="test.py",
        lineno=42,
        msg="Test event message",
        args=(),
        exc_info=None,
    )

    formatter = JSONFormatter()
    formatted = formatter.format(record)
    parsed = json.loads(formatted)

    assert parsed["message"] == "Test event message"
    assert parsed["level"] == "INFO"
    assert parsed["correlation_id"] == "test-corr-12345"
    assert parsed["tenant_id"] == "00000000-1111-2222-3333-444455556666"
    assert "timestamp" in parsed

    clear_context()


def test_development_formatter() -> None:
    """Verify development console formatter contains essential attributes."""
    clear_context()
    set_correlation_id("dev-corr-999")
    record = logging.LogRecord(
        name="proofrail.dev",
        level=logging.WARNING,
        pathname="dev.py",
        lineno=10,
        msg="Warning check",
        args=(),
        exc_info=None,
    )
    formatter = DevelopmentFormatter()
    formatted = formatter.format(record)
    assert "WARNING" in formatted
    assert "Warning check" in formatted
    assert "dev-corr" in formatted
    clear_context()
