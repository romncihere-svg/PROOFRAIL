"""PROOFRAIL structured logging architecture.

Emits structured JSON logs containing correlation IDs and tenant IDs in non-development
environments, with readable colored console formatting in local development.
"""

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

from proofrail.core.context import get_correlation_id, get_current_tenant_id
from proofrail.core.sanitizer import (
    REDACTED_SENTINEL,
    is_sensitive_key,
    sanitize_payload,
    sanitize_text,
)

STANDARD_LOG_RECORD_KEYS: frozenset[str] = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
        "message",
        "extra",
    }
)


def _extract_and_sanitize_record_extra(record: logging.LogRecord) -> dict[str, Any]:
    """Extract and recursively sanitize extra structured attributes from a LogRecord."""
    extra_data: dict[str, Any] = {}

    # Check explicit extra dictionary
    extra = getattr(record, "extra", None)
    if isinstance(extra, dict):
        extra_data.update(sanitize_payload(extra))

    # Check direct LogRecord attributes added via extra={"key": "val"}
    for k, v in record.__dict__.items():
        if k not in STANDARD_LOG_RECORD_KEYS and not k.startswith("_"):
            if is_sensitive_key(k):
                extra_data[k] = REDACTED_SENTINEL
            elif isinstance(v, (dict, list)):
                extra_data[k] = sanitize_payload(v)
            elif isinstance(v, str):
                extra_data[k] = sanitize_text(v)
            else:
                extra_data[k] = v

    return extra_data


class JSONFormatter(logging.Formatter):
    """Custom JSON log formatter enriching entries with context variables."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": sanitize_text(record.getMessage()),
            "module": record.module,
            "line": record.lineno,
        }

        correlation_id = get_correlation_id()
        if correlation_id:
            log_entry["correlation_id"] = correlation_id

        tenant_id = get_current_tenant_id()
        if tenant_id:
            log_entry["tenant_id"] = str(tenant_id)

        if record.exc_info:
            log_entry["exception"] = sanitize_text(self.formatException(record.exc_info))

        # Include recursively sanitized custom extra attributes
        sanitized_extra = _extract_and_sanitize_record_extra(record)
        if sanitized_extra:
            log_entry.update(sanitized_extra)

        return json.dumps(log_entry, default=str)


class DevelopmentFormatter(logging.Formatter):
    """Clean human-readable console formatter for local developer environments."""

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created, tz=UTC).strftime("%H:%M:%S.%f")[:-3]
        cid = get_correlation_id()
        cid_str = f" [{cid[:8]}]" if cid else ""
        tenant = get_current_tenant_id()
        tid_str = f" (tenant:{str(tenant)[:8]})" if tenant else ""

        formatted_msg = f"{timestamp} | {record.levelname:<8} | {record.name}:{record.lineno}{cid_str}{tid_str} - {record.getMessage()}"
        sanitized_extra = _extract_and_sanitize_record_extra(record)
        if sanitized_extra:
            formatted_msg += f" | extra={json.dumps(sanitized_extra, default=str)}"
        if record.exc_info:
            formatted_msg += f"\n{self.formatException(record.exc_info)}"
        return sanitize_text(formatted_msg)


def configure_logging(level: str = "INFO", environment: str = "development") -> None:
    """Configure root and application loggers."""
    log_level = getattr(logging, level.upper(), logging.INFO)

    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)

    # Remove existing handlers
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setLevel(log_level)

    if environment.lower() in ("production", "staging"):
        stream_handler.setFormatter(JSONFormatter())
    else:
        stream_handler.setFormatter(DevelopmentFormatter())

    root_logger.addHandler(stream_handler)

    # Tone down noisy third-party loggers
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("asyncio").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Obtain a named logger instance."""
    return logging.getLogger(name)
