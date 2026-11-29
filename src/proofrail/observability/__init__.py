"""PROOFRAIL Observability (OpenTelemetry W3C TraceContext + Prometheus Metrics)."""

from proofrail.observability.metrics import (
    ACTION_PROPOSALS_TOTAL,
    APPROVAL_DECISIONS_TOTAL,
    DISPATCH_OUTCOMES_TOTAL,
    EVIDENCE_DISCOVERY_CONSECUTIVE_FAILURES,
    EVIDENCE_DISCOVERY_FAILURES_TOTAL,
    EVIDENCE_HOURLY_SEALS_TOTAL,
    INGRESS_LATENCY_SECONDS,
    POLICY_DECISIONS_TOTAL,
    QUARANTINE_EVENTS_TOTAL,
    VERIFICATION_RESULTS_TOTAL,
)
from proofrail.observability.metrics import (
    router as metrics_router,
)
from proofrail.observability.telemetry import (
    TelemetryAndMetricsMiddleware,
    TelemetryConfigurationError,
    extract_trace_context,
    get_tracer,
    inject_trace_context,
    setup_telemetry,
)

__all__ = [
    "ACTION_PROPOSALS_TOTAL",
    "APPROVAL_DECISIONS_TOTAL",
    "DISPATCH_OUTCOMES_TOTAL",
    "EVIDENCE_DISCOVERY_CONSECUTIVE_FAILURES",
    "EVIDENCE_DISCOVERY_FAILURES_TOTAL",
    "EVIDENCE_HOURLY_SEALS_TOTAL",
    "INGRESS_LATENCY_SECONDS",
    "POLICY_DECISIONS_TOTAL",
    "QUARANTINE_EVENTS_TOTAL",
    "VERIFICATION_RESULTS_TOTAL",
    "TelemetryAndMetricsMiddleware",
    "TelemetryConfigurationError",
    "extract_trace_context",
    "get_tracer",
    "inject_trace_context",
    "metrics_router",
    "setup_telemetry",
]
