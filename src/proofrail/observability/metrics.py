"""Prometheus Metrics Registry and `/metrics` Scrape Endpoint."""

from fastapi import APIRouter, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

ACTION_PROPOSALS_TOTAL = Counter(
    "proofrail_action_proposals_total",
    "Total action proposals processed by outcome",
    ["effect", "status"],
)

POLICY_DECISIONS_TOTAL = Counter(
    "proofrail_policy_decisions_total",
    "Total CEL policy evaluations by verdict",
    ["effect"],
)

APPROVAL_DECISIONS_TOTAL = Counter(
    "proofrail_approval_decisions_total",
    "Total HITL approval decisions recorded",
    ["decision"],
)

DISPATCH_OUTCOMES_TOTAL = Counter(
    "proofrail_dispatch_outcomes_total",
    "Total controlled egress dispatch outcomes",
    ["outcome"],
)

VERIFICATION_RESULTS_TOTAL = Counter(
    "proofrail_verification_results_total",
    "Total Phase 2 out-of-band verification outcomes",
    ["verification_status", "phantom"],
)

QUARANTINE_EVENTS_TOTAL = Counter(
    "proofrail_quarantine_events_total",
    "Total Tier-3 quarantine engagements and resolutions",
    ["action"],
)

EVIDENCE_DISCOVERY_FAILURES_TOTAL = Counter(
    "proofrail_evidence_discovery_failures_total",
    "Total failures in durable evidence tenant discovery",
    ["reason"],
)

EVIDENCE_DISCOVERY_CONSECUTIVE_FAILURES = Gauge(
    "proofrail_evidence_discovery_consecutive_failures",
    "Current consecutive failures in evidence tenant discovery",
)

EVIDENCE_HOURLY_SEALS_TOTAL = Counter(
    "proofrail_evidence_hourly_seals_total",
    "Total durable hourly Merkle root rollups completed",
)

INGRESS_LATENCY_SECONDS = Histogram(
    "proofrail_ingress_latency_seconds",
    "End-to-end ingress latency histogram",
    ["endpoint"],
)

router = APIRouter(tags=["Observability"])


@router.get("/metrics", include_in_schema=False)
async def prometheus_metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
