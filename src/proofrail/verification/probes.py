"""Out-of-Band Target State Prober (DIRECT_QUERY, POLLING, WEBHOOK_ATTESTATION, UNVERIFIABLE_ATTESTATION)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import random
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

import httpx

from proofrail.core.config import get_settings
from proofrail.core.logging import get_logger
from proofrail.core.sanitizer import sanitize_payload, sanitize_text
from proofrail.egress.capabilities import resolve_and_validate_destination
from proofrail.verification.predicates import evaluate_expected_outcome

logger = get_logger(__name__)


class VerificationMode(StrEnum):
    """Supported out-of-band ground-truth verification strategies."""

    DIRECT_QUERY = "DIRECT_QUERY"
    POLLING = "POLLING"
    WEBHOOK_ATTESTATION = "WEBHOOK_ATTESTATION"
    UNVERIFIABLE_ATTESTATION = "UNVERIFIABLE_ATTESTATION"


class ProbeStatus(StrEnum):
    """Database status values for verification.verification_probes."""

    PENDING = "PENDING"
    MATCHED = "MATCHED"
    MISMATCH = "MISMATCH"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"


@dataclass(frozen=True)
class ProbeConfig:
    """Scheduling, timeout, and strategy configuration for Phase 2 probes."""

    mode: VerificationMode = VerificationMode.DIRECT_QUERY
    probe_url: str | None = None
    probe_method: str = "GET"
    probe_headers: dict[str, str] = field(default_factory=dict)
    backoff_schedule_seconds: tuple[float, ...] = (2.0, 5.0, 15.0, 30.0)
    max_attempts: int = 4
    deadline_seconds: float = 60.0
    per_probe_timeout_seconds: float = 5.0
    jitter_fraction: float = 0.2
    webhook_secret: str | None = None
    webhook_payload: dict[str, Any] | None = None
    webhook_signature: str | None = None


@dataclass(frozen=True)
class SingleProbeAttempt:
    """Telemetry from one individual probe attempt."""

    probe_number: int
    status: ProbeStatus
    observed_state: dict[str, Any] | None
    assertion_passed: bool
    failure_reason: str | None
    latency_ms: int
    http_status_code: int | None = None


@dataclass(frozen=True)
class ProbeExecutionResult:
    """Aggregate result returned by TargetStateProber."""

    mode: VerificationMode
    final_status: ProbeStatus
    attempts: tuple[SingleProbeAttempt, ...]
    observed_state: dict[str, Any] | None
    failure_reason: str | None
    attested_unverified: bool = False


class TargetStateProber:
    """Executes out-of-band state probes with SSRF guards and exponential polling backoff."""

    def __init__(self, http_client: httpx.AsyncClient | None = None) -> None:
        self._injected_client = http_client

    async def execute_probe(
        self,
        *,
        expected_outcome: dict[str, Any],
        config: ProbeConfig,
    ) -> ProbeExecutionResult:
        """Execute configured verification strategy until match, definitive mismatch, or timeout."""
        if config.mode == VerificationMode.UNVERIFIABLE_ATTESTATION:
            attempt = SingleProbeAttempt(
                probe_number=1,
                status=ProbeStatus.MATCHED,
                observed_state={"attestation": "TRANSPORT_ONLY_UNVERIFIABLE"},
                assertion_passed=True,
                failure_reason="UNVERIFIABLE_ATTESTATION: Target provides no independent read API.",
                latency_ms=0,
            )
            return ProbeExecutionResult(
                mode=config.mode,
                final_status=ProbeStatus.MATCHED,
                attempts=(attempt,),
                observed_state=attempt.observed_state,
                failure_reason=attempt.failure_reason,
                attested_unverified=True,
            )

        if config.mode == VerificationMode.WEBHOOK_ATTESTATION:
            return await self._verify_webhook_attestation(
                expected_outcome=expected_outcome,
                config=config,
            )

        if not config.probe_url:
            attempt = SingleProbeAttempt(
                probe_number=1,
                status=ProbeStatus.ERROR,
                observed_state=None,
                assertion_passed=False,
                failure_reason="Missing probe_url for out-of-band verification query.",
                latency_ms=0,
            )
            return ProbeExecutionResult(
                mode=config.mode,
                final_status=ProbeStatus.ERROR,
                attempts=(attempt,),
                observed_state=None,
                failure_reason=attempt.failure_reason,
            )

        # Validate SSRF safety unless explicitly using injected mock test client
        if self._injected_client is None:
            settings = get_settings()
            allow_private = settings.environment == "testing" and (
                settings.allow_testing_private_egress_domains
                or config.probe_url.startswith("http://127.0.0.1")
                or config.probe_url.startswith("http://localhost")
            )
            resolve_and_validate_destination(
                config.probe_url,
                allow_plaintext_http=allow_private,
                allow_insecure_tls_for_testing=allow_private,
            )

        attempts_limit = (
            1 if config.mode == VerificationMode.DIRECT_QUERY else max(1, config.max_attempts)
        )
        start_mono = time.monotonic()
        attempts: list[SingleProbeAttempt] = []
        last_observed: dict[str, Any] | None = None
        last_reason: str | None = None
        inconclusive_only = True

        own_client: httpx.AsyncClient | None = None
        client = self._injected_client
        if client is None:
            own_client = httpx.AsyncClient(
                timeout=config.per_probe_timeout_seconds, follow_redirects=False
            )
            client = own_client

        try:
            for attempt_num in range(1, attempts_limit + 1):
                elapsed = time.monotonic() - start_mono
                if attempt_num > 1 and elapsed >= config.deadline_seconds:
                    break

                t0 = time.monotonic()
                http_status: int | None = None
                observed: dict[str, Any] | None = None
                is_inconclusive = False
                reason: str | None = None

                try:
                    resp = await client.request(
                        method=config.probe_method,
                        url=config.probe_url,
                        headers=config.probe_headers,
                        timeout=config.per_probe_timeout_seconds,
                    )
                    http_status = resp.status_code
                    if http_status in (408, 429, 500, 502, 503, 504):
                        is_inconclusive = True
                        reason = f"Inconclusive target probe response HTTP {http_status}."
                    elif (
                        http_status == 404
                        and config.mode == VerificationMode.POLLING
                        and attempt_num < attempts_limit
                    ):
                        # Eventual consistency lag in polling mode
                        is_inconclusive = True
                        reason = "Resource not yet visible during eventual consistency polling (HTTP 404)."
                    elif http_status == 404:
                        observed = {"http_status": 404, "exists": False}
                    elif 200 <= http_status < 300:
                        parsed = resp.json()
                        raw_dict = parsed if isinstance(parsed, dict) else {"value": parsed}
                        observed = sanitize_payload(raw_dict)
                    else:
                        reason = f"Target probe returned non-success HTTP {http_status}."
                        observed = {"http_status": http_status}
                except (httpx.TimeoutException, TimeoutError) as exc:
                    is_inconclusive = True
                    reason = sanitize_text(f"Probe timed out: {exc}")
                except Exception as exc:
                    is_inconclusive = True
                    reason = sanitize_text(f"Probe transport error ({type(exc).__name__}): {exc}")

                latency_ms = int((time.monotonic() - t0) * 1000)

                if observed is not None and not is_inconclusive:
                    last_observed = observed
                    eval_res = evaluate_expected_outcome(expected_outcome, observed)
                    if eval_res.passed:
                        attempts.append(
                            SingleProbeAttempt(
                                probe_number=attempt_num,
                                status=ProbeStatus.MATCHED,
                                observed_state=observed,
                                assertion_passed=True,
                                failure_reason=None,
                                latency_ms=latency_ms,
                                http_status_code=http_status,
                            )
                        )
                        return ProbeExecutionResult(
                            mode=config.mode,
                            final_status=ProbeStatus.MATCHED,
                            attempts=tuple(attempts),
                            observed_state=observed,
                            failure_reason=None,
                        )
                    inconclusive_only = False
                    last_reason = eval_res.reason
                    attempts.append(
                        SingleProbeAttempt(
                            probe_number=attempt_num,
                            status=ProbeStatus.MISMATCH,
                            observed_state=observed,
                            assertion_passed=False,
                            failure_reason=eval_res.reason,
                            latency_ms=latency_ms,
                            http_status_code=http_status,
                        )
                    )
                else:
                    last_reason = reason
                    status_tag = (
                        ProbeStatus.TIMEOUT
                        if (http_status in (408, 504) or "timed out" in (reason or "").lower())
                        else ProbeStatus.MISMATCH
                        if http_status == 404
                        else ProbeStatus.TIMEOUT
                    )
                    if http_status == 404 and config.mode == VerificationMode.DIRECT_QUERY:
                        inconclusive_only = False
                    attempts.append(
                        SingleProbeAttempt(
                            probe_number=attempt_num,
                            status=status_tag,
                            observed_state=observed,
                            assertion_passed=False,
                            failure_reason=reason,
                            latency_ms=latency_ms,
                            http_status_code=http_status,
                        )
                    )

                if attempt_num < attempts_limit:
                    schedule_idx = min(attempt_num - 1, len(config.backoff_schedule_seconds) - 1)
                    base_delay = (
                        config.backoff_schedule_seconds[schedule_idx]
                        if config.backoff_schedule_seconds
                        else 0.05
                    )
                    jitter = base_delay * config.jitter_fraction * (2.0 * random.random() - 1.0)
                    sleep_for = max(
                        0.0,
                        min(
                            base_delay + jitter,
                            config.deadline_seconds - (time.monotonic() - start_mono),
                        ),
                    )
                    if sleep_for > 0:
                        await asyncio.sleep(sleep_for)
        finally:
            if own_client is not None:
                await own_client.aclose()

        final_status = ProbeStatus.TIMEOUT if inconclusive_only else ProbeStatus.MISMATCH
        return ProbeExecutionResult(
            mode=config.mode,
            final_status=final_status,
            attempts=tuple(attempts),
            observed_state=last_observed,
            failure_reason=last_reason or "Verification did not confirm expected outcome.",
        )

    async def _verify_webhook_attestation(
        self,
        *,
        expected_outcome: dict[str, Any],
        config: ProbeConfig,
    ) -> ProbeExecutionResult:
        """Verify signed inbound webhook payload against expected outcome."""
        import json

        if not config.webhook_payload or not config.webhook_signature or not config.webhook_secret:
            reason = "Missing webhook payload, HMAC signature, or verification secret."
            attempt = SingleProbeAttempt(
                probe_number=1,
                status=ProbeStatus.MISMATCH,
                observed_state=sanitize_payload(config.webhook_payload)
                if config.webhook_payload
                else None,
                assertion_passed=False,
                failure_reason=reason,
                latency_ms=0,
            )
            return ProbeExecutionResult(
                mode=config.mode,
                final_status=ProbeStatus.MISMATCH,
                attempts=(attempt,),
                observed_state=attempt.observed_state,
                failure_reason=reason,
            )

        canonical = json.dumps(
            config.webhook_payload, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        expected_sig = hmac.new(
            config.webhook_secret.encode("utf-8"), canonical, hashlib.sha256
        ).hexdigest()
        provided_sig = config.webhook_signature.removeprefix("sha256=").lower()
        if not hmac.compare_digest(expected_sig, provided_sig):
            reason = "Webhook HMAC-SHA256 attestation signature mismatch."
            attempt = SingleProbeAttempt(
                probe_number=1,
                status=ProbeStatus.MISMATCH,
                observed_state=None,
                assertion_passed=False,
                failure_reason=reason,
                latency_ms=0,
            )
            return ProbeExecutionResult(
                mode=config.mode,
                final_status=ProbeStatus.MISMATCH,
                attempts=(attempt,),
                observed_state=None,
                failure_reason=reason,
            )

        clean_payload = sanitize_payload(config.webhook_payload)
        eval_res = evaluate_expected_outcome(expected_outcome, clean_payload)
        status_val = ProbeStatus.MATCHED if eval_res.passed else ProbeStatus.MISMATCH
        attempt = SingleProbeAttempt(
            probe_number=1,
            status=status_val,
            observed_state=clean_payload,
            assertion_passed=eval_res.passed,
            failure_reason=eval_res.reason,
            latency_ms=0,
        )
        return ProbeExecutionResult(
            mode=config.mode,
            final_status=status_val,
            attempts=(attempt,),
            observed_state=clean_payload,
            failure_reason=eval_res.reason,
        )
