"""3-Tier Compensation and Quarantine Failure Taxonomy (ADR-0008)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class CompensationTier(StrEnum):
    """Strict 3-tier recovery classification aligned with VERIFICATION_AND_RECOVERY.md."""

    SAFE_CLEANUP = "SAFE_CLEANUP"
    GATED_COMPENSATION = "GATED_COMPENSATION"
    QUARANTINE_AND_ISOLATE = "QUARANTINE_AND_ISOLATE"


@dataclass(frozen=True)
class RecoveryClassification:
    """Deterministic classification output for a failure or ambiguous outcome."""

    tier: CompensationTier
    strategy: str
    auto_compensate_allowed: bool
    quarantine_required: bool
    reason: str


def classify_recovery_tier(
    *,
    trigger_reason: str,
    reversible: bool = False,
    has_compensator: bool = False,
    transmission_started: bool = True,
) -> RecoveryClassification:
    """Classify an execution failure/ambiguity strictly into Tier 1, Tier 2, or Tier 3."""
    normalized = trigger_reason.upper().strip()

    # Tier 3 fail-closed triggers: never auto-compensate when external ground truth is uncertain
    if normalized in (
        "AMBIGUOUS_OUTCOME",
        "VERIFICATION_TIMED_OUT",
        "SOCKET_TIMEOUT",
        "CONNECTION_DROPPED_POST_TX",
        "PHANTOM_SUCCESS",
    ):
        return RecoveryClassification(
            tier=CompensationTier.QUARANTINE_AND_ISOLATE,
            strategy="FREEZE_AND_QUARANTINE",
            auto_compensate_allowed=False,
            quarantine_required=True,
            reason=f"Ambiguous or phantom state ({normalized}) requires fail-closed quarantine.",
        )

    # Tier 1: Zero external mutation happened (pre-transmission lease failure, local abort)
    if not transmission_started or normalized in (
        "PRE_DISPATCH_LEASE_EXPIRED",
        "PRE_CONNECT_ABORT",
        "OUTBOX_EXPIRED_UNSENT",
    ):
        return RecoveryClassification(
            tier=CompensationTier.SAFE_CLEANUP,
            strategy="RELEASE_PRE_TX_RESOURCES",
            auto_compensate_allowed=True,
            quarantine_required=False,
            reason=f"Pre-transmission failure ({normalized}) eligible for Tier-1 safe cleanup.",
        )

    # Tier 2: Explicitly reversible side effect with configured compensator
    if (
        reversible
        and has_compensator
        and normalized
        in (
            "VERIFICATION_MISMATCH",
            "CONFIRMED_PARTIAL_FAILURE",
            "OPERATOR_AUTHORIZED_COMPENSATION",
        )
    ):
        return RecoveryClassification(
            tier=CompensationTier.GATED_COMPENSATION,
            strategy="INVOKE_IDEMPOTENT_COMPENSATOR",
            auto_compensate_allowed=True,
            quarantine_required=False,
            reason=f"Confirmed reversible state ({normalized}) eligible for Tier-2 gated compensation.",
        )

    # Default fail-closed fallback -> Tier 3 Quarantine
    return RecoveryClassification(
        tier=CompensationTier.QUARANTINE_AND_ISOLATE,
        strategy="FREEZE_AND_QUARANTINE",
        auto_compensate_allowed=False,
        quarantine_required=True,
        reason=f"Failure '{normalized}' lacks safe reversibility guarantee; quarantining.",
    )
