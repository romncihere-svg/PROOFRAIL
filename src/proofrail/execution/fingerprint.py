"""PROOFRAIL Canonical Request Fingerprint Computation.

Computes deterministic SHA-256 digests over normalized execution request parameters
to enable durable database-level idempotency and conflict detection across schema versions.
"""

import hashlib
import json
from typing import Any
from uuid import UUID

FINGERPRINT_VERSION_V1: int = 1
FINGERPRINT_VERSION_V2: int = 2
CURRENT_FINGERPRINT_VERSION: int = FINGERPRINT_VERSION_V2


def normalize_numeric(val: Any) -> int | float:
    """Normalize numeric values deterministically.

    0.0 and -0.0 normalize to integer 0.
    Integral floats (e.g. 1.0, 100.0) normalize to int.
    Non-integral floats preserve exact IEEE 754 precision without lossy rounding.
    """
    if val is None:
        return 0
    f = float(val)
    if f == 0.0:
        return 0
    if f.is_integer():
        return int(f)
    return f


def _canonicalize_value_v1(val: Any) -> Any:
    """Historical v1 canonicalization matching the exact pre-P1-02 implementation.

    Preserves original v1 canonicalization semantics separately from v2:
    - Dict keys converted to str (without strip) and sorted
    - Lists/tuples elements canonicalized recursively
    - UUIDs converted to str().lower()
    - Strings, floats, ints, bools, and other types preserved as-is without v2 normalizations
    """
    if isinstance(val, dict):
        return {str(k): _canonicalize_value_v1(v) for k, v in sorted(val.items())}
    if isinstance(val, (list, tuple)):
        return [_canonicalize_value_v1(v) for v in val]
    if isinstance(val, UUID):
        return str(val).lower()
    return val


def _normalize_top_level_uuid(val: str | UUID | None) -> str:
    """Normalize top-level environment_id and agent_id parameters according to schema semantics."""
    if val is None:
        return ""
    if isinstance(val, UUID):
        return str(val).lower()
    s = str(val).strip()
    if not s:
        return ""
    try:
        return str(UUID(s)).lower()
    except (ValueError, AttributeError):
        return s.lower()


def _canonicalize_payload(val: Any) -> Any:
    """Recursively canonicalize payload and expected_outcome data structures.

    Preserves exact payload semantics:
    - None: preserved as None.
    - bool: preserved as bool (distinguished from int).
    - int: preserved as int.
    - float: numeric normalization via normalize_numeric (0.0/-0.0 -> 0; 1.0 -> 1; full IEEE 754 precision).
    - UUID: genuinely typed UUID instances normalize to str(val).lower().
    - str: preserved EXACTLY as-is. Whitespace is NOT stripped; strings are NOT reinterpreted as UUIDs.
    - dict: keys converted to str (NOT stripped) and sorted lexicographically; values canonicalized recursively.
    - list/tuple: preserved as sequence with elements canonicalized recursively (list ordering preserved).
    - set/frozenset: sorted deterministically with elements canonicalized recursively.
    """
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return normalize_numeric(val)
    if isinstance(val, UUID):
        return str(val).lower()
    if isinstance(val, str):
        return val
    if isinstance(val, dict):
        return {
            str(k): _canonicalize_payload(v)
            for k, v in sorted(val.items(), key=lambda item: str(item[0]))
        }
    if isinstance(val, (list, tuple)):
        return [_canonicalize_payload(v) for v in val]
    if isinstance(val, (set, frozenset)):
        canonical_items = [_canonicalize_payload(v) for v in val]
        return sorted(canonical_items, key=lambda x: json.dumps(x, sort_keys=True))
    return val


def compute_legacy_request_fingerprint(
    action_type: str,
    target_system: str,
    environment_id: str | UUID,
    payload: dict[str, Any] | None = None,
    expected_outcome: dict[str, Any] | None = None,
) -> str:
    """Compute legacy (v1) SHA-256 fingerprint over the 5 original fields.

    Preserves original v1 canonicalization semantics separately from v2.
    Fields covered:
    1. action_type
    2. environment_id
    3. expected_outcome
    4. payload
    5. target_system
    """
    canonical_env = str(environment_id).lower() if environment_id else ""
    canonical_payload = _canonicalize_value_v1(payload or {})
    canonical_outcome = _canonicalize_value_v1(expected_outcome or {})

    canonical_envelope = {
        "action_type": str(action_type).strip(),
        "environment_id": canonical_env,
        "expected_outcome": canonical_outcome,
        "payload": canonical_payload,
        "target_system": str(target_system).strip(),
    }

    serialized = json.dumps(
        canonical_envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def compute_request_fingerprint(
    action_type: str,
    target_system: str,
    environment_id: str | UUID,
    agent_id: str | UUID | None = None,
    invocation_id: str | None = None,
    payload: dict[str, Any] | None = None,
    expected_outcome: dict[str, Any] | None = None,
    risk_score: float | int | None = 0.0,
    correlation_id: str | None = None,
    expires_in_seconds: int | None = None,
    version: int = CURRENT_FINGERPRINT_VERSION,
) -> str:
    """Compute deterministic SHA-256 hex digest over normalized semantic action parameters.

    Version 2 includes all 10 semantically meaningful request parameters:
    1. action_type
    2. target_system
    3. environment_id
    4. agent_id
    5. invocation_id
    6. payload
    7. expected_outcome
    8. risk_score
    9. correlation_id
    10. expires_in_seconds

    Version 1 computes the legacy 5-field envelope for backward compatibility.
    Excludes the idempotency key itself and transport-only metadata (headers, tokens, IPs).
    Normalizes UUIDs, nested dictionaries, lists, and numeric values deterministically.
    """
    if version == FINGERPRINT_VERSION_V1:
        return compute_legacy_request_fingerprint(
            action_type=action_type,
            target_system=target_system,
            environment_id=environment_id,
            payload=payload if not isinstance(agent_id, dict) else agent_id,
            expected_outcome=expected_outcome
            if not isinstance(invocation_id, dict)
            else invocation_id,
        )

    # Backwards-compatibility heuristic: if caller passed legacy positional args
    if isinstance(agent_id, dict):
        payload = agent_id
        agent_id = None
    if isinstance(invocation_id, dict):
        expected_outcome = invocation_id
        invocation_id = None

    canonical_action_type = str(action_type).strip()
    canonical_target_system = str(target_system).strip()

    canonical_env = _normalize_top_level_uuid(environment_id)
    canonical_agent = _normalize_top_level_uuid(agent_id)

    canonical_invocation = (
        str(invocation_id).strip()
        if invocation_id is not None and str(invocation_id).strip()
        else None
    )
    canonical_correlation = (
        str(correlation_id).strip()
        if correlation_id is not None and str(correlation_id).strip()
        else None
    )

    canonical_payload = _canonicalize_payload(payload or {})
    canonical_outcome = _canonicalize_payload(expected_outcome or {})

    # Normalize risk_score: default to 0 if None or 0.0
    canonical_risk = normalize_numeric(0.0 if risk_score is None else risk_score)

    canonical_expires = int(expires_in_seconds) if expires_in_seconds is not None else None

    canonical_envelope = {
        "action_type": canonical_action_type,
        "agent_id": canonical_agent,
        "correlation_id": canonical_correlation,
        "environment_id": canonical_env,
        "expected_outcome": canonical_outcome,
        "expires_in_seconds": canonical_expires,
        "invocation_id": canonical_invocation,
        "payload": canonical_payload,
        "risk_score": canonical_risk,
        "target_system": canonical_target_system,
    }

    serialized = json.dumps(
        canonical_envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()
