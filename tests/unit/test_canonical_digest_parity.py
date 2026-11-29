"""Unit tests for deterministic canonical operation digest computation and parity.

Validates that Python's compute_operation_digest produces deterministic,
canonical SHA-256 digests across:
- Mixed-case identity URNs (case preservation)
- UUID objects and UUID strings (explicit UUID field awareness)
- Case-sensitive names, descriptions, and arbitrary strings
- Email normalization (lowercase + stripped)
- NULL and empty-string behavior (both canonicalize to empty string)
- Sub-second timestamp truncation (whole-second UTC 'Z')
- PostgreSQL jsonb parity: key length sorting, byte ordering, nested structures, Unicode keys
- Booleans and numeric values
"""

from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID

from proofrail.identity.crypto import UUID_FIELDS, _canonical_json, compute_operation_digest


def test_digest_deterministic_same_inputs() -> None:
    """Identical parameters produce identical SHA-256 digests."""
    params = {
        "tenant_id": UUID("11111111-2222-3333-4444-555555555555"),
        "email": "Admin@ProofRail.IO",
        "role": "admin",
    }
    d1 = compute_operation_digest("create_invitation", params)
    d2 = compute_operation_digest("create_invitation", params)
    assert d1 == d2
    assert len(d1) == 64


def test_digest_key_ordering_independence() -> None:
    """Insertion order of dictionary keys does not affect computed digest."""
    p1 = {"z_key": "last", "a_key": "first", "m_key": "middle"}
    p2 = {"a_key": "first", "m_key": "middle", "z_key": "last"}
    p3 = {"m_key": "middle", "z_key": "last", "a_key": "first"}
    assert (
        compute_operation_digest("test_action", p1)
        == compute_operation_digest("test_action", p2)
        == compute_operation_digest("test_action", p3)
    )


def test_digest_identity_urn_preserves_case() -> None:
    """identity_urn preserves case and is never accidentally lowercased."""
    mixed_urn = "urn:proofrail:agent:Agent_Alpha-v2.1"
    lower_urn = "urn:proofrail:agent:agent_alpha-v2.1"

    d_mixed = compute_operation_digest("create_agent", {"identity_urn": mixed_urn})
    d_lower = compute_operation_digest("create_agent", {"identity_urn": lower_urn})

    # Must produce different digests because case is significant in identity_urn
    assert d_mixed != d_lower


def test_digest_case_sensitive_names_and_strings() -> None:
    """Names, full names, roles, statuses, and hashes preserve exact case."""
    p_upper = {
        "name": "AuditAgent-01",
        "full_name": "Alice M. Walker",
        "role": "ADMIN",
        "key_prefix": "PR_PROD",
        "key_hash": "HASH_ABC_123",
    }
    p_lower = {
        "name": "auditagent-01",
        "full_name": "alice m. walker",
        "role": "admin",
        "key_prefix": "pr_prod",
        "key_hash": "hash_abc_123",
    }
    d_upper = compute_operation_digest("action", p_upper)
    d_lower = compute_operation_digest("action", p_lower)
    assert d_upper != d_lower


def test_digest_explicit_uuid_field_normalization() -> None:
    """UUID objects and explicit UUID fields normalize to lowercase; arbitrary fields preserve case."""
    raw_uuid = "A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D"
    uuid_obj = UUID(raw_uuid)

    # All known UUID fields normalize when passed as string or object
    for f in UUID_FIELDS:
        d_obj = compute_operation_digest("action", {f: uuid_obj})
        d_upper = compute_operation_digest("action", {f: raw_uuid})
        d_lower = compute_operation_digest("action", {f: raw_uuid.lower()})
        assert d_obj == d_upper == d_lower, f"Field {f} failed UUID normalization parity"

    # Non-UUID field containing 'id' substring preserves case if passed as string
    d_str_upper = compute_operation_digest("action", {"identifier_tag": "TAG-123-ABC"})
    d_str_lower = compute_operation_digest("action", {"identifier_tag": "tag-123-abc"})
    assert d_str_upper != d_str_lower


def test_digest_email_normalization() -> None:
    """Email normalization trims whitespace and converts to lowercase."""
    d1 = compute_operation_digest("create_invitation", {"email": "  Alice.Admin@ProofRail.IO  "})
    d2 = compute_operation_digest("create_invitation", {"email": "alice.admin@proofrail.io"})
    assert d1 == d2


def test_digest_null_and_empty_string_distinction() -> None:
    """NULL values format as empty string; empty string is handled canonically."""
    d_none = compute_operation_digest("action", {"field": None})
    d_empty = compute_operation_digest("action", {"field": ""})
    assert d_none == d_empty


def test_digest_timestamp_utc_and_subsecond_truncation() -> None:
    """Timestamps normalize to whole-second UTC representation, truncating microseconds."""
    dt_with_micros_1 = datetime(2026, 11, 21, 12, 0, 0, 123456, tzinfo=UTC)
    dt_with_micros_2 = datetime(2026, 11, 21, 12, 0, 0, 999999, tzinfo=UTC)
    dt_exact_zero = datetime(2026, 11, 21, 12, 0, 0, 0, tzinfo=UTC)

    # Sub-second variations truncate to identical canonical representation
    d1 = compute_operation_digest("action", {"expires_at": dt_with_micros_1})
    d2 = compute_operation_digest("action", {"expires_at": dt_with_micros_2})
    d3 = compute_operation_digest("action", {"expires_at": dt_exact_zero})
    assert d1 == d2 == d3

    # Timezone conversion works seamlessly with sub-second truncation
    dt_ist = datetime(
        2026, 11, 21, 17, 30, 0, 500000, tzinfo=timezone(timedelta(hours=5, minutes=30))
    )
    d_ist = compute_operation_digest("action", {"expires_at": dt_ist})
    assert d1 == d_ist

    # Changing the whole second changes the digest
    dt_next_second = datetime(2026, 11, 21, 12, 0, 1, 0, tzinfo=UTC)
    d_next = compute_operation_digest("action", {"expires_at": dt_next_second})
    assert d1 != d_next


def test_digest_unicode_characters() -> None:
    """Unicode in email, names, and JSON fields are handled canonically in UTF-8."""
    params = {
        "email": "Müller.Admin@Domain.Com",
        "full_name": "René François Müller",
        "description": "ProofRail 監査エージェント 🚀",
    }
    digest = compute_operation_digest("assign_membership", params)
    assert len(digest) == 64

    # Email lowercased: mueller.admin@domain.com
    params_lower_email = {
        "email": "müller.admin@domain.com",
        "full_name": "René François Müller",
        "description": "ProofRail 監査エージェント 🚀",
    }
    assert digest == compute_operation_digest("assign_membership", params_lower_email)


def test_digest_json_arrays_and_sorting() -> None:
    """JSON arrays serialize canonically matching PostgreSQL jsonb format."""
    arr = ["actions:propose", "actions:read"]
    d1 = compute_operation_digest("create_agent", {"permissions": arr})
    assert len(d1) == 64

    # Empty array
    d_empty = compute_operation_digest("create_agent", {"permissions": []})
    assert len(d_empty) == 64
    assert d1 != d_empty


def test_digest_json_key_length_and_byte_order_parity() -> None:
    """PostgreSQL jsonb key length and byte ordering is faithfully reproduced by _canonical_json."""
    # Length 1 vs Length 2 vs Length 4 vs Length 5
    obj = {"beta": 1, "alpha": 2, "a": 3}
    assert _canonical_json(obj) == '{"a": 3, "beta": 1, "alpha": 2}'

    numeric_keys = {"10": 1, "2": 2, "1": 3}
    assert _canonical_json(numeric_keys) == '{"1": 3, "2": 2, "10": 1}'

    # Unicode keys: "ü" is 2 bytes in UTF-8, "a" is 1 byte, "aa" is 2 bytes
    unicode_obj = {"ü": 1, "a": 2, "aa": 3}
    assert _canonical_json(unicode_obj) == '{"a": 2, "aa": 3, "ü": 1}'

    # Nested structures
    nested = {"z": 100, "a": {"sub_b": 2, "sub_a": 1}}
    assert _canonical_json(nested) == '{"a": {"sub_a": 1, "sub_b": 2}, "z": 100}'

    d1 = compute_operation_digest("action", {"config": nested})
    d2 = compute_operation_digest("action", {"config": {"a": {"sub_b": 2, "sub_a": 1}, "z": 100}})
    assert d1 == d2


def test_digest_booleans_and_numbers() -> None:
    """Booleans and numeric values serialize deterministically."""
    p1 = {"is_active": True, "count": 42, "ratio": 3.14}
    p2 = {"is_active": False, "count": 42, "ratio": 3.14}
    d1 = compute_operation_digest("action", p1)
    d2 = compute_operation_digest("action", p2)
    assert d1 != d2
    assert len(d1) == 64
    assert len(d2) == 64
