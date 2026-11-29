"""RFC 8785 JSON Canonicalization Scheme (JCS) and Keyed BLAKE3-MAC hashing (M1 / ADR 0005 / 0006)."""

from __future__ import annotations

import hmac
import math
from typing import Any
from uuid import UUID

import blake3


def _encode_jcs_string(value: str) -> str:
    """Serialize a Python string according to RFC 8785 §3.2.2 string escaping."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _encode_jcs_number(value: int | float) -> str:
    """Serialize numbers according to RFC 8785 / ES2015 Number::toString rules."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if math.isnan(value) or math.isinf(value):
        raise ValueError("RFC 8785 JCS forbids NaN and Infinity numeric values")
    if value == 0.0:
        return "0"
    if value.is_integer():
        # Preserve integer rendering when mathematically exact within IEEE 754 safe range
        return str(int(value)) if abs(value) < 1e21 else repr(value).replace("e+", "e")
    rendered = repr(value)
    return rendered.replace("e+", "e")


def jcs_canonicalize(value: Any) -> str:
    """Return canonical RFC 8785 JSON representation of an arbitrary JSON-compatible structure."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _encode_jcs_number(value)
    if isinstance(value, UUID):
        return _encode_jcs_string(str(value).lower())
    if isinstance(value, str):
        return _encode_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs_canonicalize(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 §3.2.3: sort property names lexicographically by UTF-16 code units
        sorted_items = sorted(
            ((str(k), v) for k, v in value.items()),
            key=lambda kv: kv[0].encode("utf-16-be"),
        )
        parts = [f"{_encode_jcs_string(k)}:{jcs_canonicalize(v)}" for k, v in sorted_items]
        return "{" + ",".join(parts) + "}"
    return _encode_jcs_string(str(value))


def jcs_canonicalize_bytes(value: Any) -> bytes:
    """Return UTF-8 encoded RFC 8785 JCS bytes."""
    return jcs_canonicalize(value).encode("utf-8")


def blake3_hash(data: bytes | str) -> str:
    """Compute a 256-bit unkeyed BLAKE3 hexadecimal digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return blake3.blake3(raw).hexdigest()


def blake3_mac(secret_key: bytes, data: bytes | str) -> str:
    """Compute a keyed 256-bit BLAKE3-MAC hexadecimal digest.

    Uses blake3 native 32-byte key derivation/keyed mode when secret_key length != 32
    via blake3.derive_key to produce an exact 32-byte key, then keyed BLAKE3.
    """
    if not secret_key:
        raise ValueError("secret_key must be non-empty for keyed BLAKE3-MAC")
    key_32 = (
        secret_key
        if len(secret_key) == 32
        else blake3.blake3(secret_key, derive_key_context="proofrail-blake3-mac-key-v1").digest()
    )
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return blake3.blake3(raw, key=key_32).hexdigest()


def verify_blake3_mac(secret_key: bytes, data: bytes | str, expected_hex: str) -> bool:
    """Constant-time verification of a keyed BLAKE3-MAC digest."""
    computed = blake3_mac(secret_key, data)
    return hmac.compare_digest(computed, expected_hex.lower())
