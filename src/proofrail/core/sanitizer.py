"""PROOFRAIL Deterministic Payload Sanitizer and Sensitive Data Protection.

Recursively detects and redacts sensitive credentials, authentication tokens, API keys,
passwords, and private keys from execution payloads, logs, audit trails, and API responses.

Design Guarantees:
1. Immutability: Input dictionaries and lists are NEVER mutated in-place.
2. Determinism: Sanitization is pure and deterministic; identical inputs produce identical outputs.
3. Versioning: Uses explicit sanitizer versioning (version=1).
4. Content Preservation: Non-sensitive keys and values (including counts like max_tokens) remain intact.
5. Storage Separation: Sanitized data is stored in `execution.actions.sanitized_payload` for safe
   inspection, while raw payload is restricted to `execution.dispatch_outbox.payload` behind
   the worker authorization boundary.
"""

import copy
import re
from typing import Any

REDACTED_SENTINEL: str = "[REDACTED]"
CURRENT_SANITIZER_VERSION: int = 1
SUPPORTED_SANITIZER_VERSIONS: frozenset[int] = frozenset({1})

# Sensitive key keywords matched against normalized (stripped lowercase) key names
SENSITIVE_KEY_WORDS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "clientsecret",
        "sharedsecret",
        "secretkey",
        "token",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "sessiontoken",
        "idtoken",
        "bearertoken",
        "csrftoken",
        "apikey",
        "apisecret",
        "privatekey",
        "privkey",
        "certkey",
        "signingkey",
        "rsakey",
        "dsakey",
        "eckey",
        "sshkey",
        "authorization",
        "proxyauthorization",
        "credential",
        "credentials",
        "creds",
        "auth",
        "authentication",
    }
)

# Container keys whose sub-dictionaries should be traversed rather than replaced entirely
CONTAINER_KEYS: frozenset[str] = frozenset(
    {
        "auth",
        "authentication",
        "credentials",
        "credential",
        "security",
    }
)

# Patterns for keys that contain 'token' or 'key' but are known non-sensitive counts or metadata
_EXCLUDED_KEY_REGEX: re.Pattern[str] = re.compile(
    r"^(max|min|num|total)?tokens?(count|length|limit|size|used|consumed)?$"
)

# Sensitive value patterns detected in arbitrary strings (inside lists, dicts, or text)
SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)^\s*(bearer|basic|digest|hoba|mutual|aws4-hmac-sha256)\s+\S+.*$"),
    re.compile(r"-----BEGIN\s+([A-Z0-9_\-\s]+)?PRIVATE\s+KEY-----"),
    re.compile(r"-----BEGIN\s+OPENSSH\s+PRIVATE\s+KEY-----"),
    re.compile(r"-----BEGIN\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----"),
    re.compile(r"(?i)^\s*(authorization|proxy-authorization)\s*:\s*\S+.*$"),
)

# Regular expressions for scrubbing sensitive patterns from free-form log text and exception messages
_TEXT_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9_\-\.\+/=]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]+"), r"\1[REDACTED]"),
    (
        re.compile(
            r"-----BEGIN\s+([A-Z0-9_\-\s]+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+([A-Z0-9_\-\s]+)?PRIVATE\s+KEY-----"
        ),
        r"[REDACTED PRIVATE KEY]",
    ),
    (
        re.compile(
            r"-----BEGIN\s+OPENSSH\s+PRIVATE\s+KEY-----[\s\S]*?-----END\s+OPENSSH\s+PRIVATE\s+KEY-----"
        ),
        r"[REDACTED PRIVATE KEY]",
    ),
    (
        re.compile(
            r"-----BEGIN\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----[\s\S]*?-----END\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----"
        ),
        r"[REDACTED PRIVATE KEY]",
    ),
    (re.compile(r"(://[^:]+:)[^@]+(@)"), r"\1[REDACTED]\2"),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|passphrase|secret|client_secret|token|access_token|refresh_token|auth_token|api_?key|private_?key|db_password|db_pass)\b\s*[:=]\s*(?:'[^']*'|\"[^\"]*\"|[^\s,'\"};&|]+)"
        ),
        r"\1=[REDACTED]",
    ),
)


def _strip_key(key: str) -> str:
    """Normalize a key string by removing underscores, hyphens, and whitespace."""
    return re.sub(r"[_\-\s]", "", key).lower()


def _normalize_key(key: str) -> str:
    """Normalize a key string by converting camelCase and hyphens to snake_case."""
    s1 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    return s1.replace("-", "_").lower()


_PASS_SENSITIVE_REGEX: re.Pattern[str] = re.compile(
    r"(?i)(_pass$|^pass$|^pass_|_pwd$|^pwd$|^pwd_|password|passwd|pwd|passphrase|passcode)"
)


def is_sensitive_key(key: str) -> bool:
    """Determine whether a dictionary key name indicates a sensitive credential or secret."""
    stripped = _strip_key(key)
    if not stripped:
        return False

    # Check non-sensitive exclusions (e.g. max_tokens, token_count)
    if _EXCLUDED_KEY_REGEX.match(stripped):
        if stripped not in ("token", "tokens"):
            return False

    if "tokenizer" in stripped or "tokenization" in stripped:
        return False

    # Avoid false positives for 'author', 'author_id', 'authority'
    if stripped in ("author", "authorid", "authorname", "authors", "authority", "authorities"):
        return False

    norm = _normalize_key(key)
    if _PASS_SENSITIVE_REGEX.search(norm):
        return True

    for kw in SENSITIVE_KEY_WORDS:
        if kw in stripped:
            return True

    return False


def is_sensitive_value(value: Any) -> bool:
    """Determine whether a string value matches known sensitive formats (tokens, private keys)."""
    if not isinstance(value, str):
        return False
    return any(p.search(value) is not None for p in SENSITIVE_VALUE_PATTERNS)


def sanitize_payload(
    payload: Any,
    *,
    version: int = CURRENT_SANITIZER_VERSION,
) -> Any:
    """Deterministically and recursively sanitize an execution payload.

    Args:
        payload: Input dictionary, list, or primitive value to sanitize.
        version: Sanitizer algorithm version (default: 1).

    Returns:
        A new sanitized data structure with sensitive fields redacted to '[REDACTED]'.
        The input payload is never modified.
    """
    if version not in SUPPORTED_SANITIZER_VERSIONS:
        raise ValueError(
            f"Unsupported sanitizer version: {version}. Supported versions: {sorted(SUPPORTED_SANITIZER_VERSIONS)}"
        )

    if payload is None:
        return {}

    if isinstance(payload, dict):
        result: dict[str, Any] = {}
        for k, v in payload.items():
            str_k = str(k)
            stripped_k = _strip_key(str_k)
            if is_sensitive_key(str_k):
                if isinstance(v, dict) and stripped_k in CONTAINER_KEYS:
                    # Recurse into container dicts to redact sensitive contents while preserving structure
                    result[str_k] = sanitize_payload(v, version=version)
                elif isinstance(v, list):
                    # Redact list elements
                    result[str_k] = [
                        sanitize_payload(item, version=version)
                        if isinstance(item, (dict, list))
                        else REDACTED_SENTINEL
                        for item in v
                    ]
                else:
                    result[str_k] = REDACTED_SENTINEL
            else:
                result[str_k] = sanitize_payload(v, version=version)
        return result

    if isinstance(payload, list):
        return [
            REDACTED_SENTINEL
            if is_sensitive_value(item)
            else sanitize_payload(item, version=version)
            for item in payload
        ]

    if isinstance(payload, str):
        if is_sensitive_value(payload):
            return REDACTED_SENTINEL
        return sanitize_text(payload)

    # Primitive types (int, float, bool, etc.) are returned as-is
    return copy.deepcopy(payload) if isinstance(payload, (dict, list)) else payload


def sanitize_text(text: str) -> str:
    """Scrub sensitive credentials, tokens, URLs, and private keys from arbitrary text."""
    if not text:
        return text
    result = text
    for pattern, replacement in _TEXT_REDACTION_RULES:
        result = pattern.sub(replacement, result)
    return result
