"""Unit tests for PROOFRAIL Deterministic Payload Sanitizer (P1-03).

Validates:
1. Top-level password and token fields are redacted.
2. Nested sensitive fields in sub-dictionaries are redacted.
3. Sensitive values inside lists (and list-of-dicts) are redacted.
4. Mixed-case sensitive field names are handled robustly.
5. Authorization headers and PEM private keys are redacted regardless of key name.
6. Non-sensitive values and counts (e.g. max_tokens) remain unchanged.
7. Original execution payload is not mutated in-place.
8. Sanitization is deterministic across multiple runs.
9. Versioned sanitization contract is enforced.
10. Free-form text and log sanitization scrubs credentials, URLs, and private keys.
"""

import copy
import json
import logging
from typing import Any

import pytest

from proofrail.core.logging import DevelopmentFormatter, JSONFormatter
from proofrail.execution.sanitizer import (
    CURRENT_SANITIZER_VERSION,
    REDACTED_SENTINEL,
    SUPPORTED_SANITIZER_VERSIONS,
    is_sensitive_key,
    is_sensitive_value,
    sanitize_payload,
    sanitize_text,
)


def test_top_level_sensitive_fields_redacted() -> None:
    """Top-level password, token, API key, and secret fields are redacted."""
    payload: dict[str, Any] = {
        "username": "operator_alice",
        "password": "super_secret_password_123",
        "token": "jwt.header.payload.signature",
        "api_key": "sk-proj-1234567890abcdef",
        "client_secret": "cs_live_9988776655",
        "access_token": "ya29.a0AfH6SM...",
        "refresh_token": "1//04...",
        "environment": "production",
    }
    sanitized = sanitize_payload(payload)

    assert sanitized["username"] == "operator_alice"
    assert sanitized["password"] == REDACTED_SENTINEL
    assert sanitized["token"] == REDACTED_SENTINEL
    assert sanitized["api_key"] == REDACTED_SENTINEL
    assert sanitized["client_secret"] == REDACTED_SENTINEL
    assert sanitized["access_token"] == REDACTED_SENTINEL
    assert sanitized["refresh_token"] == REDACTED_SENTINEL
    assert sanitized["environment"] == "production"


def test_nested_sensitive_fields_redacted() -> None:
    """Nested sensitive fields inside arbitrary nested dictionaries are redacted."""
    payload: dict[str, Any] = {
        "service": "database_migration",
        "config": {
            "host": "db.internal.network",
            "port": 5432,
            "credentials": {
                "admin_user": "db_admin",
                "admin_password": "ultra_secure_pass!123",
                "secret_key": "sec_k_999",
            },
            "ssl": {
                "enabled": True,
                "private_key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...",
            },
        },
    }
    sanitized = sanitize_payload(payload)

    assert sanitized["service"] == "database_migration"
    assert sanitized["config"]["host"] == "db.internal.network"
    assert sanitized["config"]["port"] == 5432
    assert sanitized["config"]["credentials"]["admin_user"] == "db_admin"
    assert sanitized["config"]["credentials"]["admin_password"] == REDACTED_SENTINEL
    assert sanitized["config"]["credentials"]["secret_key"] == REDACTED_SENTINEL
    assert sanitized["config"]["ssl"]["enabled"] is True
    assert sanitized["config"]["ssl"]["private_key"] == REDACTED_SENTINEL


def test_sensitive_values_in_lists_redacted() -> None:
    """Lists containing sensitive strings or nested dicts have secrets redacted."""
    payload: dict[str, Any] = {
        "action": "batch_call",
        "headers": [
            "Content-Type: application/json",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
            "X-Request-ID: req-1234",
        ],
        "unclassified_data": [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA...",
            "non_sensitive_metadata",
        ],
        "user_records": [
            {"id": 1, "name": "alice", "api_key": "key-111"},
            {"id": 2, "name": "bob", "api_key": "key-222"},
        ],
    }
    sanitized = sanitize_payload(payload)

    # In headers list, bearer authorization string is redacted
    assert sanitized["headers"][0] == "Content-Type: application/json"
    assert sanitized["headers"][1] == REDACTED_SENTINEL
    assert sanitized["headers"][2] == "X-Request-ID: req-1234"

    # In unclassified_data list, SSH private key is redacted while normal string remains
    assert sanitized["unclassified_data"][0] == REDACTED_SENTINEL
    assert sanitized["unclassified_data"][1] == "non_sensitive_metadata"

    # In user_records list of dicts, api_key is redacted in each item
    assert sanitized["user_records"][0]["name"] == "alice"
    assert sanitized["user_records"][0]["api_key"] == REDACTED_SENTINEL
    assert sanitized["user_records"][1]["name"] == "bob"
    assert sanitized["user_records"][1]["api_key"] == REDACTED_SENTINEL


def test_mixed_case_sensitive_field_names_handled() -> None:
    """Mixed-case, camelCase, kebab-case, and UPPER_CASE sensitive keys are redacted."""
    payload: dict[str, Any] = {
        "PassWord": "pwd1",
        "PASSWORD": "pwd2",
        "userPassword": "pwd3",
        "db_password": "pwd4",
        "API_KEY": "ak1",
        "ApiKey": "ak2",
        "x-api-key": "ak3",
        "ClientSecret": "cs1",
        "client_secret": "cs2",
        "CLIENT_SECRET": "cs3",
        "AccessToken": "at1",
        "ACCESS_TOKEN": "at2",
        "Authorization": "Bearer secret",
        "Proxy-Authorization": "Basic dXNlcjpwYXNz",
        "userCreds": "creds_val",
        "Passphrase": "phrase_secret",
    }
    sanitized = sanitize_payload(payload)

    for k in payload:
        assert sanitized[k] == REDACTED_SENTINEL, f"Key {k} was not redacted!"


def test_authorization_headers_and_private_keys_redacted() -> None:
    """Bearer/Basic authorization headers and PEM/SSH/PGP private keys are redacted even under generic keys."""
    payload: dict[str, Any] = {
        "generic_string_1": "Bearer secret-token-xyz-123",
        "generic_string_2": "bearer lowercase-bearer-token",
        "generic_string_3": "Basic dXNlcjpwYXNzd29yZA==",
        "generic_string_4": "Digest username=admin, realm=test",
        "generic_string_5": "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/...",
        "rsa_key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...",
        "generic_key": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg...",
        "openssh_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA...",
        "pgp_key": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: BCPG C# v1.6.1.0...",
        "public_cert": "-----BEGIN CERTIFICATE-----\nMIIB...",
        "public_key": "-----BEGIN PUBLIC KEY-----\nMIIB...",
    }
    sanitized = sanitize_payload(payload)

    assert sanitized["generic_string_1"] == REDACTED_SENTINEL
    assert sanitized["generic_string_2"] == REDACTED_SENTINEL
    assert sanitized["generic_string_3"] == REDACTED_SENTINEL
    assert sanitized["generic_string_4"] == REDACTED_SENTINEL
    assert sanitized["generic_string_5"] == REDACTED_SENTINEL
    assert sanitized["rsa_key"] == REDACTED_SENTINEL
    assert sanitized["generic_key"] == REDACTED_SENTINEL
    assert sanitized["openssh_key"] == REDACTED_SENTINEL
    assert sanitized["pgp_key"] == REDACTED_SENTINEL
    # Public certificates and public keys are NOT private secrets
    assert sanitized["public_cert"] == "-----BEGIN CERTIFICATE-----\nMIIB..."
    assert sanitized["public_key"] == "-----BEGIN PUBLIC KEY-----\nMIIB..."


def test_non_sensitive_values_remain_unchanged() -> None:
    """Non-sensitive fields, numeric metrics, token counts, and execution commands remain unchanged."""
    payload: dict[str, Any] = {
        "command": "deploy",
        "target_system": "kubernetes",
        "timeout_seconds": 120,
        "max_tokens": 4096,
        "min_tokens": 10,
        "token_count": 250,
        "total_tokens": 1500,
        "tokens_used": 500,
        "tokenizer": "cl100k_base",
        "temperature": 0.7,
        "active": True,
        "author": "Alice Engineer",
        "author_id": "usr-8888",
        "metadata": {
            "region": "us-east-1",
            "cluster_id": "k8s-prod-01",
            "tags": ["prod", "tier-1"],
        },
    }
    sanitized = sanitize_payload(payload)

    assert sanitized == payload
    assert sanitized["max_tokens"] == 4096
    assert sanitized["token_count"] == 250
    assert sanitized["tokenizer"] == "cl100k_base"
    assert sanitized["author"] == "Alice Engineer"


def test_original_execution_payload_remains_unmutated() -> None:
    """The original input payload dictionary and any nested structures are NEVER mutated."""
    payload: dict[str, Any] = {
        "action": "transfer",
        "amount": 1000,
        "secret": "original_secret_value",
        "nested": {
            "password": "original_password",
            "items": ["token_in_list", "normal_item"],
        },
    }
    # Deep copy before sanitization to verify byte-for-byte immutability
    original_copy = copy.deepcopy(payload)

    sanitized = sanitize_payload(payload)

    # Input object is completely unchanged
    assert payload == original_copy
    assert payload["secret"] == "original_secret_value"
    assert payload["nested"]["password"] == "original_password"

    # Sanitized object is distinct and redacted
    assert sanitized["secret"] == REDACTED_SENTINEL
    assert sanitized["nested"]["password"] == REDACTED_SENTINEL


def test_sanitization_is_deterministic() -> None:
    """Sanitization is deterministic across multiple independent executions."""
    payload: dict[str, Any] = {
        "user": "bob",
        "api_key": "ak-12345",
        "config": {
            "db_pass": "pass-999",
            "tokens": ["tok-1", "tok-2"],
        },
    }

    run1 = sanitize_payload(payload)
    run2 = sanitize_payload(payload)
    run3 = sanitize_payload(payload)

    assert run1 == run2 == run3


def test_sanitizer_version_preservation() -> None:
    """Sanitizer exposes explicit version constant and supports version parameter."""
    assert CURRENT_SANITIZER_VERSION == 1
    payload = {"password": "secret", "user": "alice"}
    sanitized = sanitize_payload(payload, version=CURRENT_SANITIZER_VERSION)
    assert sanitized["password"] == REDACTED_SENTINEL
    assert sanitized["user"] == "alice"


def test_sanitize_text_redacts_credentials_and_urls() -> None:
    """Free-form log text and exception messages have credentials, tokens, and keys scrubbed."""
    raw_text = (
        "Failed to connect to postgresql://admin:super_secret_db_pass@127.0.0.1:5432/proofrail "
        "using Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.abc "
        "and password='plain_password_string' with api_key=\"key_xyz\". "
        "Key block:\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0...\n"
        "-----END RSA PRIVATE KEY-----\n"
        "Finished."
    )
    cleaned = sanitize_text(raw_text)

    assert "super_secret_db_pass" not in cleaned
    assert "[REDACTED]" in cleaned
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in cleaned
    assert "plain_password_string" not in cleaned
    assert "key_xyz" not in cleaned
    assert "MIIEowIBAAKCAQEA0" not in cleaned
    assert "[REDACTED PRIVATE KEY]" in cleaned


def test_is_sensitive_key_classification() -> None:
    """Validates key sensitivity classification across diverse key patterns."""
    assert is_sensitive_key("password") is True
    assert is_sensitive_key("PassWord") is True
    assert is_sensitive_key("PASSWORD") is True
    assert is_sensitive_key("user_password") is True
    assert is_sensitive_key("dbPassword") is True
    assert is_sensitive_key("secret") is True
    assert is_sensitive_key("client_secret") is True
    assert is_sensitive_key("token") is True
    assert is_sensitive_key("access_token") is True
    assert is_sensitive_key("api_key") is True
    assert is_sensitive_key("x-api-key") is True
    assert is_sensitive_key("private_key") is True
    assert is_sensitive_key("authorization") is True
    assert is_sensitive_key("proxy_authorization") is True
    assert is_sensitive_key("credential") is True
    assert is_sensitive_key("creds") is True

    # Exclusions
    assert is_sensitive_key("max_tokens") is False
    assert is_sensitive_key("token_count") is False
    assert is_sensitive_key("tokenizer") is False
    assert is_sensitive_key("author") is False
    assert is_sensitive_key("username") is False
    assert is_sensitive_key("amount") is False


def test_is_sensitive_value_classification() -> None:
    """Validates value sensitivity classification across diverse strings."""
    assert is_sensitive_value("Bearer secret-token") is True
    assert is_sensitive_value("Basic dXNlcjpwYXNz") is True
    assert is_sensitive_value("-----BEGIN RSA PRIVATE KEY-----\nMIIE...") is True
    assert is_sensitive_value("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl...") is True
    assert is_sensitive_value("Authorization: Bearer xyz") is True

    assert is_sensitive_value("normal string") is False
    assert is_sensitive_value("https://proofrail.io/api") is False
    assert is_sensitive_value("-----BEGIN CERTIFICATE-----\nMII...") is False
    assert is_sensitive_value("-----BEGIN PUBLIC KEY-----\nMII...") is False
    assert is_sensitive_value(12345) is False
    assert is_sensitive_value(None) is False


def test_unsupported_sanitizer_version_fails_closed() -> None:
    """Sanitizer rejects unsupported versions and fails closed immediately."""
    payload = {"key": "value"}
    for bad_version in (0, 2, 99, -1):
        with pytest.raises(ValueError, match="Unsupported sanitizer version"):
            sanitize_payload(payload, version=bad_version)

    assert 1 in SUPPORTED_SANITIZER_VERSIONS


def test_embedded_credentials_in_payload_strings_redacted() -> None:
    """Embedded Bearer tokens, DB passwords, and URLs in generic strings are detected and redacted."""
    payload: dict[str, Any] = {
        "command": "curl -H 'Authorization: Bearer sk-ant-secret123' https://api.stripe.com/v1",
        "env_setup": "export DB_PASS=supersecret123; run_service",
        "connection": "postgres://app_user:mypassword999@localhost:5432/proofrail",
        "safe_command": "ls -la /var/log",
    }
    sanitized = sanitize_payload(payload)

    assert "sk-ant-secret123" not in sanitized["command"]
    assert "Bearer [REDACTED]" in sanitized["command"]
    assert "https://api.stripe.com/v1" in sanitized["command"]

    assert "supersecret123" not in sanitized["env_setup"]
    assert "DB_PASS=[REDACTED]; run_service" in sanitized["env_setup"]

    assert "mypassword999" not in sanitized["connection"]
    assert "app_user:[REDACTED]@" in sanitized["connection"]

    assert sanitized["safe_command"] == "ls -la /var/log"


def test_structured_json_logging_redacts_nested_extra_fields() -> None:
    """JSON log formatter recursively scrubs secrets from nested extra attributes."""
    formatter = JSONFormatter()
    record = logging.LogRecord(
        name="test_logger",
        level=logging.INFO,
        pathname="service.py",
        lineno=42,
        msg="Execution completed",
        args=(),
        exc_info=None,
    )
    record.extra = {
        "password": "super_secret_pw",
        "nested": {
            "api_key": "sk-live-12345",
            "token": "tok_abcdef",
            "safe_count": 42,
        },
        "safe_field": "operational",
    }

    formatted = formatter.format(record)
    parsed = json.loads(formatted)

    assert parsed["message"] == "Execution completed"
    assert parsed["safe_field"] == "operational"
    assert parsed["password"] == REDACTED_SENTINEL
    assert parsed["nested"]["api_key"] == REDACTED_SENTINEL
    assert parsed["nested"]["token"] == REDACTED_SENTINEL
    assert parsed["nested"]["safe_count"] == 42
    assert "super_secret_pw" not in formatted
    assert "sk-live-12345" not in formatted


def test_development_logging_redacts_nested_extra_fields() -> None:
    """Development console formatter redacts secrets from extra attributes."""
    formatter = DevelopmentFormatter()
    record = logging.LogRecord(
        name="test_dev_logger",
        level=logging.INFO,
        pathname="dev.py",
        lineno=10,
        msg="Worker dispatch initiated",
        args=(),
        exc_info=None,
    )
    record.extra = {
        "credentials": {
            "password": "raw_db_password",
            "secret_key": "raw_secret_key",
        },
        "worker_name": "worker-1",
    }

    formatted = formatter.format(record)

    assert "raw_db_password" not in formatted
    assert "raw_secret_key" not in formatted
    assert REDACTED_SENTINEL in formatted
    assert "worker-1" in formatted
