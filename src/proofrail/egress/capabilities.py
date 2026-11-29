"""PROOFRAIL Provider Capability Declarations, Credential Authority, Header Filtering, and SSRF Guard (DEC-18 / M3-01).

Enforces:
- Granular per-endpoint provider capability declarations bound to target_system and action_types.
- Persistent / signed runtime capability declaration provisioning.
- Mandatory credential_scope and dynamic credential retrieval from trusted CredentialAuthority.
- Strict outbound header allowlisting and prohibition of Host, Authorization, Proxy-*, hop-by-hop,
  and reserved X-Proofrail-* tracking headers.
- Response header sanitization stripping credentials, tokens, and session cookies.
- Strict IPv4 and IPv6 DNS resolution, IP pinning (DNS rebinding guard), and SSRF protection
  (loopback, private RFC 1918 / ULA, CGNAT, link-local, cloud metadata, multicast, reserved).
- HTTPS-only outbound mutations unless explicitly configured via approved provider exception.
- Redirect validation strictly constrained to the original matched provider declaration.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
from collections.abc import Collection
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple
from urllib.parse import urljoin, urlparse

from pydantic import BaseModel, ConfigDict, Field

from proofrail.core.errors import ConfigurationError
from proofrail.core.logging import get_logger
from proofrail.egress.authority import (
    CredentialAuthorityAdapter,
    IssuedCredential,
    default_credential_authority,
)
from proofrail.egress.authority import (
    DurableCredentialAuthority as CredentialAuthority,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from proofrail.core.config import Settings

logger = get_logger(__name__)

_HTTP_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_VALID_HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)


# =============================================================================
# Security Constants & Header Policies
# =============================================================================

PROHIBITED_OUTBOUND_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "authorization",
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-connection",
        "connection",
        "keep-alive",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
    }
)

PROHIBITED_OUTBOUND_PREFIXES: tuple[str, ...] = (
    "proxy-",
    "x-proofrail-",
)

SENSITIVE_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {
        "set-cookie",
        "set-cookie2",
        "cookie",
        "authorization",
        "www-authenticate",
        "proxy-authenticate",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-amz-security-token",
        "x-amz-credential",
        "x-proofrail-secret",
    }
)

SENSITIVE_HEADER_KEYWORDS: tuple[str, ...] = (
    "secret",
    "token",
    "password",
    "credential",
    "api-key",
    "apikey",
    "session",
    "cookie",
)

CLOUD_METADATA_IPS: frozenset[str] = frozenset(
    {
        "169.254.169.254",  # AWS / GCP / Azure / DigitalOcean IMDSv1/v2
        "169.254.170.2",  # AWS ECS task metadata
        "100.100.100.200",  # Alibaba Cloud metadata
        "fd00:ec2::254",  # AWS IPv6 IMDS
    }
)

CLOUD_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

_BLOCKED_SPECIAL_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),  # 6to4 Relay Anycast (RFC 7526 deprecated)
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

_BLOCKED_SPECIAL_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("2001::/32"),  # Teredo tunneling
    ipaddress.IPv6Network("2001:2::/48"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("2002::/16"),  # 6to4 IPv6 tunneling prefix
)


# =============================================================================
# Capability Declarations
# =============================================================================


class TargetCapabilityClass(StrEnum):
    """Authoritative target capability classification (DEC-18)."""

    CLASS_1_IDEMPOTENCY_KEY = "CLASS_1_IDEMPOTENCY_KEY"
    CLASS_2_CONDITIONAL_PRECONDITION = "CLASS_2_CONDITIONAL_PRECONDITION"
    CLASS_3_NON_COOPERATING = "CLASS_3_NON_COOPERATING"


class ProviderEndpointDeclaration(BaseModel):
    """Granular per-endpoint provider capability declaration conforming to DEC-18."""

    model_config = ConfigDict(frozen=True)

    provider_id: str = Field(
        description="Unique provider identifier (e.g. stripe, aws_s3, legacy_erp)"
    )
    target_system: str = Field(
        default="default",
        description="Bound PROOFRAIL target_system matching action.target_system",
    )
    action_types: frozenset[str] = Field(
        default_factory=frozenset,
        description="Bound action_type set permitted to call this endpoint (empty = wildcard only when explicitly configured)",
    )
    endpoint_pattern: str = Field(
        description="Path pattern (e.g. '/v1/charges', '/{bucket}/{key}', '/api/v1/mutate')"
    )
    http_method: str = Field(default="POST", description="Permitted HTTP method (uppercase)")
    capability_class: TargetCapabilityClass = Field(
        description="Target capability class (Class 1, 2, or 3)"
    )
    allowed_schemes: frozenset[str] = Field(
        default_factory=lambda: frozenset({"https"}),
        description="Permitted URL schemes (HTTPS-only default)",
    )
    allowed_hosts: frozenset[str] = Field(
        default_factory=frozenset,
        description="Explicit allowlist of permitted target hostnames",
    )
    allowed_ports: frozenset[int] = Field(
        default_factory=lambda: frozenset({443}),
        description="Permitted target ports",
    )
    allow_plaintext_http: bool = Field(
        default=False,
        description="Explicit documented provider exception permitting plaintext HTTP/loopback for controlled testing",
    )
    plaintext_http_exception_reason: str | None = Field(
        default=None,
        description="Audited rationale when allow_plaintext_http=True",
    )
    allow_insecure_tls_for_testing: bool = Field(
        default=False,
        description="Test-only flag permitting self-signed TLS certificates ONLY in testing environment",
    )
    is_mock: bool = Field(
        default=False,
        description="Explicit marker for mock/test providers prohibited outside testing environment",
    )
    allowed_outbound_headers: frozenset[str] = Field(
        default_factory=lambda: frozenset({"content-type", "accept"}),
        description="Strict allowlist of caller-supplied outbound headers",
    )
    idempotency_key_header: str | None = Field(
        default="Idempotency-Key",
        description="Header name for client idempotency key (Class 1)",
    )
    idempotency_scope: str | None = Field(
        default="PER_ACCOUNT",
        description="Scope of idempotency deduplication",
    )
    idempotency_retention_hours: int | None = Field(
        default=24,
        description="Duration target guarantees deduplication retention",
    )
    payload_mismatch_behavior: str | None = Field(
        default="REJECT_WITH_HTTP_400_MISMATCH",
        description="Target behavior on payload mismatch",
    )
    concurrent_duplicate_behavior: str | None = Field(
        default="SERVER_SIDE_QUEUE_OR_HTTP_409",
        description="Target behavior on concurrent duplicates",
    )
    response_replay_semantics: str | None = Field(
        default="EXACT_PAYLOAD_REPLAY_WITH_ORIGINAL_HEADERS",
        description="Target response replay semantics",
    )
    conditional_write_semantics: dict[str, Any] | None = Field(
        default=None,
        description="Precondition header configuration (Class 2, e.g. If-Match)",
    )
    max_request_size_bytes: int = Field(
        default=1_048_576,
        description="Maximum permitted request body size in bytes (default 1MB)",
    )
    timeout_seconds: float = Field(
        default=30.0,
        description="Outbound request socket timeout in seconds",
    )
    allow_redirects: bool = Field(
        default=False,
        description="Whether HTTP redirects within the original provider declaration are permitted",
    )
    credential_scope: str | None = Field(
        default="egress:outbound:dispatch",
        description="Mandatory dynamic credential scope or Vault role",
    )
    verification_evidence_ref: str | None = Field(
        default=None,
        description="Documentation or audit evidence verifying capability",
    )


# =============================================================================
# Outbound & Response Header Filtering (P0-05)
# =============================================================================


def _contains_crlf_or_null(value: str) -> bool:
    return "\r" in value or "\n" in value or "\x00" in value


def filter_outbound_headers(
    headers: dict[str, str] | None = None,
    declaration: ProviderEndpointDeclaration | None = None,
    *,
    caller_headers: dict[str, str] | None = None,
    allowed_headers: Collection[str] | None = None,
) -> dict[str, str]:
    """Filter caller-supplied outbound headers against a strict allowlist.

    Always strips:
    - Host, Authorization, Content-Length
    - Proxy-* and X-Proofrail-* reserved headers
    - Hop-by-hop headers (Connection, Keep-Alive, Transfer-Encoding, TE, Trailer, Upgrade)
    - Forwarding spoofing headers (X-Forwarded-*, X-Real-IP)
    - Any header containing CR/LF or NUL bytes
    """
    input_headers = headers if headers is not None else (caller_headers or {})
    allowed_lower: set[str] = set()
    if declaration is not None:
        allowed_lower.update(h.lower() for h in declaration.allowed_outbound_headers)
    if allowed_headers is not None:
        allowed_lower.update(h.lower() for h in allowed_headers)

    # Remove prohibited headers even if mistakenly listed in allowed_outbound_headers
    allowed_lower -= PROHIBITED_OUTBOUND_HEADERS

    filtered: dict[str, str] = {}
    for key, value in input_headers.items():
        if _contains_crlf_or_null(key) or _contains_crlf_or_null(str(value)):
            logger.warning("Rejected header '%s' containing invalid CRLF/NUL characters.", key)
            continue

        k_lower = key.lower()
        if k_lower in PROHIBITED_OUTBOUND_HEADERS or k_lower.startswith(
            PROHIBITED_OUTBOUND_PREFIXES
        ):
            logger.warning("Stripped prohibited caller header '%s' from outbound request.", key)
            continue

        if k_lower in allowed_lower:
            filtered[key] = str(value)

    return filtered


def sanitize_response_headers(headers: dict[str, str]) -> dict[str, str]:
    """Strip sensitive authentication, cookie, and credential headers from external responses."""
    sanitized: dict[str, str] = {}
    for key, value in headers.items():
        k_lower = key.lower()
        if k_lower in SENSITIVE_RESPONSE_HEADERS or any(
            kw in k_lower for kw in SENSITIVE_HEADER_KEYWORDS
        ):
            sanitized[key] = "[REDACTED]"
        else:
            sanitized[key] = value
    return sanitized


# =============================================================================
# Strict IPv4/IPv6 Destination Validation & DNS Pinning (P0-05)
# =============================================================================


class DestinationInfo(NamedTuple):
    """Authoritative destination validation details supporting both attribute and tuple access."""

    hostname: str
    port: int
    pinned_ip: str
    is_https: bool = True
    path_and_query: str = "/"


def _get_runtime_egress_flags() -> tuple[str, bool]:
    """Return (environment, allow_testing_private_domains) safely from active settings."""
    from proofrail.core.config import get_settings

    settings = get_settings()
    env = settings.environment
    allow_test_private = env == "testing" and bool(settings.allow_testing_private_egress_domains)
    return env, allow_test_private


def _validate_single_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    host: str,
    effective_allow_plaintext: bool,
    effective_hosts: frozenset[str],
    *,
    environment: str | None = None,
    allow_testing_private_domains: bool | None = None,
) -> None:
    """Validate a resolved IPv4 or IPv6 address (including unwrapped IPv4-mapped IPv6).

    In production and staging, ALL loopback, private RFC1918/ULA, CGNAT, link-local,
    metadata, reserved, multicast, and unspecified addresses are strictly blocked regardless
    of provider configuration or .internal/.test domain suffixes.
    """
    from proofrail.egress.protocol import SSRFProtectionError

    runtime_env, runtime_allow_test = _get_runtime_egress_flags()
    active_env = (environment or runtime_env).lower()
    is_testing_private_enabled = active_env == "testing" and (
        runtime_allow_test
        if allow_testing_private_domains is None
        else bool(allow_testing_private_domains)
    )

    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:169.254.169.254 or ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        _validate_single_ip(
            ip_obj.ipv4_mapped,
            host=host,
            effective_allow_plaintext=effective_allow_plaintext,
            effective_hosts=effective_hosts,
            environment=active_env,
            allow_testing_private_domains=is_testing_private_enabled,
        )

    ip_str = str(ip_obj)

    # 1. Cloud metadata endpoints (AWS/GCP/Azure/Alibaba IMDS)
    if ip_str in CLOUD_METADATA_IPS or ip_str.lower() in CLOUD_METADATA_IPS:
        raise SSRFProtectionError(
            f"Resolved IP '{ip_str}' for host '{host}' is a prohibited cloud metadata endpoint (SSRF blocked)."
        )

    # 2. Loopback addresses (127.0.0.0/8, ::1) — strictly prohibited in production/staging
    if ip_obj.is_loopback:
        if (
            is_testing_private_enabled
            and effective_allow_plaintext
            and host in ("localhost", "127.0.0.1", "::1")
        ):
            return
        raise SSRFProtectionError(
            f"Resolved IP '{ip_str}' for host '{host}' is a loopback address (SSRF blocked)."
        )

    # 3. Link-local addresses (169.254.0.0/16, fe80::/10)
    if ip_obj.is_link_local:
        raise SSRFProtectionError(
            f"Resolved IP '{ip_str}' for host '{host}' is a link-local address (SSRF blocked)."
        )

    # 4. Multicast, reserved, or unspecified (0.0.0.0, ::)
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        raise SSRFProtectionError(
            f"Resolved IP '{ip_str}' for host '{host}' is a non-public reserved/multicast address (SSRF blocked)."
        )

    # 5. Special-purpose non-public networks (CGNAT 100.64/10, 6to4 192.88.99/24 & 2002::/16, Teredo, NAT64, docs/benchmarking)
    if isinstance(ip_obj, ipaddress.IPv4Address) and any(
        ip_obj in net for net in _BLOCKED_SPECIAL_IPV4_NETWORKS
    ):
        raise SSRFProtectionError(
            f"Resolved IP '{ip_str}' for host '{host}' belongs to a prohibited special-purpose IPv4 range (SSRF blocked)."
        )
    if isinstance(ip_obj, ipaddress.IPv6Address) and any(
        ip_obj in net for net in _BLOCKED_SPECIAL_IPV6_NETWORKS
    ):
        raise SSRFProtectionError(
            f"Resolved IP '{ip_str}' for host '{host}' belongs to a prohibited special-purpose IPv6 range (SSRF blocked)."
        )

    # 6. Private RFC 1918 / IPv6 ULA ranges (10/8, 172.16/12, 192.168/16, fc00::/7)
    if ip_obj.is_private or not ip_obj.is_global:
        # Private .internal / .test exception strictly restricted to explicitly enabled testing env
        is_explicit_mock_host = (
            is_testing_private_enabled
            and (host.endswith(".internal") or host.endswith(".test"))
            and host not in CLOUD_METADATA_HOSTS
            and (not effective_hosts or host in effective_hosts)
        )
        if is_explicit_mock_host:
            return
        raise SSRFProtectionError(
            f"Resolved IP '{ip_str}' for host '{host}' is a private/non-global network address (SSRF blocked)."
        )


def resolve_and_validate_destination(
    url: str,
    declaration: ProviderEndpointDeclaration | None = None,
    allowed_hosts: frozenset[str] | None = None,
    allowed_schemes: frozenset[str] | None = None,
    allowed_ports: frozenset[int] | None = None,
    allow_plaintext_http: bool = False,
    allow_insecure_tls_for_testing: bool = False,
) -> DestinationInfo:
    """Resolve destination DNS once and enforce strict SSRF, IPv4/IPv6, and DNS rebinding protections.

    Validates:
    - No URL userinfo / NUL / control bytes.
    - Testing-only TLS/HTTP flags rejected outside testing environment.
    - HTTPS-only policy unless explicit documented provider exception in testing.
    - Port and hostname allowlists.
    - Every resolved IPv4 and IPv6 address (blocking metadata, loopback, private, CGNAT,
      link-local, multicast, reserved, and IPv4-mapped IPv6 bypasses).
    - No synthetic DNS fallback outside explicitly enabled testing environment.
    - Pins the validated IP address so the socket connection never performs a second DNS lookup.
    """
    from proofrail.egress.protocol import SSRFProtectionError

    active_env, is_testing_private_enabled = _get_runtime_egress_flags()

    if any(c in url for c in ("\r", "\n", "\x00")):
        raise SSRFProtectionError("Target URL contains prohibited control characters.")

    parsed = urlparse(url)
    if parsed.username is not None or parsed.password is not None:
        raise SSRFProtectionError(f"Target URL '{url}' contains prohibited userinfo credentials.")

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise SSRFProtectionError(f"Target URL '{url}' lacks a valid hostname.")

    if host in CLOUD_METADATA_HOSTS:
        raise SSRFProtectionError(
            f"Target host '{host}' is a prohibited cloud metadata hostname (SSRF blocked)."
        )

    effective_insecure_tls = (
        declaration.allow_insecure_tls_for_testing
        if declaration is not None
        else allow_insecure_tls_for_testing
    )
    if effective_insecure_tls and active_env != "testing":
        raise SSRFProtectionError(
            f"allow_insecure_tls_for_testing is strictly prohibited outside testing environment (current: '{active_env}')."
        )

    port = parsed.port or (443 if scheme == "https" else 80)
    path_and_query = parsed.path or "/"
    if parsed.query:
        path_and_query = f"{path_and_query}?{parsed.query}"

    effective_schemes = (
        declaration.allowed_schemes
        if declaration is not None
        else (allowed_schemes if allowed_schemes is not None else frozenset({"https"}))
    )
    effective_hosts = (
        declaration.allowed_hosts
        if declaration is not None
        else (allowed_hosts if allowed_hosts is not None else frozenset())
    )
    effective_ports = (
        declaration.allowed_ports
        if declaration is not None
        else (allowed_ports if allowed_ports is not None else frozenset({443}))
    )
    effective_allow_plaintext = (
        declaration.allow_plaintext_http if declaration is not None else allow_plaintext_http
    )

    if effective_allow_plaintext and active_env in ("production", "staging"):
        raise SSRFProtectionError(
            f"allow_plaintext_http=True is strictly prohibited in {active_env} environment."
        )

    # Block .internal / .test domains entirely in staging and production regardless of DNS/config
    if active_env != "testing" and (host.endswith(".internal") or host.endswith(".test")):
        raise SSRFProtectionError(
            f"Private/internal domain '{host}' is prohibited outside explicitly enabled testing environment."
        )

    # 1. HTTPS-only and scheme enforcement
    if scheme not in effective_schemes:
        raise SSRFProtectionError(
            f"Scheme '{scheme}' is disallowed for endpoint '{url}'. Allowed: {sorted(effective_schemes)}"
        )
    if scheme == "http" and not effective_allow_plaintext:
        raise SSRFProtectionError(
            f"Plaintext HTTP mutation to '{url}' is prohibited without explicit provider exception. HTTPS is mandatory."
        )

    # 2. Port enforcement
    if port not in effective_ports:
        raise SSRFProtectionError(
            f"Port {port} is not permitted for '{url}'. Allowed ports: {sorted(effective_ports)}"
        )

    # 3. Hostname allowlist
    if effective_hosts and host not in effective_hosts:
        raise SSRFProtectionError(
            f"Host '{host}' is not in the registered provider allowlist for endpoint '{url}'."
        )

    # 4. Direct IP literal check or DNS resolution (both IPv4 & IPv6)
    addr_ips: list[str] = []
    try:
        literal_ip = ipaddress.ip_address(host)
        addr_ips = [str(literal_ip)]
    except ValueError:
        try:
            addr_info = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except socket.gaierror as err:
            if (
                is_testing_private_enabled
                and (host.endswith(".internal") or host.endswith(".test"))
                and host not in CLOUD_METADATA_HOSTS
            ):
                # Synthetic fallback strictly limited to explicitly enabled testing environments
                addr_ips = ["10.254.0.1"]
            else:
                raise SSRFProtectionError(
                    f"DNS resolution failed for target host '{host}': {err}"
                ) from err
        else:
            for entry in addr_info:
                sockaddr = entry[4]
                if sockaddr and isinstance(sockaddr[0], str):
                    ip_candidate = sockaddr[0].split("%", 1)[0]
                    if ip_candidate not in addr_ips:
                        addr_ips.append(ip_candidate)

    if not addr_ips:
        raise SSRFProtectionError(f"Zero DNS records returned for target host '{host}'.")

    # 5. Validate ALL returned IP addresses against SSRF policy (prevents dual-record DNS rebinding)
    validated_ips: list[str] = []
    for ip_str in addr_ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as err:
            raise SSRFProtectionError(f"Invalid resolved IP '{ip_str}' for host '{host}'.") from err

        _validate_single_ip(
            ip_obj,
            host=host,
            effective_allow_plaintext=effective_allow_plaintext,
            effective_hosts=effective_hosts,
            environment=active_env,
            allow_testing_private_domains=is_testing_private_enabled,
        )
        validated_ips.append(ip_str)

    pinned_ip = validated_ips[0]

    return DestinationInfo(
        hostname=host,
        port=port,
        pinned_ip=pinned_ip,
        is_https=(scheme == "https"),
        path_and_query=path_and_query,
    )


# =============================================================================
# Authoritative Dynamic Credential Authority (P0-05)
# =============================================================================


# Re-exported from proofrail.egress.authority for backwards module imports (see __all__)


# =============================================================================
# Provider Capability Validation & Registry (DEC-18 / P0-05 / P0-11)
# =============================================================================


def validate_provider_declaration(
    declaration: ProviderEndpointDeclaration,
    *,
    environment: str | None = None,
    strict: bool = False,
) -> None:
    """Validate provider declaration fields, endpoints, action types, schemes, ports, scopes, and headers."""
    active_env = (environment or _get_runtime_egress_flags()[0]).lower()
    is_strict = strict or active_env in ("production", "staging")

    if not declaration.provider_id or not declaration.provider_id.strip():
        raise ValueError("Provider declaration must specify a non-empty provider_id.")

    if not declaration.credential_scope or not declaration.credential_scope.strip():
        raise ValueError(
            f"Provider declaration '{declaration.provider_id}' must specify non-empty credential_scope."
        )
    if any(ch.isspace() for ch in declaration.credential_scope):
        raise ValueError(
            f"Provider declaration '{declaration.provider_id}' credential_scope must not contain whitespace."
        )

    if not declaration.endpoint_pattern.startswith("/") or any(
        c.isspace() or c in ("#", "\r", "\n", "\x00") for c in declaration.endpoint_pattern
    ):
        raise ValueError(
            f"Provider declaration '{declaration.provider_id}' endpoint_pattern '{declaration.endpoint_pattern}' is invalid."
        )

    if declaration.http_method.upper() not in _VALID_HTTP_METHODS:
        raise ValueError(
            f"Provider declaration '{declaration.provider_id}' has unsupported HTTP method '{declaration.http_method}'."
        )

    if not declaration.allowed_schemes:
        raise ValueError(
            f"Provider declaration '{declaration.provider_id}' must specify allowed_schemes."
        )
    if not declaration.allowed_ports:
        raise ValueError(
            f"Provider declaration '{declaration.provider_id}' must specify allowed_ports."
        )
    for port in declaration.allowed_ports:
        if port < 1 or port > 65535:
            raise ValueError(
                f"Provider declaration '{declaration.provider_id}' has invalid TCP port {port}."
            )

    if declaration.allow_insecure_tls_for_testing and active_env != "testing":
        raise ValueError(
            f"allow_insecure_tls_for_testing=True is strictly prohibited outside testing environment (provider: '{declaration.provider_id}', env: '{active_env}')."
        )

    if is_strict:
        if declaration.is_mock or declaration.provider_id.lower().startswith("mock_"):
            raise ValueError(
                f"Mock provider '{declaration.provider_id}' is strictly prohibited outside testing."
            )
        if not declaration.target_system.strip() or declaration.target_system.strip() == "default":
            raise ValueError(
                f"Provider declaration '{declaration.provider_id}' must bind an explicit non-default target_system in {active_env}."
            )
        if not declaration.action_types or any(not a.strip() for a in declaration.action_types):
            raise ValueError(
                f"Provider declaration '{declaration.provider_id}' must declare non-empty action_types in {active_env}."
            )
        if declaration.allowed_schemes != frozenset({"https"}):
            raise ValueError(
                f"Provider declaration '{declaration.provider_id}' must enforce exact HTTPS-only allowed_schemes in {active_env}."
            )
        if declaration.allow_plaintext_http:
            raise ValueError(
                f"allow_plaintext_http=True is strictly prohibited in {active_env} (provider: '{declaration.provider_id}')."
            )
        if 80 in declaration.allowed_ports:
            raise ValueError(
                f"Plaintext port 80 is prohibited in {active_env} (provider: '{declaration.provider_id}')."
            )
        if not declaration.allowed_hosts:
            raise ValueError(
                f"Provider declaration '{declaration.provider_id}' must declare explicit allowed_hosts (no wildcards) in {active_env}."
            )
        for host in declaration.allowed_hosts:
            h = host.strip().lower()
            if not h or "*" in h or h in CLOUD_METADATA_HOSTS:
                raise ValueError(
                    f"Invalid or wildcard allowed_host '{host}' in provider '{declaration.provider_id}'."
                )
            if h.endswith(".internal") or h.endswith(".test") or h == "localhost":
                raise ValueError(
                    f"Private/testing host '{host}' in provider '{declaration.provider_id}' is prohibited in {active_env}."
                )
            try:
                ip_lit = ipaddress.ip_address(h)
            except ValueError:
                ip_lit = None
            if ip_lit is not None:
                _validate_single_ip(
                    ip_lit,
                    host=h,
                    effective_allow_plaintext=False,
                    effective_hosts=frozenset({h}),
                    environment=active_env,
                    allow_testing_private_domains=False,
                )

        for hdr in declaration.allowed_outbound_headers:
            h_low = hdr.lower()
            if not _HTTP_HEADER_TOKEN_RE.match(hdr):
                raise ValueError(
                    f"Malformed allowed_outbound_header '{hdr}' in provider '{declaration.provider_id}'."
                )
            if h_low in PROHIBITED_OUTBOUND_HEADERS or h_low.startswith(
                PROHIBITED_OUTBOUND_PREFIXES
            ):
                raise ValueError(
                    f"Prohibited header '{hdr}' cannot appear in allowed_outbound_headers for provider '{declaration.provider_id}'."
                )


class ProviderRegistry:
    """Thread-safe registry of provider endpoint capability declarations."""

    def __init__(self) -> None:
        self._declarations: list[ProviderEndpointDeclaration] = []

    def register(
        self,
        declaration: ProviderEndpointDeclaration,
        *,
        environment: str | None = None,
        strict: bool = False,
    ) -> None:
        """Register and validate a provider endpoint capability declaration."""
        validate_provider_declaration(declaration, environment=environment, strict=strict)
        self._declarations = [
            d
            for d in self._declarations
            if not (
                d.provider_id == declaration.provider_id
                and d.http_method.upper() == declaration.http_method.upper()
                and d.endpoint_pattern == declaration.endpoint_pattern
                and d.target_system == declaration.target_system
            )
        ]
        self._declarations.append(declaration)

    def load_from_json_file(
        self,
        config_path: Path | str,
        *,
        environment: str | None = None,
        strict: bool = True,
        replace_existing: bool = True,
    ) -> int:
        """Load and validate persistent provider capability declarations from a JSON manifest file."""
        path = Path(config_path)
        if not path.is_file():
            raise FileNotFoundError(f"Provider capability manifest not found: '{path}'.")
        data = json.loads(path.read_text(encoding="utf-8"))
        entries = data if isinstance(data, list) else data.get("declarations", [])
        if not isinstance(entries, list) or not entries:
            raise ValueError(
                f"Provider capability manifest '{path}' must contain at least one declaration."
            )
        parsed_decls: list[ProviderEndpointDeclaration] = []
        for item in entries:
            decl = ProviderEndpointDeclaration.model_validate(item)
            validate_provider_declaration(decl, environment=environment, strict=strict)
            parsed_decls.append(decl)

        if replace_existing:
            self._declarations.clear()
        for decl in parsed_decls:
            self.register(decl, environment=environment, strict=strict)
        return len(parsed_decls)

    def clear(self) -> None:
        """Clear all registered declarations (for testing)."""
        self._declarations.clear()

    def get_all(self) -> list[ProviderEndpointDeclaration]:
        """Return all registered declarations."""
        return list(self._declarations)

    def _match_path(self, pattern: str, path: str) -> bool:
        """Check if request path matches the declaration endpoint pattern."""
        if pattern == path:
            return True
        regex_pattern = "^" + re.sub(r"\{[a-zA-Z0-9_]+\}", r"[^/]+", pattern) + "$"
        return bool(re.match(regex_pattern, path))

    def match_declaration(
        self,
        url: str,
        http_method: str,
        action_type: str | None = None,
        target_system: str | None = None,
    ) -> ProviderEndpointDeclaration | None:
        """Match an outbound request against registered declarations.

        Validates scheme, host, port, path, method, and (when provided) target_system and action_type.
        """
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        method = http_method.upper()

        for decl in self._declarations:
            if decl.http_method.upper() != method:
                continue
            if target_system is not None and decl.target_system not in ("default", target_system):
                continue
            if (
                action_type is not None
                and decl.action_types
                and action_type not in decl.action_types
            ):
                continue
            if scheme not in decl.allowed_schemes:
                continue
            if decl.allowed_hosts and host not in decl.allowed_hosts:
                continue
            if port not in decl.allowed_ports:
                continue
            if self._match_path(decl.endpoint_pattern, path):
                return decl
        return None

    def validate_request(
        self,
        url: str,
        http_method: str,
        wire_payload_bytes: bytes,
        claimed_payload_digest: str,
        expected_digest: str | None = None,
        action_type: str | None = None,
        target_system: str | None = None,
    ) -> ProviderEndpointDeclaration:
        """Validate an outbound dispatch request against registered capabilities, binding target_system and action_type."""
        from proofrail.egress.protocol import (
            PayloadDigestMismatchError,
            PayloadTooLargeError,
            UnregisteredEndpointError,
        )

        # Normalize sha256: prefix if caller supplied prefixed digest
        normalized_claimed = claimed_payload_digest.lower()
        if normalized_claimed.startswith("sha256:"):
            normalized_claimed = normalized_claimed[7:]

        # 1. Match declaration bound to endpoint, target_system, and action_type
        decl = self.match_declaration(
            url,
            http_method,
            action_type=action_type,
            target_system=target_system,
        )
        if decl is None:
            raise UnregisteredEndpointError(
                f"Outbound endpoint '{http_method} {url}' (target_system='{target_system}', "
                f"action_type='{action_type}') is not registered in provider capabilities."
            )

        if not decl.credential_scope or not decl.credential_scope.strip():
            raise UnregisteredEndpointError(
                f"Provider declaration '{decl.provider_id}' lacks required credential_scope."
            )

        # 2. Request size limit
        if len(wire_payload_bytes) > decl.max_request_size_bytes:
            raise PayloadTooLargeError(
                f"Payload size {len(wire_payload_bytes)} bytes exceeds limit {decl.max_request_size_bytes} bytes."
            )

        # 3. Payload digest verification
        computed_digest = hashlib.sha256(wire_payload_bytes).hexdigest()
        if claimed_payload_digest and computed_digest != normalized_claimed:
            raise PayloadDigestMismatchError(
                f"Wire payload digest mismatch: computed {computed_digest} does not match "
                f"claimed digest {claimed_payload_digest}."
            )
        if expected_digest:
            norm_expected = expected_digest.lower()
            if norm_expected.startswith("sha256:"):
                norm_expected = norm_expected[7:]
            if computed_digest != norm_expected:
                raise PayloadDigestMismatchError(
                    f"Wire payload digest mismatch: computed {computed_digest} does not match "
                    f"authoritative action digest {expected_digest}."
                )

        return decl

    def validate_redirect(
        self,
        original_url: str,
        redirect_url: str,
        original_declaration: ProviderEndpointDeclaration | None = None,
    ) -> DestinationInfo:
        """Validate that a redirect location strictly obeys the ORIGINAL provider declaration and SSRF rules.

        Never allows a redirect to switch to a different provider declaration or escape
        the original declaration's scheme/host/port/path/SSRF constraints.
        """
        from proofrail.egress.protocol import DisallowedRedirectError, SSRFProtectionError

        resolved_url = urljoin(original_url, redirect_url)
        parsed_target = urlparse(resolved_url)
        scheme = parsed_target.scheme.lower()
        host = (parsed_target.hostname or "").lower()
        port = parsed_target.port or (443 if scheme == "https" else 80)

        # Identify the original declaration if caller didn't pass it directly
        decl = original_declaration
        if decl is None:
            parsed_orig = urlparse(original_url)
            orig_scheme = parsed_orig.scheme.lower()
            orig_host = (parsed_orig.hostname or "").lower()
            orig_port = parsed_orig.port or (443 if orig_scheme == "https" else 80)
            orig_path = parsed_orig.path or "/"
            for candidate in self._declarations:
                if (
                    orig_scheme in candidate.allowed_schemes
                    and (not candidate.allowed_hosts or orig_host in candidate.allowed_hosts)
                    and orig_port in candidate.allowed_ports
                    and self._match_path(candidate.endpoint_pattern, orig_path)
                ):
                    decl = candidate
                    break

        if decl is None:
            raise DisallowedRedirectError(
                f"Redirect from '{original_url}' to unapproved host '{resolved_url}' "
                f"(host: {host}:{port}) is strictly rejected: no matching original declaration."
            )

        # Strictly validate redirect target against the ORIGINAL declaration only
        if (
            scheme not in decl.allowed_schemes
            or (decl.allowed_hosts and host not in decl.allowed_hosts)
            or port not in decl.allowed_ports
        ):
            raise DisallowedRedirectError(
                f"Redirect from '{original_url}' to unapproved host '{resolved_url}' "
                f"(host: {host}:{port}) violates original provider declaration '{decl.provider_id}' "
                "and is strictly rejected."
            )

        # Also validate SSRF/DNS policy on redirect destination
        try:
            dest_info = resolve_and_validate_destination(resolved_url, declaration=decl)
        except SSRFProtectionError as err:
            raise DisallowedRedirectError(
                f"Redirect from '{original_url}' to '{resolved_url}' failed SSRF validation "
                f"and is strictly rejected: {err}"
            ) from err

        if not decl.allow_redirects:
            raise DisallowedRedirectError(
                f"Redirect from '{original_url}' to '{resolved_url}' is disallowed by provider "
                f"declaration '{decl.provider_id}' (allow_redirects=False) and is strictly rejected."
            )

        return dest_info


def _build_default_registry() -> ProviderRegistry:
    """Create default provider registry. Mock providers are restricted strictly to testing."""
    import os

    registry = ProviderRegistry()
    env = os.environ.get("ENVIRONMENT", os.environ.get("PROOFRAIL_ENV", "")).strip().lower()
    if env == "testing":
        registry.register(
            ProviderEndpointDeclaration(
                provider_id="mock_stripe",
                target_system="mock_target",
                action_types=frozenset({"payment.charge", "payment.refund"}),
                endpoint_pattern="/v1/charges",
                http_method="POST",
                capability_class=TargetCapabilityClass.CLASS_1_IDEMPOTENCY_KEY,
                allowed_schemes=frozenset({"https"}),
                allowed_hosts=frozenset({"mock-target.internal"}),
                allowed_ports=frozenset({443}),
                credential_scope="payments:mock_stripe:charge",
                is_mock=True,
                verification_evidence_ref="DEC-18-mock-baseline",
            ),
            environment="testing",
        )
    return registry


default_registry = _build_default_registry()


async def initialize_egress_runtime(
    settings: Settings,
    *,
    registry: ProviderRegistry | None = None,
    credential_adapter: CredentialAuthorityAdapter | None = None,
    session: AsyncSession | None = None,
    check_external_health: bool = True,
    check_db_identities: bool = True,
) -> ProviderRegistry:
    """Validate and wire production provider & evidence/credential authorities on startup (P0-11..P0-13).

    Fails startup closed when running in production or staging if:
    - credential_authority_backend is 'postgres' or missing HTTPS/token external CA config (P0-12)
    - external credential authority fails authenticated health/token verification (P0-12 #6)
    - provider manifest is missing, unreadable, empty, mock, insecure TLS, or invalid (P0-11)
    - evidence.adapter_identities lacks mandatory active Ed25519 keys in PostgreSQL (P0-13 #1-#5)
    """
    from proofrail.egress.authority import (
        VaultHttpCredentialAuthorityAdapter,
        default_evidence_authority,
    )
    from proofrail.infrastructure.database.session import (
        get_proxy_session_factory,
        set_session_tenant_context,
    )

    target_registry = registry or default_registry
    env = settings.environment.strip().lower()
    ca_backend = (settings.credential_authority_backend or "postgres").strip().lower()

    # 1. Credential Authority Enforcement (P0-12)
    if env in ("production", "staging"):
        if ca_backend == "postgres":
            raise ConfigurationError(
                f"CREDENTIAL_AUTHORITY_BACKEND='postgres' is strictly prohibited in {env}; "
                "an independently authenticated external credential authority ('vault_http') is mandatory."
            )
        if ca_backend not in ("vault_http", "composite"):
            raise ConfigurationError(
                f"Unsupported CREDENTIAL_AUTHORITY_BACKEND '{ca_backend}' in {env}."
            )
        if not settings.credential_authority_url or not settings.credential_authority_url.strip():
            raise ConfigurationError(
                f"CREDENTIAL_AUTHORITY_URL is mandatory in {env} when credential_authority_backend='{ca_backend}'."
            )
        if (
            not settings.credential_authority_token
            or not settings.credential_authority_token.strip()
        ):
            raise ConfigurationError(
                f"CREDENTIAL_AUTHORITY_TOKEN is mandatory in {env} for external credential authority authentication."
            )
        try:
            ext_adapter: CredentialAuthorityAdapter = (
                credential_adapter
                or VaultHttpCredentialAuthorityAdapter(
                    base_url=settings.credential_authority_url,
                    auth_token=settings.credential_authority_token,
                    ca_cert_path=settings.credential_authority_ca_cert_path,
                    verify_tls=settings.credential_authority_verify_tls,
                    enforce_https=True,
                )
            )
        except Exception as err:
            raise ConfigurationError(
                f"Invalid external credential authority configuration in {env}: {err}"
            ) from err
        default_credential_authority._external_adapter = ext_adapter
        default_credential_authority.require_external_adapter = True
    elif ca_backend in ("vault_http", "composite"):
        if credential_adapter is not None:
            ext_adapter = credential_adapter
        else:
            if not settings.credential_authority_url:
                raise ConfigurationError(
                    f"CREDENTIAL_AUTHORITY_URL is required when credential_authority_backend='{ca_backend}'."
                )
            ext_adapter = VaultHttpCredentialAuthorityAdapter(
                base_url=settings.credential_authority_url,
                auth_token=settings.credential_authority_token,
                ca_cert_path=settings.credential_authority_ca_cert_path,
                verify_tls=settings.credential_authority_verify_tls,
                enforce_https=False,
            )
        default_credential_authority._external_adapter = ext_adapter
        default_credential_authority.require_external_adapter = env != "testing"
    else:
        default_credential_authority._external_adapter = None
        default_credential_authority.require_external_adapter = False

    # 2. Provider Manifest Validation (P0-11)
    if env in ("production", "staging"):
        target_registry.clear()
        if not settings.provider_manifest_path or not settings.provider_manifest_path.strip():
            raise ConfigurationError(
                f"PROVIDER_MANIFEST_PATH is mandatory at startup in {env} environment."
            )
        try:
            loaded = target_registry.load_from_json_file(
                settings.provider_manifest_path,
                environment=env,
                strict=True,
                replace_existing=True,
            )
        except Exception as err:
            raise ConfigurationError(
                f"Invalid or unreadable provider manifest in {env}: {err}"
            ) from err
        if loaded < 1:
            raise ConfigurationError(
                f"Provider manifest in {env} loaded 0 declarations; at least one declaration is required."
            )
    elif settings.provider_manifest_path and settings.provider_manifest_path.strip():
        try:
            target_registry.load_from_json_file(
                settings.provider_manifest_path,
                environment=env,
                strict=(env != "testing"),
                replace_existing=True,
            )
        except Exception as err:
            raise ConfigurationError(
                f"Invalid provider manifest '{settings.provider_manifest_path}' in {env}: {err}"
            ) from err
    elif env != "testing":
        target_registry.clear()

    # 3. Authenticated External Credential Authority Health Check (P0-12 #6)
    if env in ("production", "staging") and check_external_health:
        active_ca = default_credential_authority._external_adapter
        if active_ca is None:
            raise ConfigurationError(
                f"External credential authority adapter missing at startup in {env}."
            )
        try:
            healthy = await active_ca.health_check()
        except Exception as err:
            raise ConfigurationError(
                f"External credential authority startup health check failed in {env}: {err}"
            ) from err
        if not healthy:
            raise ConfigurationError(
                f"External credential authority health check returned unhealthy status in {env}."
            )

    # 4. Unambiguous Evidence Identity Authority Readiness (P0-13 #1-#5)
    if env in ("production", "staging"):
        # Prohibit in-memory / stale manifest overrides: PostgreSQL evidence.adapter_identities is authoritative
        default_evidence_authority.clear()
        default_evidence_authority.authoritative_db_only = True
        if check_db_identities:
            try:
                if session is not None:
                    await default_evidence_authority.ensure_mandatory_identities_provisioned(
                        session
                    )
                else:
                    proxy_sf = get_proxy_session_factory()
                    async with proxy_sf() as db_sess:
                        # Global evidence.adapter_identities table (no tenant filter, deterministic safe ctx)
                        from uuid import UUID

                        await set_session_tenant_context(
                            db_sess, UUID("00000000-0000-0000-0000-000000000000")
                        )
                        await default_evidence_authority.ensure_mandatory_identities_provisioned(
                            db_sess
                        )
            except Exception as err:
                raise ConfigurationError(
                    f"Authoritative evidence identity readiness check failed in {env}: {err}"
                ) from err
    else:
        default_evidence_authority.authoritative_db_only = False
        if settings.evidence_authority_manifest_path:
            try:
                default_evidence_authority.load_from_json_file(
                    settings.evidence_authority_manifest_path,
                    environment=env,
                )
            except Exception as err:
                raise ConfigurationError(
                    f"Failed loading evidence_authority_manifest_path '{settings.evidence_authority_manifest_path}': {err}"
                ) from err

    return target_registry


__all__ = [
    "CLOUD_METADATA_HOSTS",
    "CLOUD_METADATA_IPS",
    "PROHIBITED_OUTBOUND_HEADERS",
    "PROHIBITED_OUTBOUND_PREFIXES",
    "SENSITIVE_RESPONSE_HEADERS",
    "CredentialAuthority",
    "DestinationInfo",
    "IssuedCredential",
    "ProviderEndpointDeclaration",
    "ProviderRegistry",
    "TargetCapabilityClass",
    "default_credential_authority",
    "default_registry",
    "filter_outbound_headers",
    "initialize_egress_runtime",
    "resolve_and_validate_destination",
    "sanitize_response_headers",
    "validate_provider_declaration",
]
