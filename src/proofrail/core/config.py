"""PROOFRAIL application settings and environment-variable management."""

import math
from collections import Counter
from functools import lru_cache
from typing import Any, Self
from urllib.parse import urlparse
from uuid import UUID

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

VALID_ENVIRONMENTS: frozenset[str] = frozenset({"development", "testing", "staging", "production"})

PREVIOUS_HARDCODED_JWT_SECRET: str = "proofrail_production_jwt_signing_secret_key_32bytes_minimum"
DEV_FALLBACK_JWT_SECRET: str = "proofrail_dev_jwt_secret_key_not_for_production_32b"

KNOWN_DEV_PASSWORDS = frozenset(
    {
        "proofrail_app_dev_pw",
        "proofrail_migrator_dev_pw",
        "proofrail_admin_dev_pw",
        "proofrail_auth_dev_pw",
        "proofrail_recovery_dev_pw",
        "proofrail_dispatcher_dev_pw",
        "proofrail_proxy_dev_pw",
        "password",
        "changeme",
        "admin",
        "root",
        "postgres",
        "secret",
        "123456",
    }
)


def calculate_shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy in bits per character.

    H = -SUM(p_i * log2(p_i)) over character frequencies.

    NOTE: Shannon entropy is a statistical metric evaluating character distribution uniformity,
    NOT a proof of true cryptographic randomness. Cryptographic unpredictability stems strictly
    from vetted CSPRNG generation (such as secrets.token_urlsafe(32) or /dev/urandom) combined with
    secure out-of-band secret manager injection. In configuration validation, Shannon entropy and
    character diversity serve as heuristic structural filters against trivial, predictable,
    or low-diversity strings.
    """
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _parse_url_credentials(url: str | None) -> tuple[str | None, str | None]:
    """Safely extract and unquote the username and password from a database connection URL."""
    if not url:
        return None, None
    try:
        from urllib.parse import unquote, urlsplit

        parsed = urlsplit(url)
        username = unquote(parsed.username) if parsed.username is not None else None
        password = unquote(parsed.password) if parsed.password is not None else None
        return username, password
    except Exception:
        return None, None


def _extract_url_password(url: str | None) -> str | None:
    """Safely extract the unquoted password component from a database connection URL."""
    return _parse_url_credentials(url)[1]


class Settings(BaseSettings):
    """Authoritative platform configuration loaded from environment variables and .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application settings
    environment: str = Field(
        default="",
        validation_alias=AliasChoices("environment", "ENVIRONMENT", "PROOFRAIL_ENV"),
        description="Runtime environment (development, testing, staging, production)",
    )
    log_level: str = Field(default="INFO", description="Log verbosity level")
    app_host: str = Field(default="0.0.0.0", description="Bind host for API server")
    app_port: int = Field(default=8000, description="Bind port for API server")
    debug: bool = Field(default=False, description="Debug mode flag")

    # PostgreSQL Database settings (Application Runtime Role: proofrail_app)
    database_host: str = Field(default="localhost", description="PostgreSQL host")
    database_port: int = Field(default=5432, description="PostgreSQL port")
    database_user: str = Field(
        default="proofrail_app", description="PostgreSQL runtime user (non-superuser, no-bypassrls)"
    )
    database_password: str = Field(
        default="proofrail_app_dev_pw", description="PostgreSQL runtime password"
    )
    database_name: str = Field(default="proofrail", description="PostgreSQL database name")

    # PostgreSQL Migration settings (Schema Owner Role: proofrail_migrator)
    migration_user: str = Field(
        default="proofrail_migrator", description="PostgreSQL migration user (schema owner)"
    )
    migration_password: str = Field(
        default="proofrail_migrator_dev_pw", description="PostgreSQL migration password"
    )

    # PostgreSQL Pre-Authentication Role (Dedicated Auth Role: proofrail_auth)
    auth_database_user: str = Field(
        default="proofrail_auth",
        description="PostgreSQL pre-authentication user (non-superuser, no-bypassrls)",
    )
    auth_database_password: str | None = Field(
        default=None, description="PostgreSQL pre-authentication password"
    )

    # PostgreSQL Recovery Role (Dedicated Recovery Discovery Role: proofrail_recovery)
    recovery_database_user: str = Field(
        default="proofrail_recovery",
        description="PostgreSQL recovery worker user (non-superuser, no-bypassrls, discovery only)",
    )
    recovery_database_password: str | None = Field(
        default=None, description="PostgreSQL recovery database password"
    )

    # PostgreSQL Protected Dispatch Role (Dedicated Protected Storage Boundary: proofrail_dispatcher)
    dispatcher_database_user: str = Field(
        default="proofrail_dispatcher",
        description="PostgreSQL dispatcher worker user (non-superuser, no-bypassrls, dispatch boundary only)",
    )
    dispatcher_database_password: str | None = Field(
        default=None, description="PostgreSQL dispatcher database password"
    )

    # PostgreSQL Controlled Egress Proxy Role (Dedicated Physical Boundary: proofrail_proxy)
    proxy_database_user: str = Field(
        default="proofrail_proxy",
        description="PostgreSQL egress proxy worker user (non-superuser, no-bypassrls, egress boundary only)",
    )
    proxy_database_password: str | None = Field(
        default=None, description="PostgreSQL egress proxy database password"
    )

    database_pool_size: int = Field(default=20, description="SQLAlchemy connection pool size")
    database_max_overflow: int = Field(
        default=10, description="SQLAlchemy connection pool max overflow"
    )
    database_pool_timeout: int = Field(
        default=30, description="SQLAlchemy connection pool timeout in seconds"
    )
    database_pool_recycle: int = Field(
        default=1800, description="SQLAlchemy connection pool recycle in seconds"
    )
    database_echo: bool = Field(default=False, description="Log generated SQL statements")

    # Explicit Database URL overrides
    database_url: str | None = Field(
        default=None, description="Explicit async database connection URL (runtime role)"
    )
    database_sync_url: str | None = Field(
        default=None, description="Explicit sync database connection URL (runtime role)"
    )
    migration_database_url_override: str | None = Field(
        default=None, description="Explicit sync migration connection URL (migrator role)"
    )
    auth_database_url_override: str | None = Field(
        default=None, description="Explicit async database connection URL (authentication role)"
    )
    recovery_database_url_override: str | None = Field(
        default=None, description="Explicit async database connection URL (recovery role)"
    )
    dispatcher_database_url_override: str | None = Field(
        default=None, description="Explicit async database connection URL (dispatcher role)"
    )
    proxy_database_url_override: str | None = Field(
        default=None, description="Explicit async database connection URL (egress proxy role)"
    )

    # Redis Coordination settings
    redis_host: str = Field(default="localhost", description="Redis host")
    redis_port: int = Field(default=6379, description="Redis port")
    redis_db: int = Field(default=0, description="Redis database index")
    redis_password: str | None = Field(default=None, description="Redis auth password")
    redis_max_connections: int = Field(default=50, description="Max Redis connection pool size")
    redis_socket_timeout: float = Field(default=5.0, description="Redis socket timeout in seconds")
    redis_health_check_interval: int = Field(
        default=30, description="Redis health check interval in seconds"
    )
    redis_url: str | None = Field(default=None, description="Explicit Redis connection URL")

    # Multi-Tenant Isolation
    enforce_tenant_isolation: bool = Field(
        default=True, description="Strictly enforce PostgreSQL RLS and session tenant setting"
    )
    default_tenant_id: UUID | None = Field(
        default=UUID("00000000-0000-0000-0000-000000000001"),
        description="Fallback tenant ID strictly restricted to development/testing",
    )
    # Milestone 1: Authentication & Authorization Security
    secret_key: str = Field(
        default="",
        validation_alias=AliasChoices(
            "secret_key", "SECRET_KEY", "JWT_SECRET_KEY", "PROOFRAIL_SECRET_KEY"
        ),
        description="Secret key for signing and verifying JWT session tokens",
    )
    jwt_expiration_minutes: int = Field(
        default=60,
        description="JWT session token validity window in minutes",
    )
    internal_auth_key_id: str = Field(
        default="",
        validation_alias=AliasChoices(
            "internal_auth_key_id", "INTERNAL_AUTH_KEY_ID", "PROOFRAIL_INTERNAL_AUTH_KEY_ID"
        ),
        description="Active internal authorization key identifier for HMAC assertions",
    )
    internal_auth_secret: str = Field(
        default="",
        validation_alias=AliasChoices(
            "internal_auth_secret", "INTERNAL_AUTH_SECRET", "PROOFRAIL_INTERNAL_AUTH_SECRET"
        ),
        description="Shared secret for signing internal database administrative authorization assertions",
    )
    production_tenant_isolation_available: bool = Field(
        default=False,
        description="Indicates whether production-grade authentication-derived tenant isolation is active",
    )

    # Milestone 3: Controlled Egress Proxy, Provider Manifests, & Authorities (P0-07..P0-11)
    provider_manifest_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "provider_manifest_path",
            "PROVIDER_MANIFEST_PATH",
            "PROOFRAIL_PROVIDER_MANIFEST_PATH",
        ),
        description="Path to signed/validated provider capability manifest JSON (mandatory in staging/production)",
    )
    evidence_authority_manifest_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "evidence_authority_manifest_path",
            "EVIDENCE_AUTHORITY_MANIFEST_PATH",
            "PROOFRAIL_EVIDENCE_AUTHORITY_MANIFEST_PATH",
        ),
        description="Path to independent Ed25519 public-key manifest for evidence adapters and operators",
    )
    credential_authority_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "credential_authority_url",
            "CREDENTIAL_AUTHORITY_URL",
            "PROOFRAIL_CREDENTIAL_AUTHORITY_URL",
        ),
        description="Base URL of external Credential Authority (e.g. Vault Transit/Lease API)",
    )
    credential_authority_token: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "credential_authority_token",
            "CREDENTIAL_AUTHORITY_TOKEN",
            "PROOFRAIL_CREDENTIAL_AUTHORITY_TOKEN",
        ),
        description="Authentication token for external Credential Authority",
    )
    credential_authority_backend: str = Field(
        default="postgres",
        validation_alias=AliasChoices(
            "credential_authority_backend",
            "CREDENTIAL_AUTHORITY_BACKEND",
            "PROOFRAIL_CREDENTIAL_AUTHORITY_BACKEND",
        ),
        description="Active Credential Authority backend: postgres (dev/testing only), vault_http, or composite",
    )
    credential_authority_ca_cert_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "credential_authority_ca_cert_path",
            "CREDENTIAL_AUTHORITY_CA_CERT_PATH",
            "PROOFRAIL_CREDENTIAL_AUTHORITY_CA_CERT_PATH",
        ),
        description="Optional PEM CA bundle path for verifying TLS connections to external Credential Authority",
    )
    credential_authority_verify_tls: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "credential_authority_verify_tls",
            "CREDENTIAL_AUTHORITY_VERIFY_TLS",
            "PROOFRAIL_CREDENTIAL_AUTHORITY_VERIFY_TLS",
        ),
        description="Verify TLS certificates for external Credential Authority connections (mandatory True in staging/production)",
    )
    allow_testing_private_egress_domains: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "allow_testing_private_egress_domains",
            "ALLOW_TESTING_PRIVATE_EGRESS_DOMAINS",
            "PROOFRAIL_ALLOW_TESTING_PRIVATE_EGRESS_DOMAINS",
        ),
        description="Testing-only opt-in permitting .internal/.test/loopback egress targets; strictly forbidden outside testing",
    )

    # CORS, Ingress Failover, Temporal Orchestration, OTel, Evidence Ledger & WORM (M1-M4)
    cors_allowed_origins: list[str] = Field(
        default_factory=list,
        description="Allowed CORS origins for operator dashboard (wildcard '*' rejected in staging/production)",
    )
    ingress_frozen: bool = Field(
        default=False,
        description="Operational emergency switch returning HTTP 503 X-Proofrail-State: INGRESS_FROZEN on new proposals",
    )
    temporal_host: str = Field(
        default="localhost:7233",
        description="Temporal frontend gRPC endpoint host:port",
    )
    temporal_namespace: str = Field(
        default="default",
        description="Temporal namespace for workflow dispatch",
    )
    temporal_task_queue: str = Field(
        default="proofrail-action-execution",
        description="Temporal worker task queue name",
    )
    temporal_enabled: bool = Field(
        default=False,
        description="Enable live Temporal server workflow submission (uses local orchestrator/Time-skipping env when False)",
    )
    temporal_tls_enabled: bool = Field(
        default=False,
        description="Require TLS for Temporal gRPC connections in staging/production",
    )
    temporal_tls_ca_cert_path: str | None = Field(
        default=None,
        description="Optional PEM CA bundle for validating the Temporal server certificate",
    )
    temporal_tls_client_cert_path: str | None = Field(
        default=None,
        description="Optional PEM mTLS client certificate path for Temporal",
    )
    temporal_tls_client_key_path: str | None = Field(
        default=None,
        description="Optional PEM mTLS client private key path for Temporal",
    )
    temporal_tls_server_name: str | None = Field(
        default=None,
        description="Optional TLS server-name override for the Temporal frontend",
    )
    temporal_api_key: str | None = Field(
        default=None,
        description="Optional Temporal API key; transmitted only over verified TLS",
    )
    otel_enabled: bool = Field(
        default=False,
        description="Enable OpenTelemetry SDK exporter and W3C TraceContext instrumentation",
    )
    otel_service_name: str = Field(
        default="proofrail-core",
        description="OpenTelemetry service.name resource attribute",
    )
    otel_exporter_otlp_endpoint: str | None = Field(
        default=None,
        description="OTLP/gRPC or HTTP exporter endpoint (HTTPS/TLS required in staging/production)",
    )
    otel_exporter_verify_tls: bool = Field(
        default=True,
        description="Verify TLS certificates for OTLP telemetry exporter (mandatory True in staging/production)",
    )
    otel_exporter_ca_cert_path: str | None = Field(
        default=None,
        description="Optional PEM CA certificate path for verifying OTLP TLS connections",
    )
    evidence_batch_interval_ms: int = Field(
        default=100,
        ge=10,
        le=60000,
        description="Micro-batch committer flush interval in milliseconds (ADR 0006 default: 100ms)",
    )
    evidence_discovery_failure_threshold: int = Field(
        default=2,
        ge=1,
        le=20,
        description="Consecutive tenant-discovery failures before marking evidence committer readiness DOWN",
    )
    worker_health_port: int = Field(
        default=8081,
        ge=1,
        le=65535,
        description="HTTP health/readiness probe port exposed by Temporal proofrail-worker",
    )
    ledger_hmac_secret: str = Field(
        default="",
        description="Keyed BLAKE3-MAC dev/testing secret (unused for staging/production evidence signing)",
    )
    evidence_signer_backend: str = Field(
        default="",
        description="Evidence signer backend: 'local' (dev/testing only) or 'external_http_kms'",
    )
    evidence_signer_url: str | None = Field(
        default=None,
        description="HTTPS base URL of external Vault Transit / KMS evidence signing service",
    )
    evidence_signer_token: str | None = Field(
        default=None,
        description="Bearer authentication token for external evidence signer",
    )
    evidence_signer_ca_cert_path: str | None = Field(
        default=None,
        description="Optional PEM CA certificate path for verifying external signer TLS",
    )
    evidence_signer_verify_tls: bool = Field(
        default=True,
        description="Verify TLS certificates on external evidence signer requests",
    )
    evidence_signer_key_version: str = Field(
        default="dev-ed25519-v1",
        description="Active signing key version registered in trusted public key manifest",
    )
    evidence_trusted_public_keys: dict[str, str] = Field(
        default_factory=dict,
        description="Trusted key_version -> Ed25519 PEM public key mapping provisioned out-of-band",
    )
    evidence_revoked_key_versions: list[str] = Field(
        default_factory=list,
        description="Explicitly revoked evidence key versions rejected during signing and verification",
    )
    s3_worm_bucket: str | None = Field(
        default=None,
        description="S3 bucket configured with Object Lock COMPLIANCE Mode for Merkle roots",
    )
    s3_worm_retention_days: int = Field(
        default=365,
        ge=1,
        le=36500,
        description="Object Lock COMPLIANCE retention duration in days for WORM manifests",
    )
    s3_worm_verify_tls: bool = Field(
        default=True,
        description="Verify TLS certificates for S3 WORM connections",
    )
    s3_worm_ca_cert_path: str | None = Field(
        default=None,
        description="Optional CA bundle path for S3 WORM TLS verification",
    )
    s3_ephemeral_bucket: str | None = Field(
        default=None,
        description="S3 bucket for 14-day Stream C ephemeral AES-256-GCM raw captures (no COMPLIANCE Object Lock)",
    )
    s3_endpoint_url: str | None = Field(
        default=None,
        description="Optional custom S3-compatible endpoint URL (e.g. MinIO/LocalStack in local/CI)",
    )
    stream_c_kms_url: str | None = Field(
        default=None,
        description="HTTPS base URL of external KMS/Vault Transit service for Stream C DEK envelope wrapping",
    )
    stream_c_kms_token: str | None = Field(
        default=None,
        description="Bearer authentication token for external Stream C KMS endpoint",
    )
    stream_c_kms_key_id: str | None = Field(
        default=None,
        description="External KMS key identifier/transit path for Stream C DEK wrapping",
    )
    stream_c_kms_ca_cert_path: str | None = Field(
        default=None,
        description="Optional PEM CA certificate path for verifying Stream C KMS TLS",
    )
    stream_c_kms_verify_tls: bool = Field(
        default=True,
        description="Verify TLS certificates on Stream C KMS requests",
    )
    worm_archive_local_dir: str | None = Field(
        default=None,
        description="Optional local filesystem directory for WORM/Stream C dev/testing object verification",
    )
    egress_proxy_url: str = Field(
        default="http://localhost:8000/egress/v1",
        description="Controlled egress proxy base URL used by execution workers",
    )

    @field_validator("default_tenant_id", mode="before")
    @classmethod
    def parse_null_default_tenant_id(cls, v: Any) -> Any:
        """Allow explicit null sentinels from environment/secret stores to disable tenant fallback."""
        if isinstance(v, str) and v.strip().lower() in ("", "none", "null"):
            return None
        return v

    @field_validator("environment", mode="before")
    @classmethod
    def validate_environment(cls, v: Any) -> str:
        """Validate and normalize environment name, strictly failing closed on invalid or unknown values."""
        if v is None or (isinstance(v, str) and not v.strip()):
            raise ValueError(
                "ENVIRONMENT must be explicitly configured and non-empty. "
                f"Supported environments are: {', '.join(sorted(VALID_ENVIRONMENTS))}."
            )
        env = str(v).strip().lower()
        if env not in VALID_ENVIRONMENTS:
            raise ValueError(
                f"Unknown or unsupported environment: '{v}'. "
                f"Supported environments are: {', '.join(sorted(VALID_ENVIRONMENTS))}."
            )
        return env

    @model_validator(mode="after")
    def validate_production_configuration(self) -> Self:
        """Enforce strict configuration security safeguards in production and staging environments."""
        if self.environment not in VALID_ENVIRONMENTS:
            raise ValueError(
                f"Unknown or unsupported environment: '{self.environment}'. "
                f"Supported environments are: {', '.join(sorted(VALID_ENVIRONMENTS))}."
            )

        if self.environment != "testing" and self.allow_testing_private_egress_domains:
            raise ValueError(
                f"ALLOW_TESTING_PRIVATE_EGRESS_DOMAINS is strictly prohibited outside testing environment (current: '{self.environment}')."
            )

        if self.environment in ("production", "staging") and "*" in self.cors_allowed_origins:
            raise ValueError(
                f"Wildcard '*' in CORS_ALLOWED_ORIGINS is strictly prohibited in {self.environment}."
            )

        if self.environment in ("production", "staging"):
            signer_backend = (self.evidence_signer_backend or "").strip().lower()
            if signer_backend in ("local", "local_ed25519", "local_ed25519_dev", "dev"):
                raise ValueError(
                    f"Local evidence signer backend '{signer_backend}' is strictly prohibited in {self.environment}."
                )
            if self.evidence_signer_url and not self.evidence_signer_url.strip().startswith(
                "https://"
            ):
                raise ValueError(f"EVIDENCE_SIGNER_URL must use HTTPS in {self.environment}.")
            if not self.evidence_signer_verify_tls:
                raise ValueError(f"EVIDENCE_SIGNER_VERIFY_TLS must be True in {self.environment}.")
            if self.stream_c_kms_url and not self.stream_c_kms_url.strip().startswith("https://"):
                raise ValueError(f"STREAM_C_KMS_URL must use HTTPS in {self.environment}.")
            if not self.stream_c_kms_verify_tls:
                raise ValueError(f"STREAM_C_KMS_VERIFY_TLS must be True in {self.environment}.")
            if self.temporal_enabled:
                if not self.temporal_tls_enabled:
                    raise ValueError(
                        f"TEMPORAL_TLS_ENABLED must be True when Temporal is enabled in {self.environment}."
                    )
                has_client_cert = bool(self.temporal_tls_client_cert_path)
                has_client_key = bool(self.temporal_tls_client_key_path)
                if has_client_cert != has_client_key:
                    raise ValueError(
                        "TEMPORAL_TLS_CLIENT_CERT_PATH and TEMPORAL_TLS_CLIENT_KEY_PATH must be configured together."
                    )
                if not self.temporal_api_key and not (has_client_cert and has_client_key):
                    raise ValueError(
                        f"Temporal production authentication requires TEMPORAL_API_KEY or an mTLS client certificate/key in {self.environment}."
                    )
                if self.temporal_api_key and len(self.temporal_api_key.strip()) < 16:
                    raise ValueError(
                        "TEMPORAL_API_KEY must contain at least 16 non-whitespace characters."
                    )
            if self.otel_enabled:
                otlp_url = (self.otel_exporter_otlp_endpoint or "").strip()
                if not otlp_url or not otlp_url.startswith("https://"):
                    raise ValueError(
                        f"OTEL_EXPORTER_OTLP_ENDPOINT must use HTTPS/TLS when otel_enabled=True in {self.environment}."
                    )
                if not self.otel_exporter_verify_tls:
                    raise ValueError(
                        f"OTEL_EXPORTER_VERIFY_TLS must be True in {self.environment}."
                    )

        if self.environment in ("development", "testing"):
            if not self.secret_key:
                self.secret_key = DEV_FALLBACK_JWT_SECRET
            if not self.internal_auth_key_id:
                self.internal_auth_key_id = "v1"
            if not self.internal_auth_secret:
                self.internal_auth_secret = "proofrail_internal_auth_secret_dev_key_32b"
        elif self.environment in ("production", "staging"):
            if self.debug:
                raise ValueError(f"DEBUG mode must be disabled in {self.environment} environment.")
            if not self.database_password or self.database_password in KNOWN_DEV_PASSWORDS:
                raise ValueError(
                    f"Insecure or default development database password prohibited in {self.environment}."
                )
            if not self.migration_password or self.migration_password in KNOWN_DEV_PASSWORDS:
                raise ValueError(
                    f"Insecure or default development migration password prohibited in {self.environment}."
                )
            if self.database_url:
                _, db_url_pw = _parse_url_credentials(self.database_url)
                if db_url_pw and db_url_pw in KNOWN_DEV_PASSWORDS:
                    raise ValueError(
                        f"Insecure development password in database_url override for {self.environment}."
                    )
            if self.migration_database_url_override:
                _, mig_url_pw = _parse_url_credentials(self.migration_database_url_override)
                if mig_url_pw and mig_url_pw in KNOWN_DEV_PASSWORDS:
                    raise ValueError(
                        f"Insecure development password in migration_database_url_override for {self.environment}."
                    )
            if self.auth_database_url_override:
                _, auth_url_pw = _parse_url_credentials(self.auth_database_url_override)
                if auth_url_pw and auth_url_pw in KNOWN_DEV_PASSWORDS:
                    raise ValueError(
                        f"Insecure development password in auth_database_url_override for {self.environment}."
                    )
            if self.default_tenant_id is not None:
                raise ValueError(
                    f"default_tenant_id fallback must be None in {self.environment}; fallback is strictly prohibited."
                )
            if not self.redis_password or self.redis_password in KNOWN_DEV_PASSWORDS:
                raise ValueError(
                    f"Insecure or missing redis_password secret in {self.environment}."
                )
            if self.auth_database_password and self.auth_database_password in KNOWN_DEV_PASSWORDS:
                raise ValueError(
                    f"Insecure or default development auth database password prohibited in {self.environment}."
                )
            if not self.internal_auth_key_id or self.internal_auth_key_id.strip() in (
                "",
                "v1",
                "default",
                "dev",
            ):
                raise ValueError(
                    f"INTERNAL_AUTH_KEY_ID must be explicitly configured with an audited, non-default identifier in {self.environment}."
                )
            if (
                not self.internal_auth_secret
                or self.internal_auth_secret in KNOWN_DEV_PASSWORDS
                or "dev" in self.internal_auth_secret.lower()
                or self.internal_auth_secret == "proofrail_internal_auth_secret_dev_key_32b"
                or len(self.internal_auth_secret) < 32
            ):
                raise ValueError(
                    f"Insecure, default, or short development internal_auth_secret prohibited in {self.environment}. "
                    "Must be explicitly provided via environment variable INTERNAL_AUTH_SECRET (minimum 32 characters, "
                    "generated via a vetted CSPRNG such as secrets.token_urlsafe(32))."
                )

            # Strict JWT Signing Secret (SECRET_KEY) Enforcement
            if not self.secret_key or not self.secret_key.strip():
                raise ValueError(
                    f"Missing SECRET_KEY in {self.environment}. "
                    "JWT signing secret must be explicitly configured via environment variable SECRET_KEY "
                    "(generate via: python -c 'import secrets; print(secrets.token_urlsafe(32))')."
                )
            if self.secret_key == PREVIOUS_HARDCODED_JWT_SECRET:
                raise ValueError(
                    f"Insecure previous hardcoded default secret_key is strictly prohibited in {self.environment}."
                )
            if (
                self.secret_key in KNOWN_DEV_PASSWORDS
                or self.secret_key == DEV_FALLBACK_JWT_SECRET
                or "dev" in self.secret_key.lower()
                or "change_me" in self.secret_key.lower()
                or self.secret_key.lower() == "secret"
            ):
                raise ValueError(
                    f"Insecure or default development secret_key prohibited in {self.environment}."
                )
            if len(self.secret_key) < 32:
                raise ValueError(
                    f"SECRET_KEY in {self.environment} must be at least 32 characters (256 bits). "
                    f"Got length {len(self.secret_key)}. "
                    "Generate a cryptographically secure key using: python -c 'import secrets; print(secrets.token_urlsafe(32))'"
                )
            if len(set(self.secret_key)) < 12:
                raise ValueError(
                    f"SECRET_KEY in {self.environment} lacks sufficient character diversity "
                    f"(found {len(set(self.secret_key))} distinct characters, minimum 12 required). "
                    "This heuristic structural check detects repetitive patterns. Generate a CSPRNG secret via secrets.token_urlsafe(32)."
                )
            shannon_ent = calculate_shannon_entropy(self.secret_key)
            if shannon_ent < 3.5:
                raise ValueError(
                    f"SECRET_KEY in {self.environment} fails heuristic entropy check "
                    f"({shannon_ent:.2f} bits/char, minimum 3.5 required). "
                    "This heuristic structural check detects low-variation patterns. Generate a CSPRNG secret via secrets.token_urlsafe(32)."
                )
            total_entropy = shannon_ent * len(self.secret_key)
            if total_entropy < 128.0:
                raise ValueError(
                    f"SECRET_KEY in {self.environment} fails heuristic total entropy check "
                    f"({total_entropy:.1f} bits, minimum 128 bits required). "
                    "Generate a CSPRNG secret via secrets.token_urlsafe(32)."
                )

            # Strict Recovery Role Identity & Credential Separation Enforcement
            if self.recovery_database_user != "proofrail_recovery":
                raise ValueError(
                    f"recovery_database_user must be exactly 'proofrail_recovery' in {self.environment}. "
                    f"Got: '{self.recovery_database_user}'."
                )

            if not self.recovery_database_password and not self.recovery_database_url_override:
                raise ValueError(
                    f"RECOVERY_DATABASE_PASSWORD (or RECOVERY_DATABASE_URL_OVERRIDE) must be explicitly configured in {self.environment}."
                )

            # Resolve effective credentials for all roles using parsed and unquoted URL credentials
            # 1. Effective application credential
            if self.database_url:
                _, parsed_app_pw = _parse_url_credentials(self.database_url)
                effective_app_password = (
                    parsed_app_pw if parsed_app_pw is not None else self.database_password
                )
            else:
                effective_app_password = self.database_password

            # 2. Effective migration credential
            if self.migration_database_url_override:
                _, parsed_mig_pw = _parse_url_credentials(self.migration_database_url_override)
                effective_mig_password = (
                    parsed_mig_pw if parsed_mig_pw is not None else self.migration_password
                )
            else:
                effective_mig_password = self.migration_password

            # 3. Effective authentication credential
            if self.auth_database_url_override:
                _, parsed_auth_pw = _parse_url_credentials(self.auth_database_url_override)
                effective_auth_password = (
                    parsed_auth_pw if parsed_auth_pw is not None else self.auth_database_password
                )
            else:
                effective_auth_password = (
                    self.auth_database_password
                    if self.auth_database_password
                    else (
                        "proofrail_auth_dev_pw"
                        if self.environment in ("development", "testing")
                        else self.database_password
                    )
                )

            # 4. Effective recovery credential and username validation
            rec_url_user: str | None = None
            rec_url_pw: str | None = None
            effective_recovery_password: str | None = None
            if self.recovery_database_url_override:
                rec_url_user, rec_url_pw = _parse_url_credentials(
                    self.recovery_database_url_override
                )
                if rec_url_user != "proofrail_recovery":
                    raise ValueError(
                        f"recovery_database_url_override username must be exactly 'proofrail_recovery' in {self.environment}. "
                        f"Got: '{rec_url_user}'."
                    )
                if not rec_url_pw or not rec_url_pw.strip():
                    raise ValueError(
                        f"recovery_database_url_override must contain a non-empty password in {self.environment}."
                    )
                if rec_url_pw in KNOWN_DEV_PASSWORDS:
                    raise ValueError(
                        f"Insecure development password in recovery_database_url_override for {self.environment}."
                    )
                effective_recovery_password = rec_url_pw
            else:
                effective_recovery_password = self.recovery_database_password

            if self.recovery_database_password is not None:
                if not self.recovery_database_password.strip():
                    raise ValueError(
                        f"RECOVERY_DATABASE_PASSWORD must be non-empty in {self.environment}."
                    )
                if self.recovery_database_password in KNOWN_DEV_PASSWORDS:
                    raise ValueError(
                        f"Insecure or default development recovery database password prohibited in {self.environment}."
                    )

            # Compare all configured recovery credentials against effective credentials
            configured_recovery_passwords: set[str] = set()
            if effective_recovery_password:
                configured_recovery_passwords.add(effective_recovery_password)
            if self.recovery_database_password and self.recovery_database_password.strip():
                configured_recovery_passwords.add(self.recovery_database_password)

            for rec_pw_val in configured_recovery_passwords:
                if effective_app_password and rec_pw_val == effective_app_password:
                    if self.recovery_database_url_override and rec_pw_val == rec_url_pw:
                        raise ValueError(
                            f"Recovery database URL override must not contain the application database password "
                            f"(matches effective application credential) in {self.environment}."
                        )
                    else:
                        raise ValueError(
                            f"Recovery database password must not match the application database password "
                            f"(matches effective application credential) in {self.environment}."
                        )
                if effective_mig_password and rec_pw_val == effective_mig_password:
                    if self.recovery_database_url_override and rec_pw_val == rec_url_pw:
                        raise ValueError(
                            f"Recovery database URL override must not contain the migration database password "
                            f"(matches effective migration credential) in {self.environment}."
                        )
                    else:
                        raise ValueError(
                            f"Recovery database password must not match the migration database password "
                            f"(matches effective migration credential) in {self.environment}."
                        )
                if effective_auth_password and rec_pw_val == effective_auth_password:
                    if self.recovery_database_url_override and rec_pw_val == rec_url_pw:
                        raise ValueError(
                            f"Recovery database URL override must not contain the auth database password "
                            f"(matches effective auth credential) in {self.environment}."
                        )
                    else:
                        raise ValueError(
                            f"Recovery database password must not match the auth database password "
                            f"(matches effective auth credential) in {self.environment}."
                        )

            # 5. Effective dispatcher credential and username validation
            disp_url_user: str | None = None
            disp_url_pw: str | None = None
            effective_dispatcher_password: str | None = None
            if self.dispatcher_database_url_override:
                disp_url_user, disp_url_pw = _parse_url_credentials(
                    self.dispatcher_database_url_override
                )
                if disp_url_user != "proofrail_dispatcher":
                    raise ValueError(
                        f"dispatcher_database_url_override username must be exactly 'proofrail_dispatcher' in {self.environment}. "
                        f"Got: '{disp_url_user}'."
                    )
                if not disp_url_pw or not disp_url_pw.strip():
                    raise ValueError(
                        f"dispatcher_database_url_override must contain a non-empty password in {self.environment}."
                    )
                if disp_url_pw in KNOWN_DEV_PASSWORDS:
                    raise ValueError(
                        f"Insecure development password in dispatcher_database_url_override for {self.environment}."
                    )
                effective_dispatcher_password = disp_url_pw
            else:
                effective_dispatcher_password = self.dispatcher_database_password

            if self.dispatcher_database_password is not None:
                if not self.dispatcher_database_password.strip():
                    raise ValueError(
                        f"DISPATCHER_DATABASE_PASSWORD must be non-empty in {self.environment}."
                    )
                if self.dispatcher_database_password in KNOWN_DEV_PASSWORDS:
                    raise ValueError(
                        f"Insecure or default development dispatcher database password prohibited in {self.environment}."
                    )

            # Compare all configured dispatcher credentials against effective credentials
            configured_dispatcher_passwords: set[str] = set()
            if effective_dispatcher_password:
                configured_dispatcher_passwords.add(effective_dispatcher_password)
            if self.dispatcher_database_password and self.dispatcher_database_password.strip():
                configured_dispatcher_passwords.add(self.dispatcher_database_password)

            for disp_pw_val in configured_dispatcher_passwords:
                if effective_app_password and disp_pw_val == effective_app_password:
                    raise ValueError(
                        f"Dispatcher database password must not match the application database password "
                        f"(matches effective application credential) in {self.environment}."
                    )
                if effective_mig_password and disp_pw_val == effective_mig_password:
                    raise ValueError(
                        f"Dispatcher database password must not match the migration database password "
                        f"(matches effective migration credential) in {self.environment}."
                    )
                if effective_auth_password and disp_pw_val == effective_auth_password:
                    raise ValueError(
                        f"Dispatcher database password must not match the auth database password "
                        f"(matches effective auth credential) in {self.environment}."
                    )
                if effective_recovery_password and disp_pw_val == effective_recovery_password:
                    raise ValueError(
                        f"Dispatcher database password must not match the recovery database password "
                        f"(matches effective recovery credential) in {self.environment}."
                    )

            # 6. Effective egress proxy credential and username validation
            proxy_url_user: str | None = None
            proxy_url_pw: str | None = None
            effective_proxy_password: str | None = None
            if self.proxy_database_url_override:
                proxy_url_user, proxy_url_pw = _parse_url_credentials(
                    self.proxy_database_url_override
                )
                if proxy_url_user != "proofrail_proxy":
                    raise ValueError(
                        f"proxy_database_url_override username must be exactly 'proofrail_proxy' in {self.environment}. "
                        f"Got: '{proxy_url_user}'."
                    )
                if not proxy_url_pw or not proxy_url_pw.strip():
                    raise ValueError(
                        f"proxy_database_url_override must contain a non-empty password in {self.environment}."
                    )
                if proxy_url_pw in KNOWN_DEV_PASSWORDS:
                    raise ValueError(
                        f"Insecure development password in proxy_database_url_override for {self.environment}."
                    )
                effective_proxy_password = proxy_url_pw
            else:
                effective_proxy_password = self.proxy_database_password

            if self.proxy_database_password is not None:
                if not self.proxy_database_password.strip():
                    raise ValueError(
                        f"PROXY_DATABASE_PASSWORD must be non-empty in {self.environment}."
                    )
                if self.proxy_database_password in KNOWN_DEV_PASSWORDS:
                    raise ValueError(
                        f"Insecure or default development proxy database password prohibited in {self.environment}."
                    )

            configured_proxy_passwords: set[str] = set()
            if effective_proxy_password:
                configured_proxy_passwords.add(effective_proxy_password)
            if self.proxy_database_password and self.proxy_database_password.strip():
                configured_proxy_passwords.add(self.proxy_database_password)

            for prx_pw_val in configured_proxy_passwords:
                if effective_app_password and prx_pw_val == effective_app_password:
                    raise ValueError(
                        f"Proxy database password must not match the application database password "
                        f"(matches effective application credential) in {self.environment}."
                    )
                if effective_mig_password and prx_pw_val == effective_mig_password:
                    raise ValueError(
                        f"Proxy database password must not match the migration database password "
                        f"(matches effective migration credential) in {self.environment}."
                    )
                if effective_auth_password and prx_pw_val == effective_auth_password:
                    raise ValueError(
                        f"Proxy database password must not match the auth database password "
                        f"(matches effective auth credential) in {self.environment}."
                    )
                if effective_recovery_password and prx_pw_val == effective_recovery_password:
                    raise ValueError(
                        f"Proxy database password must not match the recovery database password "
                        f"(matches effective recovery credential) in {self.environment}."
                    )
                if effective_dispatcher_password and prx_pw_val == effective_dispatcher_password:
                    raise ValueError(
                        f"Proxy database password must not match the dispatcher database password "
                        f"(matches effective dispatcher credential) in {self.environment}."
                    )

            # 7. External Credential Authority Enforcement (P0-12)
            ca_backend = (self.credential_authority_backend or "").strip().lower()
            if ca_backend == "postgres":
                raise ValueError(
                    f"CREDENTIAL_AUTHORITY_BACKEND='postgres' is strictly prohibited in {self.environment}; "
                    "an independently authenticated external credential authority ('vault_http' or 'composite') is mandatory."
                )
            if ca_backend not in ("vault_http", "composite"):
                raise ValueError(
                    f"Unsupported CREDENTIAL_AUTHORITY_BACKEND '{self.credential_authority_backend}' in {self.environment}; "
                    "expected 'vault_http' or 'composite'."
                )

            ca_url = (self.credential_authority_url or "").strip()
            if not ca_url:
                raise ValueError(
                    f"CREDENTIAL_AUTHORITY_URL is mandatory in {self.environment} for external credential authority '{ca_backend}'."
                )
            if any(c.isspace() or c in ("\r", "\n", "\x00") for c in ca_url):
                raise ValueError(
                    f"CREDENTIAL_AUTHORITY_URL contains invalid whitespace or control characters in {self.environment}."
                )
            parsed_ca = urlparse(ca_url)
            if parsed_ca.scheme.lower() != "https":
                raise ValueError(
                    f"CREDENTIAL_AUTHORITY_URL must use HTTPS in {self.environment} (got scheme '{parsed_ca.scheme}')."
                )
            if not parsed_ca.hostname:
                raise ValueError(
                    f"CREDENTIAL_AUTHORITY_URL must specify a valid hostname in {self.environment}."
                )
            if parsed_ca.username is not None or parsed_ca.password is not None:
                raise ValueError(
                    f"CREDENTIAL_AUTHORITY_URL must not embed userinfo credentials in {self.environment}."
                )
            if not self.credential_authority_verify_tls:
                raise ValueError(
                    f"CREDENTIAL_AUTHORITY_VERIFY_TLS must be True in {self.environment}."
                )

            ca_tok = (self.credential_authority_token or "").strip()
            if (
                not ca_tok
                or len(ca_tok) < 16
                or ca_tok in KNOWN_DEV_PASSWORDS
                or any(
                    bad in ca_tok.lower()
                    for bad in ("dev-token", "test-token", "vault-root-test", "changeme", "dummy")
                )
            ):
                raise ValueError(
                    f"Insecure, missing, or short CREDENTIAL_AUTHORITY_TOKEN in {self.environment} "
                    "(minimum 16 characters, non-development credential required)."
                )
        else:
            ca_backend = (self.credential_authority_backend or "postgres").strip().lower()
            if ca_backend not in ("postgres", "vault_http", "composite"):
                raise ValueError(
                    f"Unsupported CREDENTIAL_AUTHORITY_BACKEND '{self.credential_authority_backend}'; "
                    "expected 'postgres', 'vault_http', or 'composite'."
                )
        return self

    @property
    def async_database_url(self) -> str:
        """Resolve the async SQLAlchemy database URL (using asyncpg with runtime role proofrail_app)."""
        if self.database_url:
            return self.database_url
        return (
            f"postgresql+asyncpg://{self.database_user}:{self.database_password}"
            f"@{self.database_host}:{self.database_port}/{self.database_name}"
        )

    @property
    def auth_database_url(self) -> str:
        """Resolve the async SQLAlchemy database URL for the authentication role (proofrail_auth)."""
        if self.auth_database_url_override:
            return self.auth_database_url_override
        pw = self.auth_database_password or (
            "proofrail_auth_dev_pw"
            if self.environment in ("development", "testing")
            else self.database_password
        )
        return (
            f"postgresql+asyncpg://{self.auth_database_user}:{pw}"
            f"@{self.database_host}:{self.database_port}/{self.database_name}"
        )

    @property
    def recovery_database_url(self) -> str:
        """Resolve the async SQLAlchemy database URL for the recovery role (proofrail_recovery)."""
        if self.recovery_database_url_override:
            return self.recovery_database_url_override
        if self.environment in ("development", "testing"):
            pw = self.recovery_database_password or "proofrail_recovery_dev_pw"
        else:
            if not self.recovery_database_password:
                raise ValueError(
                    f"Recovery database password must be explicitly configured in {self.environment}."
                )
            pw = self.recovery_database_password
        return (
            f"postgresql+asyncpg://{self.recovery_database_user}:{pw}"
            f"@{self.database_host}:{self.database_port}/{self.database_name}"
        )

    @property
    def dispatcher_database_url(self) -> str:
        """Resolve the async SQLAlchemy database URL for the protected dispatch role (proofrail_dispatcher)."""
        if self.dispatcher_database_url_override:
            return self.dispatcher_database_url_override
        if self.environment in ("development", "testing"):
            pw = self.dispatcher_database_password or "proofrail_dispatcher_dev_pw"
        else:
            if not self.dispatcher_database_password:
                raise ValueError(
                    f"Dispatcher database password must be explicitly configured in {self.environment}."
                )
            pw = self.dispatcher_database_password
        return (
            f"postgresql+asyncpg://{self.dispatcher_database_user}:{pw}"
            f"@{self.database_host}:{self.database_port}/{self.database_name}"
        )

    @property
    def proxy_database_url(self) -> str:
        """Resolve the async SQLAlchemy database URL for the controlled egress proxy role (proofrail_proxy)."""
        if self.proxy_database_url_override:
            return self.proxy_database_url_override
        if self.environment in ("development", "testing"):
            pw = self.proxy_database_password or "proofrail_proxy_dev_pw"
        else:
            if not self.proxy_database_password:
                raise ValueError(
                    f"Proxy database password must be explicitly configured in {self.environment}."
                )
            pw = self.proxy_database_password
        return (
            f"postgresql+asyncpg://{self.proxy_database_user}:{pw}"
            f"@{self.database_host}:{self.database_port}/{self.database_name}"
        )

    @property
    def sync_database_url(self) -> str:
        """Resolve the sync SQLAlchemy database URL (using psycopg with runtime role proofrail_app)."""
        if self.database_sync_url:
            return self.database_sync_url
        return (
            f"postgresql+psycopg://{self.database_user}:{self.database_password}"
            f"@{self.database_host}:{self.database_port}/{self.database_name}"
        )

    @property
    def migration_database_url(self) -> str:
        """Resolve the sync Alembic migration database URL (using psycopg with schema owner proofrail_migrator)."""
        if self.migration_database_url_override:
            return self.migration_database_url_override
        return (
            f"postgresql+psycopg://{self.migration_user}:{self.migration_password}"
            f"@{self.database_host}:{self.database_port}/{self.database_name}"
        )

    @property
    def resolved_redis_url(self) -> str:
        """Resolve the Redis connection URL."""
        if self.redis_url:
            return self.redis_url
        auth = f":{self.redis_password}@" if self.redis_password else ""
        return f"redis://{auth}{self.redis_host}:{self.redis_port}/{self.redis_db}"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Retrieve cached singleton application settings."""
    return Settings()
