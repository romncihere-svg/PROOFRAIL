"""Unit tests for PROOFRAIL application settings, environment validation, and production safeguards."""

from uuid import UUID

import pytest
from pydantic import ValidationError

from proofrail.core.config import (
    DEV_FALLBACK_JWT_SECRET,
    PREVIOUS_HARDCODED_JWT_SECRET,
    Settings,
    calculate_shannon_entropy,
)

VALID_PROD_JWT_SECRET = "prod_high_entropy_jwt_secret_key_999!@#"
VALID_PROD_INTERNAL_SECRET = "prod_high_entropy_internal_secret_32b"
VALID_PROD_CA_URL = "https://vault.prod.example.com:8200"
VALID_PROD_CA_TOKEN = "prod_high_entropy_vault_token_999!@#"


def test_default_settings() -> None:
    """Verify default configuration values."""
    settings = Settings()
    assert settings.environment == "testing"  # set in conftest
    assert settings.app_port == 8000
    assert "asyncpg" in settings.async_database_url
    assert "psycopg" in settings.sync_database_url
    assert "redis://" in settings.resolved_redis_url


def test_custom_database_urls() -> None:
    """Verify explicit database URL overrides take precedence."""
    settings = Settings(
        database_url="postgresql+asyncpg://user:pass@remote:5433/custom_db",
        database_sync_url="postgresql+psycopg://user:pass@remote:5433/custom_db",
        redis_url="redis://:pass@remoteredis:6380/2",
    )
    assert settings.async_database_url == "postgresql+asyncpg://user:pass@remote:5433/custom_db"
    assert settings.sync_database_url == "postgresql+psycopg://user:pass@remote:5433/custom_db"
    assert settings.resolved_redis_url == "redis://:pass@remoteredis:6380/2"


def test_tenant_settings() -> None:
    """Verify tenant isolation flags in testing mode."""
    settings = Settings(
        enforce_tenant_isolation=True,
        default_tenant_id=UUID("11111111-2222-3333-4444-555555555555"),
    )
    assert settings.enforce_tenant_isolation is True
    assert settings.default_tenant_id == UUID("11111111-2222-3333-4444-555555555555")


# ---------------------------------------------------------------------------
# Environment Validation & Fail-Closed Tests
# ---------------------------------------------------------------------------


def test_environment_unknown_values_rejected() -> None:
    """Verify unknown or unsupported environment values fail closed immediately."""
    for invalid_env in ("prod", "stage", "sandbox", "local", "qa", "preview", "unknown"):
        with pytest.raises(ValidationError, match="Unknown or unsupported environment"):
            Settings(environment=invalid_env)


def test_environment_empty_or_none_rejected() -> None:
    """Verify missing or empty environment strings are rejected."""
    with pytest.raises(
        ValidationError, match="ENVIRONMENT must be explicitly configured and non-empty"
    ):
        Settings(environment="")

    with pytest.raises(
        ValidationError, match="ENVIRONMENT must be explicitly configured and non-empty"
    ):
        Settings(environment="   ")

    with pytest.raises(
        ValidationError, match="ENVIRONMENT must be explicitly configured and non-empty"
    ):
        Settings(environment=None)


def test_settings_without_environment_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify that instantiating Settings with no environment configured fails closed."""
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    monkeypatch.delenv("PROOFRAIL_ENV", raising=False)
    with pytest.raises(
        ValidationError, match="ENVIRONMENT must be explicitly configured and non-empty"
    ):
        Settings(_env_file=None)


def test_explicit_development_passes() -> None:
    """Verify explicit development environment initializes successfully with safe dev defaults."""
    settings = Settings(environment="development")
    assert settings.environment == "development"
    assert settings.secret_key == DEV_FALLBACK_JWT_SECRET
    assert settings.internal_auth_key_id == "v1"
    assert settings.internal_auth_secret == "proofrail_internal_auth_secret_dev_key_32b"
    assert settings.default_tenant_id == UUID("00000000-0000-0000-0000-000000000001")


def test_explicit_testing_passes() -> None:
    """Verify explicit testing environment initializes successfully with safe testing defaults."""
    settings = Settings(environment="testing")
    assert settings.environment == "testing"
    assert settings.secret_key == DEV_FALLBACK_JWT_SECRET
    assert settings.internal_auth_key_id == "v1"
    assert settings.internal_auth_secret == "proofrail_internal_auth_secret_dev_key_32b"


def test_explicit_staging_and_production_apply_security_validation() -> None:
    """Verify explicit staging and production enforce security validations and fail without secrets."""
    # Staging fails without secrets
    with pytest.raises(ValidationError, match="Missing SECRET_KEY in staging"):
        Settings(
            environment="staging",
            debug=False,
            database_password="staging_high_entropy_app_secret_123!",
            migration_password="staging_high_entropy_migrator_secret_456!",
            redis_password="staging_high_entropy_redis_secret_789!",
            internal_auth_key_id="staging_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key="",
            default_tenant_id=None,
        )

    # Production fails without secrets
    with pytest.raises(ValidationError, match="Missing SECRET_KEY in production"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key="",
            default_tenant_id=None,
        )


def test_environment_case_insensitivity_normalization() -> None:
    """Verify supported environment names are normalized to lowercase."""
    s_dev = Settings(environment="DEVELOPMENT")
    assert s_dev.environment == "development"

    s_test = Settings(environment="Testing")
    assert s_test.environment == "testing"


def test_development_and_testing_defaults_remain_usable() -> None:
    """Verify development and testing environments work out of the box with safe defaults."""
    # Development
    dev_settings = Settings(environment="development")
    assert dev_settings.environment == "development"
    assert dev_settings.internal_auth_key_id == "v1"
    assert dev_settings.internal_auth_secret == "proofrail_internal_auth_secret_dev_key_32b"
    assert dev_settings.secret_key == DEV_FALLBACK_JWT_SECRET
    assert dev_settings.database_password == "proofrail_app_dev_pw"
    assert dev_settings.default_tenant_id == UUID("00000000-0000-0000-0000-000000000001")

    # Testing
    test_settings = Settings(environment="testing")
    assert test_settings.environment == "testing"
    assert test_settings.internal_auth_key_id == "v1"
    assert test_settings.internal_auth_secret == "proofrail_internal_auth_secret_dev_key_32b"
    assert test_settings.secret_key == DEV_FALLBACK_JWT_SECRET


# ---------------------------------------------------------------------------
# Production & Staging JWT Signing Secret (SECRET_KEY) Tests
# ---------------------------------------------------------------------------


def test_production_rejects_missing_jwt_secret() -> None:
    """Verify production strictly fails closed when SECRET_KEY is omitted or empty."""
    with pytest.raises(ValidationError, match="Missing SECRET_KEY in production"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key="",
            default_tenant_id=None,
        )


def test_staging_rejects_missing_jwt_secret() -> None:
    """Verify staging strictly fails closed when SECRET_KEY is omitted or empty."""
    with pytest.raises(ValidationError, match="Missing SECRET_KEY in staging"):
        Settings(
            environment="staging",
            debug=False,
            database_password="staging_high_entropy_app_secret_123!",
            migration_password="staging_high_entropy_migrator_secret_456!",
            redis_password="staging_high_entropy_redis_secret_789!",
            internal_auth_key_id="staging_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key="",
            default_tenant_id=None,
        )


def test_production_rejects_previous_hardcoded_jwt_secret() -> None:
    """Verify production explicitly rejects the former hardcoded development secret."""
    with pytest.raises(ValidationError, match="Insecure previous hardcoded default secret_key"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=PREVIOUS_HARDCODED_JWT_SECRET,
            default_tenant_id=None,
        )


def test_staging_rejects_previous_hardcoded_jwt_secret() -> None:
    """Verify staging explicitly rejects the former hardcoded development secret."""
    with pytest.raises(ValidationError, match="Insecure previous hardcoded default secret_key"):
        Settings(
            environment="staging",
            debug=False,
            database_password="staging_high_entropy_app_secret_123!",
            migration_password="staging_high_entropy_migrator_secret_456!",
            redis_password="staging_high_entropy_redis_secret_789!",
            internal_auth_key_id="staging_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=PREVIOUS_HARDCODED_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_dev_fallback_jwt_secret() -> None:
    """Verify production rejects the development fallback JWT secret."""
    with pytest.raises(ValidationError, match="Insecure or default development secret_key"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=DEV_FALLBACK_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_short_jwt_secret() -> None:
    """Verify production rejects JWT secret shorter than 32 characters (256 bits)."""
    with pytest.raises(
        ValidationError, match="SECRET_KEY in production must be at least 32 characters"
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key="too_short_jwt_secret_key_12345",  # 30 chars
            default_tenant_id=None,
        )


def test_production_rejects_low_entropy_jwt_secret() -> None:
    """Verify production rejects repetitive or low-entropy secrets."""
    # Repeated single character: zero entropy
    with pytest.raises(ValidationError, match="lacks sufficient character diversity"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key="a" * 36,
            default_tenant_id=None,
        )

    # Repeating 10 characters: lacks character diversity (only 10 distinct characters)
    with pytest.raises(ValidationError, match="lacks sufficient character diversity"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key="1234567890123456789012345678901234",
            default_tenant_id=None,
        )


def test_production_valid_configuration_succeeds() -> None:
    """Verify production settings initialize cleanly when all security requirements are satisfied."""
    settings = Settings(
        environment="production",
        debug=False,
        database_password="prod_high_entropy_app_secret_123!",
        migration_password="prod_high_entropy_migrator_secret_456!",
        recovery_database_password="prod_high_entropy_recovery_secret_abc!",
        redis_password="prod_high_entropy_redis_secret_789!",
        internal_auth_key_id="prod_2026_11",
        internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
        secret_key=VALID_PROD_JWT_SECRET,
        default_tenant_id=None,
        credential_authority_backend="vault_http",
        credential_authority_url=VALID_PROD_CA_URL,
        credential_authority_token=VALID_PROD_CA_TOKEN,
    )
    assert settings.environment == "production"
    assert settings.debug is False
    assert settings.internal_auth_key_id == "prod_2026_11"
    assert settings.internal_auth_secret == VALID_PROD_INTERNAL_SECRET
    assert settings.secret_key == VALID_PROD_JWT_SECRET
    assert settings.default_tenant_id is None
    assert "prod_high_entropy_app_secret_123!" in settings.async_database_url
    assert "prod_high_entropy_migrator_secret_456!" in settings.migration_database_url
    assert "prod_high_entropy_recovery_secret_abc!" in settings.recovery_database_url


def test_staging_valid_configuration_succeeds() -> None:
    """Verify staging settings initialize cleanly when all security requirements are satisfied."""
    settings = Settings(
        environment="staging",
        debug=False,
        database_password="staging_high_entropy_app_secret_123!",
        migration_password="staging_high_entropy_migrator_secret_456!",
        recovery_database_password="staging_high_entropy_recovery_secret_abc!",
        redis_password="staging_high_entropy_redis_secret_789!",
        internal_auth_key_id="staging_2026_11",
        internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
        secret_key=VALID_PROD_JWT_SECRET,
        default_tenant_id=None,
        credential_authority_backend="vault_http",
        credential_authority_url=VALID_PROD_CA_URL,
        credential_authority_token=VALID_PROD_CA_TOKEN,
    )
    assert settings.environment == "staging"
    assert settings.debug is False
    assert settings.secret_key == VALID_PROD_JWT_SECRET
    assert "staging_high_entropy_recovery_secret_abc!" in settings.recovery_database_url


def test_cryptographically_secure_random_secret_generation() -> None:
    """Verify secrets generated via CSPRNG (secrets.token_urlsafe(32)) satisfy all production requirements.

    This test explicitly distinguishes:
    1. Secret generation using a cryptographically secure random source (secrets.token_urlsafe(32)).
    2. Structural validation of an injected secret (length, diversity, heuristic entropy).
    3. Rejection of known defaults and weak values.
    """
    import secrets

    # 1. CSPRNG generation
    generated_jwt_secret = secrets.token_urlsafe(32)
    generated_internal_secret = secrets.token_urlsafe(32)

    # 2. Structural properties of the CSPRNG secret
    assert len(generated_jwt_secret) >= 32
    assert len(set(generated_jwt_secret)) >= 12
    assert calculate_shannon_entropy(generated_jwt_secret) >= 3.5

    # 3. Successful production configuration with CSPRNG-injected secret
    prod_settings = Settings(
        environment="production",
        debug=False,
        database_password="prod_high_entropy_app_secret_123!",
        migration_password="prod_high_entropy_migrator_secret_456!",
        recovery_database_password="prod_high_entropy_recovery_secret_abc!",
        redis_password="prod_high_entropy_redis_secret_789!",
        internal_auth_key_id="prod_2026_11",
        internal_auth_secret=generated_internal_secret,
        secret_key=generated_jwt_secret,
        default_tenant_id=None,
        credential_authority_backend="vault_http",
        credential_authority_url=VALID_PROD_CA_URL,
        credential_authority_token=VALID_PROD_CA_TOKEN,
    )
    assert prod_settings.secret_key == generated_jwt_secret
    assert prod_settings.internal_auth_secret == generated_internal_secret


def test_heuristic_structural_checks_distinguish_defects_from_csprng() -> None:
    """Verify heuristic structural checks reject low-diversity strings and clarify that they are structural filters."""
    # Low diversity string (11 distinct characters repeated to length 33) fails diversity check
    low_div = "abcdefghijk" * 3
    with pytest.raises(ValidationError, match="lacks sufficient character diversity"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=low_div,
            default_tenant_id=None,
        )


# ---------------------------------------------------------------------------
# General Production Safeguard Regression Tests
# ---------------------------------------------------------------------------


def test_production_rejects_dev_passwords() -> None:
    """Verify production rejects known default development credentials."""
    with pytest.raises(ValidationError, match="Insecure or default development database password"):
        Settings(
            environment="production",
            debug=False,
            database_password="proofrail_app_dev_pw",
            migration_password="valid_strong_migrator_pw_999",
            redis_password="valid_strong_redis_pw_999",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )

    with pytest.raises(ValidationError, match="Insecure or default development migration password"):
        Settings(
            environment="production",
            debug=False,
            database_password="valid_strong_app_pw_999",
            migration_password="proofrail_migrator_dev_pw",
            redis_password="valid_strong_redis_pw_999",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_debug_mode() -> None:
    """Verify debug mode cannot be enabled in production or staging."""
    with pytest.raises(ValidationError, match="DEBUG mode must be disabled in production"):
        Settings(
            environment="production",
            debug=True,
            database_password="valid_strong_app_pw_999",
            migration_password="valid_strong_migrator_pw_999",
            redis_password="valid_strong_redis_pw_999",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )

    with pytest.raises(ValidationError, match="DEBUG mode must be disabled in staging"):
        Settings(
            environment="staging",
            debug=True,
            database_password="valid_strong_app_pw_999",
            migration_password="valid_strong_migrator_pw_999",
            redis_password="valid_strong_redis_pw_999",
            internal_auth_key_id="staging_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_missing_secrets() -> None:
    """Verify missing secrets are rejected in production."""
    with pytest.raises(ValidationError, match="Insecure or missing redis_password secret"):
        Settings(
            environment="production",
            debug=False,
            database_password="valid_strong_app_pw_999",
            migration_password="valid_strong_migrator_pw_999",
            redis_password=None,
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_fallback_tenant() -> None:
    """Verify fallback tenant ID is strictly prohibited in production and staging."""
    with pytest.raises(ValidationError, match="default_tenant_id fallback must be None"):
        Settings(
            environment="production",
            debug=False,
            database_password="valid_strong_app_pw_999",
            migration_password="valid_strong_migrator_pw_999",
            redis_password="valid_strong_redis_pw_999",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=UUID("00000000-0000-0000-0000-000000000001"),
        )


def test_production_rejects_missing_or_default_internal_auth_key_id() -> None:
    """Verify production rejects empty or default development internal_auth_key_id."""
    with pytest.raises(
        ValidationError,
        match="INTERNAL_AUTH_KEY_ID must be explicitly configured with an audited, non-default identifier",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )

    with pytest.raises(
        ValidationError,
        match="INTERNAL_AUTH_KEY_ID must be explicitly configured with an audited, non-default identifier",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="v1",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_missing_internal_auth_secret() -> None:
    """Verify production rejects missing internal_auth_secret."""
    with pytest.raises(
        ValidationError,
        match="Insecure, default, or short development internal_auth_secret prohibited",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret="",
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


# ---------------------------------------------------------------------------
# Recovery Role Credential Separation Tests (P0-05 Final Correction)
# ---------------------------------------------------------------------------


def test_production_rejects_missing_recovery_password() -> None:
    """Verify production fails closed when recovery credential and override are both omitted."""
    with pytest.raises(
        ValidationError,
        match="RECOVERY_DATABASE_PASSWORD \\(or RECOVERY_DATABASE_URL_OVERRIDE\\) must be explicitly configured",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            recovery_database_password=None,
            recovery_database_url_override=None,
        )


def test_staging_rejects_missing_recovery_password() -> None:
    """Verify staging fails closed when recovery credential and override are both omitted."""
    with pytest.raises(
        ValidationError,
        match="RECOVERY_DATABASE_PASSWORD \\(or RECOVERY_DATABASE_URL_OVERRIDE\\) must be explicitly configured",
    ):
        Settings(
            environment="staging",
            debug=False,
            database_password="staging_high_entropy_app_secret_123!",
            migration_password="staging_high_entropy_migrator_secret_456!",
            redis_password="staging_high_entropy_redis_secret_789!",
            internal_auth_key_id="staging_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            recovery_database_password=None,
            recovery_database_url_override=None,
        )


def test_production_rejects_empty_recovery_password() -> None:
    """Verify production fails closed when recovery password is empty or whitespace."""
    with pytest.raises(
        ValidationError,
        match="RECOVERY_DATABASE_PASSWORD must be non-empty",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password="   ",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_recovery_password_matching_app_password() -> None:
    """Verify production rejects recovery credential matching the application database password."""
    shared_pw = "prod_high_entropy_app_secret_123!"
    with pytest.raises(
        ValidationError,
        match="Recovery database password must not match the application database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password=shared_pw,
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password=shared_pw,
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_recovery_password_matching_migration_password() -> None:
    """Verify production rejects recovery credential matching the migration database password."""
    shared_pw = "prod_high_entropy_migrator_secret_456!"
    with pytest.raises(
        ValidationError,
        match="Recovery database password must not match the migration database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password=shared_pw,
            recovery_database_password=shared_pw,
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_recovery_password_matching_auth_password() -> None:
    """Verify production rejects recovery credential matching the pre-auth database password."""
    shared_pw = "prod_high_entropy_auth_secret_789!"
    with pytest.raises(
        ValidationError,
        match="Recovery database password must not match the auth database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            auth_database_password=shared_pw,
            recovery_database_password=shared_pw,
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_recovery_password_known_dev() -> None:
    """Verify production rejects default development credentials for recovery."""
    with pytest.raises(
        ValidationError,
        match="Insecure or default development recovery database password prohibited",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password="proofrail_recovery_dev_pw",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_valid_recovery_credential_succeeds() -> None:
    """Verify valid, distinct recovery password succeeds and forms distinct recovery database URL."""
    settings = Settings(
        environment="production",
        debug=False,
        database_password="prod_high_entropy_app_secret_123!",
        migration_password="prod_high_entropy_migrator_secret_456!",
        auth_database_password="prod_high_entropy_auth_secret_789!",
        recovery_database_password="prod_high_entropy_recovery_secret_abc!",
        redis_password="prod_high_entropy_redis_secret_789!",
        internal_auth_key_id="prod_2026_11",
        internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
        secret_key=VALID_PROD_JWT_SECRET,
        default_tenant_id=None,
        credential_authority_backend="vault_http",
        credential_authority_url=VALID_PROD_CA_URL,
        credential_authority_token=VALID_PROD_CA_TOKEN,
    )
    assert settings.recovery_database_password == "prod_high_entropy_recovery_secret_abc!"
    assert "prod_high_entropy_recovery_secret_abc!" in settings.recovery_database_url
    assert "proofrail_recovery" in settings.recovery_database_url
    assert settings.recovery_database_password != settings.database_password
    assert settings.recovery_database_password != settings.migration_password
    assert settings.recovery_database_password != settings.auth_database_password


def test_production_valid_recovery_url_override_succeeds() -> None:
    """Verify valid recovery URL override with distinct credentials succeeds."""
    override_url = "postgresql+asyncpg://proofrail_recovery:distinct_prod_recovery_pw_xyz!@remote_pg:5432/proofrail"
    settings = Settings(
        environment="production",
        debug=False,
        database_password="prod_high_entropy_app_secret_123!",
        migration_password="prod_high_entropy_migrator_secret_456!",
        redis_password="prod_high_entropy_redis_secret_789!",
        internal_auth_key_id="prod_2026_11",
        internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
        secret_key=VALID_PROD_JWT_SECRET,
        default_tenant_id=None,
        recovery_database_url_override=override_url,
        credential_authority_backend="vault_http",
        credential_authority_url=VALID_PROD_CA_URL,
        credential_authority_token=VALID_PROD_CA_TOKEN,
    )
    assert settings.recovery_database_url == override_url


def test_production_rejects_recovery_url_override_matching_app_password() -> None:
    """Verify production rejects recovery URL override containing application password."""
    shared_pw = "prod_high_entropy_app_secret_123!"
    with pytest.raises(
        ValidationError,
        match="Recovery database URL override must not contain the application database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password=shared_pw,
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            recovery_database_url_override=f"postgresql+asyncpg://proofrail_recovery:{shared_pw}@localhost:5432/db",
        )


def test_production_rejects_recovery_url_override_matching_migration_password() -> None:
    """Verify production rejects recovery URL override containing migration password."""
    shared_pw = "prod_high_entropy_migrator_secret_456!"
    with pytest.raises(
        ValidationError,
        match="Recovery database URL override must not contain the migration database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password=shared_pw,
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            recovery_database_url_override=f"postgresql+asyncpg://proofrail_recovery:{shared_pw}@localhost:5432/db",
        )


def test_production_rejects_recovery_url_override_matching_auth_password() -> None:
    """Verify production rejects recovery URL override containing auth password."""
    shared_pw = "prod_high_entropy_auth_secret_789!"
    with pytest.raises(
        ValidationError,
        match="Recovery database URL override must not contain the auth database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            auth_database_password=shared_pw,
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            recovery_database_url_override=f"postgresql+asyncpg://proofrail_recovery:{shared_pw}@localhost:5432/db",
        )


def test_production_rejects_recovery_url_override_known_dev() -> None:
    """Verify production rejects recovery URL override containing known dev passwords."""
    with pytest.raises(
        ValidationError,
        match="Insecure development password in recovery_database_url_override",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            recovery_database_url_override="postgresql+asyncpg://proofrail_recovery:proofrail_recovery_dev_pw@localhost:5432/db",
        )


def test_development_and_testing_recovery_database_url_safe_defaults() -> None:
    """Verify development and testing resolve safe default credentials for proofrail_recovery."""
    dev_settings = Settings(environment="development")
    assert dev_settings.recovery_database_user == "proofrail_recovery"
    assert "proofrail_recovery_dev_pw" in dev_settings.recovery_database_url
    assert "proofrail_recovery" in dev_settings.recovery_database_url

    test_settings = Settings(environment="testing")
    assert test_settings.recovery_database_user == "proofrail_recovery"
    assert "proofrail_recovery_dev_pw" in test_settings.recovery_database_url
    assert "proofrail_recovery" in test_settings.recovery_database_url


# ---------------------------------------------------------------------------
# Recovery Role Identity & Effective Credential Separation Tests
# ---------------------------------------------------------------------------


def test_production_rejects_recovery_database_user_app() -> None:
    """Verify production rejects recovery_database_user set to proofrail_app."""
    with pytest.raises(
        ValidationError,
        match="recovery_database_user must be exactly 'proofrail_recovery'",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_user="proofrail_app",
            recovery_database_password="prod_high_entropy_recovery_secret_abc!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_recovery_database_user_migrator() -> None:
    """Verify production rejects recovery_database_user set to proofrail_migrator."""
    with pytest.raises(
        ValidationError,
        match="recovery_database_user must be exactly 'proofrail_recovery'",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_user="proofrail_migrator",
            recovery_database_password="prod_high_entropy_recovery_secret_abc!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_staging_rejects_incorrect_recovery_database_user() -> None:
    """Verify staging rejects an incorrect recovery database user."""
    with pytest.raises(
        ValidationError,
        match="recovery_database_user must be exactly 'proofrail_recovery'",
    ):
        Settings(
            environment="staging",
            debug=False,
            database_password="staging_high_entropy_app_secret_123!",
            migration_password="staging_high_entropy_migrator_secret_456!",
            recovery_database_user="unauthorized_role",
            recovery_database_password="staging_high_entropy_recovery_secret_abc!",
            redis_password="staging_high_entropy_redis_secret_789!",
            internal_auth_key_id="staging_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_recovery_url_override_incorrect_username() -> None:
    """Verify production rejects recovery URL override whose username is not proofrail_recovery."""
    # Using proofrail_app
    with pytest.raises(
        ValidationError,
        match="recovery_database_url_override username must be exactly 'proofrail_recovery'",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            recovery_database_url_override="postgresql+asyncpg://proofrail_app:distinct_rec_secret!@localhost:5432/db",
        )

    # Using proofrail_migrator
    with pytest.raises(
        ValidationError,
        match="recovery_database_url_override username must be exactly 'proofrail_recovery'",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            recovery_database_url_override="postgresql+asyncpg://proofrail_migrator:distinct_rec_secret!@localhost:5432/db",
        )

    # Using proofrail_auth
    with pytest.raises(
        ValidationError,
        match="recovery_database_url_override username must be exactly 'proofrail_recovery'",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            recovery_database_url_override="postgresql+asyncpg://proofrail_auth:distinct_rec_secret!@localhost:5432/db",
        )


def test_production_rejects_recovery_credential_matching_effective_database_url_password() -> None:
    """Verify production rejects recovery credential matching effective password from database_url override."""
    effective_app_pw = "prod_high_entropy_app_url_secret_999!"
    with pytest.raises(
        ValidationError,
        match="Recovery database password must not match the application database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="different_fallback_app_pw_111!",
            database_url=f"postgresql+asyncpg://proofrail_app:{effective_app_pw}@localhost:5432/db",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password=effective_app_pw,
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_recovery_credential_matching_effective_migration_url_password() -> None:
    """Verify production rejects recovery credential matching effective password from migration URL override."""
    effective_mig_pw = "prod_high_entropy_mig_url_secret_888!"
    with pytest.raises(
        ValidationError,
        match="Recovery database password must not match the migration database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="different_fallback_mig_pw_222!",
            migration_database_url_override=f"postgresql+psycopg://proofrail_migrator:{effective_mig_pw}@localhost:5432/db",
            recovery_database_password=effective_mig_pw,
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_rejects_recovery_credential_matching_effective_auth_url_password() -> None:
    """Verify production rejects recovery credential matching effective password from auth URL override."""
    effective_auth_pw = "prod_high_entropy_auth_url_secret_777!"
    with pytest.raises(
        ValidationError,
        match="Recovery database password must not match the auth database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            auth_database_password="different_fallback_auth_pw_333!",
            auth_database_url_override=f"postgresql+asyncpg://proofrail_auth:{effective_auth_pw}@localhost:5432/db",
            recovery_database_password=effective_auth_pw,
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )


def test_production_valid_distinct_url_credentials_succeed() -> None:
    """Verify valid, distinct URL credentials across all roles initialize cleanly in production."""
    settings = Settings(
        environment="production",
        debug=False,
        database_password="fallback_app_pw",
        migration_password="fallback_mig_pw",
        database_url="postgresql+asyncpg://proofrail_app:distinct_app_url_secret_111!@localhost:5432/db",
        migration_database_url_override="postgresql+psycopg://proofrail_migrator:distinct_mig_url_secret_222!@localhost:5432/db",
        auth_database_url_override="postgresql+asyncpg://proofrail_auth:distinct_auth_url_secret_333!@localhost:5432/db",
        recovery_database_url_override="postgresql+asyncpg://proofrail_recovery:distinct_rec_url_secret_444!@localhost:5432/db",
        redis_password="prod_high_entropy_redis_secret_789!",
        internal_auth_key_id="prod_2026_11",
        internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
        secret_key=VALID_PROD_JWT_SECRET,
        default_tenant_id=None,
        credential_authority_backend="vault_http",
        credential_authority_url=VALID_PROD_CA_URL,
        credential_authority_token=VALID_PROD_CA_TOKEN,
    )
    assert settings.environment == "production"
    assert "distinct_app_url_secret_111!" in settings.async_database_url
    assert "distinct_mig_url_secret_222!" in settings.migration_database_url
    assert "distinct_auth_url_secret_333!" in settings.auth_database_url
    assert "distinct_rec_url_secret_444!" in settings.recovery_database_url


def test_production_url_encoded_credentials_compared_correctly() -> None:
    """Verify URL-encoded credentials (e.g. %24 for $, %21 for !) are decoded and compared correctly."""
    # App URL has urlencoded password 'app%24secret%21' -> unquotes to 'app$secret!'
    # Setting recovery_database_password='app$secret!' must be rejected
    with pytest.raises(
        ValidationError,
        match="Recovery database password must not match the application database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="dummy_fallback_app_pw",
            database_url="postgresql+asyncpg://proofrail_app:app%24secret%21@localhost:5432/db",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password="app$secret!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )

    # Recovery URL override with urlencoded credential matching unencoded app password
    with pytest.raises(
        ValidationError,
        match="Recovery database URL override must not contain the application database password",
    ):
        Settings(
            environment="production",
            debug=False,
            database_password="app$secret!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_url_override="postgresql+asyncpg://proofrail_recovery:app%24secret%21@localhost:5432/db",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
        )

    # Distinct percent-encoded recovery credential succeeds
    valid_settings = Settings(
        environment="production",
        debug=False,
        database_password="app$secret!",
        migration_password="prod_high_entropy_migrator_secret_456!",
        recovery_database_url_override="postgresql+asyncpg://proofrail_recovery:rec%24distinct%21@localhost:5432/db",
        redis_password="prod_high_entropy_redis_secret_789!",
        internal_auth_key_id="prod_2026_11",
        internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
        secret_key=VALID_PROD_JWT_SECRET,
        default_tenant_id=None,
        credential_authority_backend="vault_http",
        credential_authority_url=VALID_PROD_CA_URL,
        credential_authority_token=VALID_PROD_CA_TOKEN,
    )
    assert "rec%24distinct%21" in valid_settings.recovery_database_url


# ---------------------------------------------------------------------------
# P0-12 External Credential Authority Safeguards Tests
# ---------------------------------------------------------------------------


def test_staging_and_production_prohibit_postgres_credential_authority() -> None:
    """P0-12: Prohibit credential_authority_backend=postgres in staging and production."""
    for env_name in ("staging", "production"):
        with pytest.raises(
            ValidationError, match="CREDENTIAL_AUTHORITY_BACKEND='postgres' is strictly prohibited"
        ):
            Settings(
                environment=env_name,
                debug=False,
                database_password="prod_high_entropy_app_secret_123!",
                migration_password="prod_high_entropy_migrator_secret_456!",
                recovery_database_password="prod_high_entropy_recovery_secret_abc!",
                redis_password="prod_high_entropy_redis_secret_789!",
                internal_auth_key_id="prod_2026_11",
                internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
                secret_key=VALID_PROD_JWT_SECRET,
                default_tenant_id=None,
                credential_authority_backend="postgres",
                credential_authority_url=VALID_PROD_CA_URL,
                credential_authority_token=VALID_PROD_CA_TOKEN,
            )


def test_staging_and_production_require_https_url_and_secure_token_for_ca() -> None:
    """P0-12: Require valid HTTPS URL, secure token, and verify_tls=True for external CA."""
    # 1. Plaintext http:// rejected
    for env_name in ("staging", "production"):
        with pytest.raises(ValidationError, match="CREDENTIAL_AUTHORITY_URL must use HTTPS"):
            Settings(
                environment=env_name,
                debug=False,
                database_password="prod_high_entropy_app_secret_123!",
                migration_password="prod_high_entropy_migrator_secret_456!",
                recovery_database_password="prod_high_entropy_recovery_secret_abc!",
                redis_password="prod_high_entropy_redis_secret_789!",
                internal_auth_key_id="prod_2026_11",
                internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
                secret_key=VALID_PROD_JWT_SECRET,
                default_tenant_id=None,
                credential_authority_backend="vault_http",
                credential_authority_url="http://vault.internal:8200",
                credential_authority_token=VALID_PROD_CA_TOKEN,
            )

    # 2. Missing URL rejected
    with pytest.raises(ValidationError, match="CREDENTIAL_AUTHORITY_URL is mandatory"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password="prod_high_entropy_recovery_secret_abc!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            credential_authority_backend="vault_http",
            credential_authority_url=None,
            credential_authority_token=VALID_PROD_CA_TOKEN,
        )

    # 3. Embedded userinfo credentials rejected
    with pytest.raises(ValidationError, match="must not embed userinfo credentials"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password="prod_high_entropy_recovery_secret_abc!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            credential_authority_backend="vault_http",
            credential_authority_url="https://root:pw@vault.prod.example.com:8200",
            credential_authority_token=VALID_PROD_CA_TOKEN,
        )

    # 4. Insecure / missing / dev CA auth token rejected
    for bad_token in (None, "", "short", "s.vault-root-test", "dev-token-1234567890"):
        with pytest.raises(ValidationError, match="CREDENTIAL_AUTHORITY_TOKEN"):
            Settings(
                environment="production",
                debug=False,
                database_password="prod_high_entropy_app_secret_123!",
                migration_password="prod_high_entropy_migrator_secret_456!",
                recovery_database_password="prod_high_entropy_recovery_secret_abc!",
                redis_password="prod_high_entropy_redis_secret_789!",
                internal_auth_key_id="prod_2026_11",
                internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
                secret_key=VALID_PROD_JWT_SECRET,
                default_tenant_id=None,
                credential_authority_backend="vault_http",
                credential_authority_url=VALID_PROD_CA_URL,
                credential_authority_token=bad_token,
            )

    # 5. Disabled TLS certificate verification rejected
    with pytest.raises(ValidationError, match="CREDENTIAL_AUTHORITY_VERIFY_TLS must be True"):
        Settings(
            environment="production",
            debug=False,
            database_password="prod_high_entropy_app_secret_123!",
            migration_password="prod_high_entropy_migrator_secret_456!",
            recovery_database_password="prod_high_entropy_recovery_secret_abc!",
            redis_password="prod_high_entropy_redis_secret_789!",
            internal_auth_key_id="prod_2026_11",
            internal_auth_secret=VALID_PROD_INTERNAL_SECRET,
            secret_key=VALID_PROD_JWT_SECRET,
            default_tenant_id=None,
            credential_authority_backend="vault_http",
            credential_authority_url=VALID_PROD_CA_URL,
            credential_authority_token=VALID_PROD_CA_TOKEN,
            credential_authority_verify_tls=False,
        )
