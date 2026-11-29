"""Integration tests for tenant isolation middleware, authenticated context, and M0 security boundaries."""

from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from proofrail.api.dependencies import require_authenticated_principal, require_tenant_id
from proofrail.core.config import Settings, get_settings
from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import TenantIsolationError
from proofrail.main import create_app

pytestmark = pytest.mark.asyncio


async def test_tenant_context_middleware_custom_header(client: AsyncClient) -> None:
    """Verify X-Tenant-ID header is propagated to context and reflected in response headers in testing mode."""
    custom_tenant = "12345678-1234-5678-1234-567812345678"
    response = await client.get("/healthz", headers={"X-Tenant-ID": custom_tenant})
    assert response.status_code == 200
    assert response.headers.get("X-Tenant-ID") == custom_tenant


async def test_correlation_id_propagation(client: AsyncClient) -> None:
    """Verify custom correlation ID header is preserved across request lifecycle."""
    custom_cid = "req-custom-correlation-999"
    response = await client.get("/healthz", headers={"X-Correlation-ID": custom_cid})
    assert response.status_code == 200
    assert response.headers.get("X-Correlation-ID") == custom_cid


async def test_default_tenant_fallback(client: AsyncClient) -> None:
    """Verify fallback to default tenant ID when no tenant header is supplied in testing mode."""
    response = await client.get("/healthz")
    assert response.status_code == 200
    assert response.headers.get("X-Tenant-ID") == "00000000-0000-0000-0000-000000000001"


async def test_production_and_staging_fail_closed_without_principal() -> None:
    """Verify production and staging environments fail closed without a validated principal."""
    # Production
    prod_settings = Settings(
        environment="production",
        enforce_tenant_isolation=True,
        database_password="prod_strong_app_secret_123!",
        migration_password="prod_strong_migrator_secret_456!",
        recovery_database_password="prod_strong_recovery_secret_789!",
        redis_password="prod_strong_redis_secret_789!",
        internal_auth_key_id="prod_2026_11",
        internal_auth_secret="prod_strong_internal_auth_secret_32b",
        secret_key="prod_strong_jwt_signing_secret_key_123!@#",
        default_tenant_id=None,
        debug=False,
        credential_authority_backend="vault_http",
        credential_authority_url="https://vault.prod.example.com:8200",
        credential_authority_token="prod_high_entropy_vault_token_999!@#",
    )
    with pytest.raises(TenantIsolationError, match="fails closed in production"):
        require_authenticated_principal(settings=prod_settings)

    # Staging
    staging_settings = Settings(
        environment="staging",
        enforce_tenant_isolation=True,
        database_password="staging_strong_app_secret_123!",
        migration_password="staging_strong_migrator_secret_456!",
        recovery_database_password="staging_strong_recovery_secret_789!",
        redis_password="staging_strong_redis_secret_789!",
        internal_auth_key_id="staging_2026_11",
        internal_auth_secret="staging_strong_internal_auth_secret_32b",
        secret_key="staging_strong_jwt_signing_secret_key_123!@#",
        default_tenant_id=None,
        debug=False,
        credential_authority_backend="vault_http",
        credential_authority_url="https://vault.staging.example.com:8200",
        credential_authority_token="staging_high_entropy_vault_token_999!@#",
    )
    with pytest.raises(TenantIsolationError, match="fails closed in production"):
        require_authenticated_principal(settings=staging_settings)


async def test_production_middleware_rejects_client_headers() -> None:
    """Verify that in production mode, X-Tenant-ID and X-Authenticated-Principal are rejected."""
    # Temporarily instantiate an app configured for production
    prod_app = create_app()

    async with AsyncClient(
        transport=ASGITransport(app=prod_app), base_url="http://testserver"
    ) as prod_client:
        # Mock settings to production during this request
        orig_env = get_settings().environment
        try:
            get_settings().environment = "production"
            tenant_id = str(uuid4())
            resp = await prod_client.get(
                "/healthz",
                headers={
                    "X-Tenant-ID": tenant_id,
                    "X-Authenticated-Principal": f"attacker:{tenant_id}:{tenant_id}",
                },
            )
            assert resp.status_code == 200
            # Production middleware ignores client headers and does NOT set X-Tenant-ID
            assert "X-Tenant-ID" not in resp.headers or resp.headers.get("X-Tenant-ID") is None
        finally:
            get_settings().environment = orig_env


async def test_authenticated_principal_tenant_membership_enforcement() -> None:
    """Verify require_tenant_id rejects access when principal lacks membership in requested tenant."""
    tenant_allowed = uuid4()
    tenant_forbidden = uuid4()

    principal = AuthenticatedPrincipal(
        principal_id="user_123",
        principal_type="user",
        primary_tenant_id=tenant_allowed,
        authorized_tenants={tenant_allowed},
    )

    # Authorized access succeeds
    resolved = require_tenant_id(x_tenant_id=str(tenant_allowed), principal=principal)
    assert resolved == tenant_allowed

    # Unauthorized access fails closed
    with pytest.raises(TenantIsolationError, match="not authorized for requested tenant"):
        require_tenant_id(x_tenant_id=str(tenant_forbidden), principal=principal)


async def test_explicit_m0_security_boundary_flag() -> None:
    """Verify production_tenant_isolation_available remains False as mandated for Milestone 0."""
    settings = get_settings()
    assert settings.production_tenant_isolation_available is False, (
        "Milestone 0 must not claim complete production tenant isolation before M1 authentication is built"
    )
