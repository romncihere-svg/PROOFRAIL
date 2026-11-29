"""PROOFRAIL execution context management using Python contextvars.

Tracks request correlation ID, validated authenticated principal, and active tenant ID
across async task execution boundaries without thread-local leakage.
"""

from contextvars import ContextVar
from dataclasses import dataclass, field
from uuid import UUID


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Cryptographically validated authenticated identity (User, Agent, or System Service)."""

    principal_id: str
    principal_type: str  # "user", "agent", "service"
    primary_tenant_id: UUID
    authorized_tenants: set[UUID] = field(default_factory=set)
    email: str | None = None
    role: str | None = None
    tenant_roles: dict[UUID, str] = field(default_factory=dict)
    permissions: set[str] = field(default_factory=set)
    environment_id: UUID | None = None
    organization_id: UUID | None = None

    def is_authorized_for_tenant(self, tenant_id: UUID) -> bool:
        """Verify whether this principal is a verified member of the requested tenant."""
        if tenant_id == self.primary_tenant_id:
            return True
        return tenant_id in self.authorized_tenants

    def get_role_for_tenant(self, tenant_id: UUID) -> str | None:
        """Resolve role specifically for target tenant without cross-tenant fallback.

        Fails closed if the principal is not authorized for the tenant.
        Does not inherit or fall back to primary tenant role for secondary tenants.
        """
        if not self.is_authorized_for_tenant(tenant_id):
            return None
        if tenant_id in self.tenant_roles:
            return self.tenant_roles[tenant_id]
        if tenant_id == self.primary_tenant_id:
            return self.role
        return None


_correlation_id_var: ContextVar[str | None] = ContextVar("correlation_id", default=None)
_current_tenant_id_var: ContextVar[UUID | None] = ContextVar("current_tenant_id", default=None)
_current_agent_id_var: ContextVar[UUID | None] = ContextVar("current_agent_id", default=None)
_authenticated_principal_var: ContextVar[AuthenticatedPrincipal | None] = ContextVar(
    "authenticated_principal", default=None
)


def get_correlation_id() -> str | None:
    """Retrieve the current request correlation ID."""
    return _correlation_id_var.get()


def set_correlation_id(correlation_id: str) -> None:
    """Set the request correlation ID for the current async task context."""
    _correlation_id_var.set(correlation_id)


def get_current_tenant_id() -> UUID | None:
    """Retrieve the currently isolated tenant ID."""
    return _current_tenant_id_var.get()


def set_current_tenant_id(tenant_id: UUID) -> None:
    """Set the tenant ID for the current async task context."""
    _current_tenant_id_var.set(tenant_id)


def get_current_agent_id() -> UUID | None:
    """Retrieve the active agent ID if authenticated."""
    return _current_agent_id_var.get()


def set_current_agent_id(agent_id: UUID) -> None:
    """Set the active agent ID for the current async task context."""
    _current_agent_id_var.set(agent_id)


def get_authenticated_principal() -> AuthenticatedPrincipal | None:
    """Retrieve the verified authenticated principal for this task."""
    return _authenticated_principal_var.get()


def set_authenticated_principal(principal: AuthenticatedPrincipal) -> None:
    """Set the validated authenticated principal and bind primary tenant."""
    _authenticated_principal_var.set(principal)


def clear_context() -> None:
    """Reset context variables to their default values."""
    _correlation_id_var.set(None)
    _current_tenant_id_var.set(None)
    _current_agent_id_var.set(None)
    _authenticated_principal_var.set(None)
