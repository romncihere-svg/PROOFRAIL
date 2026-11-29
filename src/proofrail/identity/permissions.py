"""PROOFRAIL Centralized Authorization and Permission Model.

Defines roles, capabilities, agent scope restrictions, environment constraints,
and explicit deny-by-default permission evaluation.
"""

from enum import StrEnum
from uuid import UUID

from proofrail.core.context import AuthenticatedPrincipal


class Role(StrEnum):
    """Defined human user and organization roles."""

    ORG_ADMIN = "org_admin"
    ORG_AUDITOR = "org_auditor"
    ADMIN = "admin"
    SECURITY_LEAD = "security_lead"
    OPERATOR = "operator"
    AUDITOR = "auditor"


class Permission(StrEnum):
    """Fine-grained platform permission identifiers."""

    # User & Membership Management (Human Admin Only)
    USERS_CREATE = "users:create"
    USERS_READ = "users:read"
    USERS_UPDATE = "users:update"
    USERS_DELETE = "users:delete"

    # Agent & Credential Provisioning (Human Admin / Security Lead Only)
    AGENTS_CREATE = "agents:create"
    AGENTS_READ = "agents:read"
    AGENTS_UPDATE = "agents:update"
    AGENTS_DELETE = "agents:delete"

    APIKEYS_CREATE = "apikeys:create"
    APIKEYS_READ = "apikeys:read"
    APIKEYS_REVOKE = "apikeys:revoke"
    APIKEYS_ROTATE = "apikeys:rotate"

    # Policy Lifecycle Management
    POLICIES_CREATE = "policies:create"
    POLICIES_READ = "policies:read"
    POLICIES_UPDATE = "policies:update"
    POLICIES_DELETE = "policies:delete"

    # Human-in-the-Loop Approvals (Human Only)
    APPROVALS_VOTE = "approvals:vote"
    APPROVALS_READ = "approvals:read"

    # Action Execution & Verification (Humans and Agents)
    ACTIONS_PROPOSE = "actions:propose"
    ACTIONS_READ = "actions:read"
    ACTIONS_CANCEL = "actions:cancel"
    ACTIONS_VERIFY = "actions:verify"
    ACTIONS_AUTHORIZE = "actions:authorize"
    ACTIONS_LEASE = "actions:lease"
    ACTIONS_DISPATCH = "actions:dispatch"
    ACTIONS_OUTCOME = "actions:outcome"
    ACTIONS_RECOVER = "actions:recover"
    PROBES_READ = "probes:read"

    # Audit & Observability
    AUDIT_READ = "audit:read"

    # Tenant & Environment Administration
    ENVIRONMENTS_MANAGE = "environments:manage"
    TENANTS_MANAGE = "tenants:manage"
    ORGANIZATIONS_MANAGE = "organizations:manage"


# Prohibited for all AI agent principals - strictly reserved for humans
AGENT_PROHIBITED_PERMISSIONS: frozenset[str] = frozenset(
    {
        Permission.USERS_CREATE,
        Permission.USERS_READ,
        Permission.USERS_UPDATE,
        Permission.USERS_DELETE,
        Permission.AGENTS_CREATE,
        Permission.AGENTS_UPDATE,
        Permission.AGENTS_DELETE,
        Permission.APIKEYS_CREATE,
        Permission.APIKEYS_REVOKE,
        Permission.APIKEYS_ROTATE,
        Permission.POLICIES_CREATE,
        Permission.POLICIES_UPDATE,
        Permission.POLICIES_DELETE,
        Permission.APPROVALS_VOTE,
        Permission.ACTIONS_AUTHORIZE,
        Permission.ACTIONS_RECOVER,
        Permission.ENVIRONMENTS_MANAGE,
        Permission.TENANTS_MANAGE,
        Permission.ORGANIZATIONS_MANAGE,
    }
)

# Standard permissions mapped to human roles
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    Role.ORG_ADMIN: frozenset({p.value for p in Permission}),
    Role.ORG_AUDITOR: frozenset(
        {
            Permission.USERS_READ,
            Permission.AGENTS_READ,
            Permission.APIKEYS_READ,
            Permission.POLICIES_READ,
            Permission.APPROVALS_READ,
            Permission.ACTIONS_READ,
            Permission.PROBES_READ,
            Permission.AUDIT_READ,
        }
    ),
    Role.ADMIN: frozenset(
        {
            Permission.USERS_CREATE,
            Permission.USERS_READ,
            Permission.USERS_UPDATE,
            Permission.USERS_DELETE,
            Permission.AGENTS_CREATE,
            Permission.AGENTS_READ,
            Permission.AGENTS_UPDATE,
            Permission.AGENTS_DELETE,
            Permission.APIKEYS_CREATE,
            Permission.APIKEYS_READ,
            Permission.APIKEYS_REVOKE,
            Permission.APIKEYS_ROTATE,
            Permission.POLICIES_CREATE,
            Permission.POLICIES_READ,
            Permission.POLICIES_UPDATE,
            Permission.POLICIES_DELETE,
            Permission.APPROVALS_VOTE,
            Permission.APPROVALS_READ,
            Permission.ACTIONS_PROPOSE,
            Permission.ACTIONS_READ,
            Permission.ACTIONS_CANCEL,
            Permission.ACTIONS_VERIFY,
            Permission.ACTIONS_AUTHORIZE,
            Permission.ACTIONS_LEASE,
            Permission.ACTIONS_DISPATCH,
            Permission.ACTIONS_OUTCOME,
            Permission.ACTIONS_RECOVER,
            Permission.PROBES_READ,
            Permission.AUDIT_READ,
            Permission.ENVIRONMENTS_MANAGE,
            Permission.TENANTS_MANAGE,
        }
    ),
    Role.SECURITY_LEAD: frozenset(
        {
            Permission.AGENTS_READ,
            Permission.APIKEYS_CREATE,
            Permission.APIKEYS_READ,
            Permission.APIKEYS_REVOKE,
            Permission.APIKEYS_ROTATE,
            Permission.POLICIES_CREATE,
            Permission.POLICIES_READ,
            Permission.POLICIES_UPDATE,
            Permission.POLICIES_DELETE,
            Permission.APPROVALS_VOTE,
            Permission.APPROVALS_READ,
            Permission.ACTIONS_READ,
            Permission.ACTIONS_CANCEL,
            Permission.ACTIONS_VERIFY,
            Permission.PROBES_READ,
            Permission.AUDIT_READ,
        }
    ),
    Role.OPERATOR: frozenset(
        {
            Permission.AGENTS_READ,
            Permission.POLICIES_READ,
            Permission.APPROVALS_READ,
            Permission.ACTIONS_PROPOSE,
            Permission.ACTIONS_READ,
            Permission.ACTIONS_CANCEL,
            Permission.ACTIONS_LEASE,
            Permission.ACTIONS_DISPATCH,
            Permission.ACTIONS_OUTCOME,
            Permission.ACTIONS_RECOVER,
            Permission.PROBES_READ,
            Permission.AUDIT_READ,
        }
    ),
    Role.AUDITOR: frozenset(
        {
            Permission.USERS_READ,
            Permission.AGENTS_READ,
            Permission.APIKEYS_READ,
            Permission.POLICIES_READ,
            Permission.APPROVALS_READ,
            Permission.ACTIONS_READ,
            Permission.PROBES_READ,
            Permission.AUDIT_READ,
        }
    ),
}


def check_permission(
    principal: AuthenticatedPrincipal,
    required_permission: str | Permission,
    target_tenant_id: UUID | None = None,
    target_environment_id: UUID | None = None,
) -> bool:
    """Evaluate whether an authenticated principal holds a required permission.

    Enforces:
    1. Explicit deny-by-default.
    2. Tenant authorization boundary check.
    3. Environment scope restriction check.
    4. Segregation of human vs agent permissions (agents cannot acquire human privileges).
    """
    perm_value = (
        required_permission.value
        if isinstance(required_permission, Permission)
        else required_permission
    )

    # 1. Tenant boundary validation
    resolved_tenant = target_tenant_id or principal.primary_tenant_id
    if not principal.is_authorized_for_tenant(resolved_tenant):
        return False

    # 2. Environment scope validation
    if target_environment_id is not None and principal.environment_id is not None:
        if principal.environment_id != target_environment_id:
            return False

    # 3. Agent Principal Rule Check
    if principal.principal_type == "agent":
        # Absolute block: Agents can NEVER acquire human administrative privileges
        if perm_value in AGENT_PROHIBITED_PERMISSIONS:
            return False
        return perm_value in principal.permissions

    # 4. Human User Role-Based Check
    if principal.principal_type == "user":
        # Resolve role specifically for the target tenant without cross-tenant fallback
        active_role = principal.get_role_for_tenant(resolved_tenant)
        if not active_role:
            return False
        role_perms = ROLE_PERMISSIONS.get(active_role, frozenset())
        return perm_value in role_perms

    # Unknown principal types are denied by default
    return False
