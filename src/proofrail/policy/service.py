"""PostgreSQL-Backed Policy Management & Action Proposal Evaluation Service."""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from proofrail.core.context import AuthenticatedPrincipal
from proofrail.core.errors import AuthorizationError, ProofrailError
from proofrail.core.logging import get_logger
from proofrail.identity.permissions import Permission, check_permission
from proofrail.infrastructure.database.models.policy import Policy, PolicyVersion
from proofrail.policy.engine import (
    CelPolicyEngine,
    IPolicyEngine,
    PolicyDecision,
    PolicyEffect,
    PolicyRuleSpec,
)
from proofrail.policy.schemas import PolicyCreateRequest, PolicyVersionCreateRequest

logger = get_logger(__name__)


class PolicyNotFoundError(ProofrailError):
    """Raised when a requested policy cannot be found in tenant scope."""

    def __init__(self, policy_id: str) -> None:
        super().__init__(
            message=f"Policy '{policy_id}' not found.",
            code="POLICY_NOT_FOUND",
            status_code=404,
        )


class PolicyService:
    """Tenant-isolated CRUD and CEL rule evaluation service backed by policy.* schema."""

    def __init__(self, db: AsyncSession, engine: IPolicyEngine | None = None) -> None:
        self.db = db
        self.cel_engine = CelPolicyEngine()
        self.engine: IPolicyEngine = engine or self.cel_engine

    async def create_policy(
        self,
        *,
        tenant_id: UUID,
        request: PolicyCreateRequest,
        principal: AuthenticatedPrincipal,
    ) -> Policy:
        """Create a policy with initial immutable version 1."""
        if not check_permission(principal, Permission.POLICIES_CREATE, target_tenant_id=tenant_id):
            raise AuthorizationError("Principal lacks policies:create permission")
        self.cel_engine.validate_expression(request.cel_expression)

        created_by: UUID | None = None
        if principal.principal_type == "user":
            try:
                created_by = UUID(principal.principal_id)
            except ValueError:
                created_by = None

        policy = Policy(
            id=uuid4(),
            tenant_id=tenant_id,
            name=request.name,
            description=request.description,
            target_system=request.target_system,
            action_type=request.action_type,
            is_enabled=request.is_enabled,
        )
        version = PolicyVersion(
            id=uuid4(),
            policy_id=policy.id,
            version_number=1,
            cel_expression=request.cel_expression,
            effect=request.effect,
            approval_config=request.approval_config,
            risk_weight=request.risk_weight,
            created_by=created_by,
        )
        self.db.add(policy)
        self.db.add(version)
        await self.db.flush()
        return await self.get_policy(tenant_id=tenant_id, policy_id=policy.id)

    async def add_policy_version(
        self,
        *,
        tenant_id: UUID,
        policy_id: UUID,
        request: PolicyVersionCreateRequest,
        principal: AuthenticatedPrincipal,
    ) -> Policy:
        """Append a new immutable PolicyVersion monotonically incrementing version_number."""
        if not check_permission(principal, Permission.POLICIES_UPDATE, target_tenant_id=tenant_id):
            raise AuthorizationError("Principal lacks policies:update permission")
        self.cel_engine.validate_expression(request.cel_expression)

        policy = await self.get_policy(tenant_id=tenant_id, policy_id=policy_id)
        max_ver = max((v.version_number for v in policy.versions), default=0)

        created_by: UUID | None = None
        if principal.principal_type == "user":
            try:
                created_by = UUID(principal.principal_id)
            except ValueError:
                created_by = None

        version = PolicyVersion(
            id=uuid4(),
            policy_id=policy.id,
            version_number=max_ver + 1,
            cel_expression=request.cel_expression,
            effect=request.effect,
            approval_config=request.approval_config,
            risk_weight=request.risk_weight,
            created_by=created_by,
        )
        self.db.add(version)
        await self.db.flush()
        return await self.get_policy(tenant_id=tenant_id, policy_id=policy.id)

    async def set_policy_enabled(
        self,
        *,
        tenant_id: UUID,
        policy_id: UUID,
        enabled: bool,
        principal: AuthenticatedPrincipal,
    ) -> Policy:
        """Enable or disable a tenant policy."""
        perm = Permission.POLICIES_UPDATE if enabled else Permission.POLICIES_DELETE
        if not check_permission(principal, perm, target_tenant_id=tenant_id):
            raise AuthorizationError(f"Principal lacks {perm.value} permission")

        policy = await self.get_policy(tenant_id=tenant_id, policy_id=policy_id)
        policy.is_enabled = enabled
        await self.db.flush()
        return policy

    async def get_policy(self, *, tenant_id: UUID, policy_id: UUID) -> Policy:
        """Retrieve a policy and all versions within tenant isolation."""
        stmt = (
            select(Policy)
            .options(selectinload(Policy.versions))
            .where(Policy.tenant_id == tenant_id, Policy.id == policy_id)
        )
        policy = (await self.db.execute(stmt)).scalar_one_or_none()
        if policy is None:
            raise PolicyNotFoundError(str(policy_id))
        return policy

    async def list_policies(
        self,
        *,
        tenant_id: UUID,
        enabled_only: bool = False,
    ) -> list[Policy]:
        """List policies with their versions for a tenant."""
        stmt = (
            select(Policy)
            .options(selectinload(Policy.versions))
            .where(Policy.tenant_id == tenant_id)
            .order_by(Policy.created_at.desc())
        )
        if enabled_only:
            stmt = stmt.where(Policy.is_enabled.is_(True))
        return list((await self.db.execute(stmt)).scalars().all())

    async def evaluate_proposal(
        self,
        *,
        tenant_id: UUID,
        agent_id: UUID | None,
        action_type: str,
        target_system: str,
        payload: dict[str, Any],
        environment: str,
        context: dict[str, Any] | None = None,
    ) -> PolicyDecision:
        """Load enabled latest policy versions for tenant and evaluate deterministically."""
        policies = await self.list_policies(tenant_id=tenant_id, enabled_only=True)
        rules: list[PolicyRuleSpec] = []
        for pol in policies:
            if not pol.versions:
                continue
            latest = max(pol.versions, key=lambda v: v.version_number)
            rules.append(
                PolicyRuleSpec(
                    policy_id=pol.id,
                    version_number=latest.version_number,
                    target_system=pol.target_system,
                    action_type=pol.action_type,
                    cel_expression=latest.cel_expression,
                    effect=PolicyEffect(latest.effect),
                    risk_weight=latest.risk_weight,
                    approval_config=latest.approval_config or {},
                )
            )

        return await self.engine.evaluate(
            tenant_id=tenant_id,
            agent_id=agent_id,
            action_type=action_type,
            target_system=target_system,
            payload=payload,
            environment=environment,
            context=context or {},
            rules=rules,
        )
