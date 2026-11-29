"""In-Process Google Common Expression Language (CEL) Policy Evaluator & Risk Scorer (M1 / ADR 0008)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol
from uuid import UUID

import celpy
import celpy.celtypes
import httpx

from proofrail.core.errors import ProofrailError
from proofrail.core.logging import get_logger

logger = get_logger(__name__)

_HIGH_RISK_SYSTEMS: frozenset[str] = frozenset({"stripe", "aws", "gcp", "postgres", "kubernetes"})
_DESTRUCTIVE_VERBS: tuple[str, ...] = (
    "delete",
    "drop",
    "terminate",
    "destroy",
    "revoke",
    "attach_role_policy",
    "refund",
    "transfer",
    "wire",
)


class PolicyEffect(StrEnum):
    """Deterministic policy decision outcomes."""

    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class PolicyEvaluationError(ProofrailError):
    """Raised when a CEL policy expression is invalid or fails fail-closed evaluation."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message=message,
            code="POLICY_EVALUATION_ERROR",
            status_code=400,
            detail=message,
        )


@dataclass(frozen=True)
class PolicyRuleSpec:
    """Normalized policy rule passed to the evaluation engine."""

    policy_id: UUID
    version_number: int
    target_system: str
    action_type: str
    cel_expression: str
    effect: PolicyEffect
    risk_weight: float = 0.5
    approval_config: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyDecision:
    """Deterministic outcome returned by an IPolicyEngine implementation."""

    allowed: bool
    effect: PolicyEffect
    require_approval: bool
    risk_score: float
    matched_policy_id: UUID | None = None
    matched_version: int | None = None
    approver_roles: tuple[str, ...] = ("admin", "security_lead")
    required_approvals: int = 1
    deduplication_scope: str = "EXACT_INVOCATION"
    reason: str = "Evaluated against policy baseline"


class IPolicyEngine(Protocol):
    """Pluggable policy engine interface (in-process CEL or remote OPA/Cedar)."""

    async def evaluate(
        self,
        *,
        tenant_id: UUID,
        agent_id: UUID | None,
        action_type: str,
        target_system: str,
        payload: dict[str, Any],
        environment: str,
        context: dict[str, Any],
        rules: list[PolicyRuleSpec],
    ) -> PolicyDecision: ...


def compute_composite_risk_score(
    *,
    target_system: str,
    action_type: str,
    environment: str,
    payload: dict[str, Any],
    base_weight: float = 0.15,
) -> float:
    """Compute bounded composite risk score in [0.0, 1.0]."""
    score = max(0.0, min(1.0, float(base_weight)))
    sys_lower = target_system.strip().lower()
    act_lower = action_type.strip().lower()
    env_lower = environment.strip().lower()

    if sys_lower in _HIGH_RISK_SYSTEMS:
        score += 0.25
    if any(verb in act_lower for verb in _DESTRUCTIVE_VERBS):
        score += 0.30
    if env_lower in ("production", "prod"):
        score += 0.15

    # Monetary boundary heuristic (e.g. amount_cents / amount)
    raw_cents = payload.get("amount_cents")
    raw_amt = payload.get("amount")
    if isinstance(raw_cents, (int, float)) and raw_cents >= 10_000:
        score += 0.20
    elif isinstance(raw_amt, (int, float)) and raw_amt >= 100:
        score += 0.20

    return round(min(1.0, score), 4)


def _match_pattern(rule_val: str, candidate: str) -> bool:
    r = rule_val.strip().lower()
    c = candidate.strip().lower()
    if r == "*":
        return True
    if r.endswith(".*") or r.endswith("*"):
        prefix = r[:-1]
        return c.startswith(prefix)
    return r == c


class CelPolicyEngine:
    """In-process deterministic non-Turing-complete CEL evaluator using cel-python."""

    def __init__(self) -> None:
        self._env = celpy.Environment()

    def validate_expression(self, expression: str) -> None:
        """Compile a CEL expression upfront to reject malformed policy syntax."""
        expr = expression.strip()
        if not expr:
            raise PolicyEvaluationError("CEL policy expression cannot be empty.")
        try:
            ast = self._env.compile(expr)
            _ = self._env.program(ast)
        except Exception as exc:
            raise PolicyEvaluationError(f"Invalid CEL policy expression: {exc}") from exc

    def _eval_cel(self, expression: str, activation_data: dict[str, Any]) -> bool:
        try:
            ast = self._env.compile(expression)
            prog = self._env.program(ast)
            activation: dict[str, Any] = celpy.json_to_cel(activation_data)  # type: ignore[attr-defined, assignment]
            result = prog.evaluate(activation)
            if isinstance(result, celpy.celtypes.BoolType):
                return bool(result)
            if isinstance(result, bool):
                return result
            # Require strict boolean expressions to avoid ambiguous truthiness bypasses
            raise PolicyEvaluationError(
                f"CEL expression '{expression}' returned non-boolean value ({type(result).__name__})."
            )
        except PolicyEvaluationError:
            raise
        except Exception as exc:
            raise PolicyEvaluationError(
                f"Fail-closed CEL policy evaluation failure: {exc}"
            ) from exc

    async def evaluate(
        self,
        *,
        tenant_id: UUID,
        agent_id: UUID | None,
        action_type: str,
        target_system: str,
        payload: dict[str, Any],
        environment: str,
        context: dict[str, Any],
        rules: list[PolicyRuleSpec],
    ) -> PolicyDecision:
        """Evaluate matching tenant CEL rules with fail-closed precedence (DENY > REQUIRE_APPROVAL > ALLOW)."""
        activation_data: dict[str, Any] = {
            "tenant": {"id": str(tenant_id)},
            "agent": {"id": str(agent_id) if agent_id else "", **dict(context.get("agent") or {})},
            "action": {
                "target_system": target_system,
                "action_type": action_type,
                "type": action_type,
            },
            "payload": dict(payload),
            "environment": environment,
            "context": dict(context),
        }

        matched_denies: list[PolicyRuleSpec] = []
        matched_approvals: list[PolicyRuleSpec] = []
        matched_allows: list[PolicyRuleSpec] = []

        for rule in rules:
            if not _match_pattern(rule.target_system, target_system):
                continue
            if not _match_pattern(rule.action_type, action_type):
                continue
            if self._eval_cel(rule.cel_expression, activation_data):
                if rule.effect == PolicyEffect.DENY:
                    matched_denies.append(rule)
                elif rule.effect == PolicyEffect.REQUIRE_APPROVAL:
                    matched_approvals.append(rule)
                else:
                    matched_allows.append(rule)

        if matched_denies:
            top = max(matched_denies, key=lambda r: r.risk_weight)
            risk = max(
                top.risk_weight,
                compute_composite_risk_score(
                    target_system=target_system,
                    action_type=action_type,
                    environment=environment,
                    payload=payload,
                    base_weight=top.risk_weight,
                ),
            )
            return PolicyDecision(
                allowed=False,
                effect=PolicyEffect.DENY,
                require_approval=False,
                risk_score=risk,
                matched_policy_id=top.policy_id,
                matched_version=top.version_number,
                reason=f"Denied by policy {top.policy_id} v{top.version_number}.",
            )

        if matched_approvals:
            top = max(matched_approvals, key=lambda r: r.risk_weight)
            cfg = top.approval_config or {}
            roles = tuple(str(r) for r in cfg.get("approver_roles", ["admin", "security_lead"]))
            req_approvals = max(1, int(cfg.get("required_approvals", 1)))
            dedup = str(cfg.get("deduplication_scope", "EXACT_INVOCATION"))
            risk = compute_composite_risk_score(
                target_system=target_system,
                action_type=action_type,
                environment=environment,
                payload=payload,
                base_weight=top.risk_weight,
            )
            return PolicyDecision(
                allowed=True,
                effect=PolicyEffect.REQUIRE_APPROVAL,
                require_approval=True,
                risk_score=risk,
                matched_policy_id=top.policy_id,
                matched_version=top.version_number,
                approver_roles=roles,
                required_approvals=req_approvals,
                deduplication_scope=dedup,
                reason=str(
                    cfg.get("reason")
                    or f"Human authorization required under policy {top.policy_id} v{top.version_number}."
                ),
            )

        if matched_allows:
            top = max(matched_allows, key=lambda r: r.risk_weight)
            cfg = top.approval_config or {}
            dedup = str(cfg.get("deduplication_scope", "EXACT_INVOCATION"))
            risk = compute_composite_risk_score(
                target_system=target_system,
                action_type=action_type,
                environment=environment,
                payload=payload,
                base_weight=top.risk_weight,
            )
            return PolicyDecision(
                allowed=True,
                effect=PolicyEffect.ALLOW,
                require_approval=False,
                risk_score=risk,
                matched_policy_id=top.policy_id,
                matched_version=top.version_number,
                deduplication_scope=dedup,
                reason=f"Permitted by policy {top.policy_id} v{top.version_number}.",
            )

        # No explicit rule matched: apply conservative composite risk scoring baseline
        risk = compute_composite_risk_score(
            target_system=target_system,
            action_type=action_type,
            environment=environment,
            payload=payload,
            base_weight=0.15,
        )
        if risk >= 0.70 or any(v in action_type.lower() for v in ("attach_role", "drop_table")):
            return PolicyDecision(
                allowed=True,
                effect=PolicyEffect.REQUIRE_APPROVAL,
                require_approval=True,
                risk_score=risk,
                reason=f"Default baseline requires human approval for elevated risk score ({risk:.2f}).",
            )
        return PolicyDecision(
            allowed=True,
            effect=PolicyEffect.ALLOW,
            require_approval=False,
            risk_score=risk,
            reason=f"Allowed under default baseline (risk score {risk:.2f}).",
        )


class RemoteOpaPolicyEngineAdapter:
    """Enterprise v2 extension adapter delegating evaluation to an external OPA HTTP endpoint."""

    def __init__(self, opa_url: str, timeout_seconds: float = 2.0) -> None:
        self.opa_url = opa_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    async def evaluate(
        self,
        *,
        tenant_id: UUID,
        agent_id: UUID | None,
        action_type: str,
        target_system: str,
        payload: dict[str, Any],
        environment: str,
        context: dict[str, Any],
        rules: list[PolicyRuleSpec],
    ) -> PolicyDecision:
        doc = {
            "input": {
                "tenant_id": str(tenant_id),
                "agent_id": str(agent_id) if agent_id else None,
                "action_type": action_type,
                "target_system": target_system,
                "payload": payload,
                "environment": environment,
                "context": context,
                "rule_count": len(rules),
            }
        }
        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                resp = await client.post(f"{self.opa_url}/v1/data/proofrail/decision", json=doc)
                resp.raise_for_status()
                res = resp.json().get("result") or {}
        except (httpx.HTTPError, ValueError) as exc:
            raise PolicyEvaluationError(f"External OPA policy evaluation failed: {exc}") from exc

        effect_str = str(res.get("effect") or PolicyEffect.DENY.value).upper()
        effect = PolicyEffect(effect_str)
        return PolicyDecision(
            allowed=effect != PolicyEffect.DENY,
            effect=effect,
            require_approval=effect == PolicyEffect.REQUIRE_APPROVAL,
            risk_score=float(res.get("risk_score", 0.5)),
            reason=str(res.get("reason") or "Evaluated by external OPA policy server."),
        )
