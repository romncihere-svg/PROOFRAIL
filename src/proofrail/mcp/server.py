"""PROOFRAIL Native Model Context Protocol (MCP 2.x) Server over Stdio and Streamable HTTP/SSE.

Security & Authorization Invariants (P0-25):
- Every tool AND every resource MUST authenticate via transport headers (`Authorization: Bearer`,
  `X-API-Key`) or bound server session credentials (`PROOFRAIL_MCP_API_KEY`) — never by trusting
  model-supplied arguments or unauthenticated resource URIs (`proofrail://policies/{tenant_id}`).
- Tool schemas intentionally omit raw credential strings so secrets never leak into LLM tool logs.
"""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from typing import Any
from uuid import UUID

from mcp.server.mcpserver import Context, MCPServer
from sqlalchemy import select, text
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from proofrail.approval.service import ApprovalService, auto_authorize_action_from_policy
from proofrail.core.errors import AuthorizationError, ProofrailError, TenantIsolationError
from proofrail.evidence.chain import build_action_receipt_bundle
from proofrail.execution.schemas import ActionCreateRequest
from proofrail.execution.service import ExecutionService
from proofrail.identity.permissions import Permission, check_permission
from proofrail.identity.service import authenticate_agent_api_key
from proofrail.infrastructure.database.models.approval import ApprovalRequest
from proofrail.infrastructure.database.models.execution import Action
from proofrail.infrastructure.database.models.policy import Policy
from proofrail.infrastructure.database.models.recovery import QuarantinedEntity
from proofrail.infrastructure.database.session import (
    get_auth_session_factory,
    get_session_factory,
)
from proofrail.infrastructure.redis.client import get_redis_client
from proofrail.policy.engine import PolicyEffect
from proofrail.policy.service import PolicyService

_mcp_transport_api_key: ContextVar[str | None] = ContextVar("_mcp_transport_api_key", default=None)
_mcp_transport_tenant_header: ContextVar[str | None] = ContextVar(
    "_mcp_transport_tenant_header", default=None
)


def _extract_headers_from_context(
    ctx: Context[Any, Any] | None,
) -> tuple[str | None, str | None]:
    api_key = _mcp_transport_api_key.get()
    tenant_hdr = _mcp_transport_tenant_header.get()
    if ctx is not None:
        try:
            hdrs = ctx.headers
        except ValueError:
            hdrs = None
        if hdrs:
            lowered = {str(k).lower(): str(v) for k, v in hdrs.items()}
            auth = lowered.get("authorization")
            if auth and auth.startswith("Bearer "):
                api_key = auth[7:].strip() or api_key
            elif lowered.get("x-api-key"):
                api_key = lowered["x-api-key"].strip() or api_key
            if lowered.get("x-tenant-id"):
                tenant_hdr = lowered["x-tenant-id"].strip()
    return api_key, tenant_hdr


def build_proofrail_mcp_server(
    name: str = "PROOFRAIL Control Plane",
    *,
    session_api_key: str | None = None,
) -> MCPServer:
    """Construct an authenticated PROOFRAIL MCPServer enforcing tenant & RBAC permissions."""
    mcp = MCPServer(name)

    async def _authenticate_request(
        ctx: Context[Any, Any] | None,
        permission: Permission,
        *,
        requested_tenant_id: UUID | None = None,
        target_environment_id: UUID | None = None,
    ) -> tuple[Any, UUID]:
        hdr_key, hdr_tenant = _extract_headers_from_context(ctx)
        raw_key = hdr_key or session_api_key or os.environ.get("PROOFRAIL_MCP_API_KEY")
        if not raw_key or not raw_key.strip():
            raise AuthorizationError(
                "Unauthenticated MCP request: supply Authorization Bearer / X-API-Key transport header "
                "or bound server PROOFRAIL_MCP_API_KEY session credential."
            )

        auth_factory = get_auth_session_factory()
        redis = get_redis_client()
        async with auth_factory() as auth_db:
            principal = await authenticate_agent_api_key(
                raw_key=raw_key.strip(),
                db_session=auth_db,
                redis_client=redis,
                client_ip="mcp-client",
            )

        effective_tenant: UUID = principal.primary_tenant_id
        if hdr_tenant:
            try:
                hdr_uuid = UUID(hdr_tenant)
            except ValueError as err:
                raise AuthorizationError(f"Malformed X-Tenant-ID header '{hdr_tenant}'.") from err
            if not principal.is_authorized_for_tenant(hdr_uuid):
                raise TenantIsolationError(
                    f"Principal '{principal.principal_id}' is not authorized for tenant '{hdr_uuid}'."
                )
            effective_tenant = hdr_uuid

        if requested_tenant_id is not None:
            if not principal.is_authorized_for_tenant(requested_tenant_id):
                raise TenantIsolationError(
                    f"Cross-tenant MCP resource access denied: principal '{principal.principal_id}' "
                    f"cannot access tenant '{requested_tenant_id}'."
                )
            effective_tenant = requested_tenant_id

        if not check_permission(
            principal,
            permission,
            target_tenant_id=effective_tenant,
            target_environment_id=target_environment_id,
        ):
            raise AuthorizationError(
                f"Principal '{principal.principal_id}' lacks permission '{permission.value}' via MCP gateway."
            )
        return principal, effective_tenant

    @mcp.tool()
    async def propose_action(
        environment_id: str,
        action_type: str,
        target_system: str,
        idempotency_key: str,
        payload: dict[str, Any],
        expected_outcome: dict[str, Any] | None = None,
        risk_score: float = 0.0,
        ctx: Context[Any, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit an agent action proposal through PROOFRAIL CEL policy & HITL approval gates."""
        env_uuid = UUID(environment_id)
        principal, tenant_id = await _authenticate_request(
            ctx,
            Permission.ACTIONS_PROPOSE,
            target_environment_id=env_uuid,
        )

        factory = get_session_factory()
        async with factory() as db:
            await db.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            policy_dec = await PolicyService(db).evaluate_proposal(
                tenant_id=tenant_id,
                agent_id=UUID(principal.principal_id),
                action_type=action_type,
                target_system=target_system,
                payload=payload,
                environment="mcp",
                context={"risk_score": risk_score, "environment_id": environment_id},
            )
            if policy_dec.effect == PolicyEffect.DENY:
                return {
                    "accepted": False,
                    "lifecycle_stage": "DENIED",
                    "reasons": [policy_dec.reason],
                }

            action, is_replay = await ExecutionService(db).submit_action(
                tenant_id=tenant_id,
                request=ActionCreateRequest(
                    action_type=action_type,
                    target_system=target_system,
                    environment_id=env_uuid,
                    idempotency_key=idempotency_key,
                    payload=payload,
                    expected_outcome=expected_outcome or {},
                    risk_score=risk_score,
                ),
                principal=principal,
            )
            approval_id: str | None = None
            lifecycle_stage = action.status
            if not is_replay:
                if policy_dec.effect == PolicyEffect.REQUIRE_APPROVAL:
                    req = await ApprovalService(db).create_approval_request(
                        tenant_id=tenant_id,
                        action=action,
                        required_approvals=policy_dec.required_approvals,
                        approver_roles=list(policy_dec.approver_roles) or None,
                        reason=policy_dec.reason or "MCP action requires HITL",
                    )
                    approval_id = str(req.id)
                    lifecycle_stage = "PENDING_APPROVAL"
                else:
                    await auto_authorize_action_from_policy(
                        db,
                        action=action,
                        actor_id=UUID(principal.principal_id),
                    )
                    lifecycle_stage = action.status

            await db.commit()
            return {
                "accepted": True,
                "action_id": str(action.id),
                "operation_id": str(action.operation_id),
                "status": action.status,
                "lifecycle_stage": lifecycle_stage,
                "approval_request_id": approval_id,
                "is_replay": is_replay,
            }

    @mcp.tool()
    async def get_action_status(
        action_id: str,
        ctx: Context[Any, Any] | None = None,
    ) -> dict[str, Any]:
        """Inspect current action status, approval queue status, or quarantine hold."""
        _principal, tenant_id = await _authenticate_request(ctx, Permission.ACTIONS_READ)
        factory = get_session_factory()
        async with factory() as db:
            await db.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            act = (
                await db.execute(
                    select(Action).where(
                        Action.tenant_id == tenant_id, Action.id == UUID(action_id)
                    )
                )
            ).scalar_one_or_none()
            if act is None:
                return {"found": False, "action_id": action_id}
            app_req = (
                await db.execute(
                    select(ApprovalRequest)
                    .where(
                        ApprovalRequest.tenant_id == tenant_id, ApprovalRequest.action_id == act.id
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
            quar = (
                await db.execute(
                    select(QuarantinedEntity)
                    .where(
                        QuarantinedEntity.tenant_id == tenant_id,
                        QuarantinedEntity.action_id == act.id,
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
            return {
                "found": True,
                "action_id": str(act.id),
                "status": act.status,
                "approval_status": app_req.status if app_req else None,
                "quarantine_status": quar.status if quar else None,
            }

    @mcp.tool()
    async def list_pending_approvals(ctx: Context[Any, Any] | None = None) -> list[dict[str, Any]]:
        """List open HITL approval requests visible to the caller's authenticated tenant."""
        _principal, tenant_id = await _authenticate_request(ctx, Permission.ACTIONS_READ)
        factory = get_session_factory()
        async with factory() as db:
            await db.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            rows = (
                (
                    await db.execute(
                        select(ApprovalRequest).where(
                            ApprovalRequest.tenant_id == tenant_id,
                            ApprovalRequest.status == "PENDING",
                        )
                    )
                )
                .scalars()
                .all()
            )
            return [
                {
                    "approval_request_id": str(r.id),
                    "action_id": str(r.action_id),
                    "required_approvals": r.required_approvals,
                    "expires_at": r.expires_at.isoformat(),
                }
                for r in rows
            ]

    @mcp.tool()
    async def get_evidence_receipt(
        action_id: str,
        ctx: Context[Any, Any] | None = None,
    ) -> dict[str, Any]:
        """Retrieve verifiable tamper-evident receipt bundle for an action (read-only audit)."""
        _principal, tenant_id = await _authenticate_request(ctx, Permission.ACTIONS_READ)
        factory = get_session_factory()
        async with factory() as db:
            await db.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            bundle = await build_action_receipt_bundle(
                db,
                tenant_id=tenant_id,
                action_id=UUID(action_id),
                flush_pending=True,
            )
            await db.commit()
            return bundle.model_dump(mode="json")

    async def _fetch_policies_json(tenant_id: UUID) -> str:
        factory = get_session_factory()
        async with factory() as db:
            await db.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tenant_id)},
            )
            policies = (
                (
                    await db.execute(
                        select(Policy).where(
                            Policy.tenant_id == tenant_id, Policy.is_enabled.is_(True)
                        )
                    )
                )
                .scalars()
                .all()
            )
            return json.dumps(
                [
                    {
                        "id": str(p.id),
                        "tenant_id": str(p.tenant_id),
                        "name": p.name,
                        "target_system": p.target_system,
                        "action_type": p.action_type,
                    }
                    for p in policies
                ]
            )

    @mcp.resource("proofrail://policies/active")
    async def list_active_tenant_policies() -> str:
        """Read-only resource deriving tenant strictly from authenticated transport/session credentials."""
        _principal, tenant_id = await _authenticate_request(None, Permission.ACTIONS_READ)
        return await _fetch_policies_json(tenant_id)

    @mcp.resource("proofrail://policies/{tenant_id}")
    async def list_policies_resource(
        tenant_id: str,
        ctx: Context[Any, Any] | None = None,
    ) -> str:
        """Authenticated tenant-validated resource; never trusts unauthenticated URI tenant_id."""
        try:
            requested_tid = UUID(tenant_id.strip())
        except ValueError as err:
            raise AuthorizationError(
                f"Invalid tenant UUID '{tenant_id}' in MCP resource URI."
            ) from err
        _principal, verified_tid = await _authenticate_request(
            ctx,
            Permission.ACTIONS_READ,
            requested_tenant_id=requested_tid,
        )
        return await _fetch_policies_json(verified_tid)

    return mcp


class _McpHttpAuthMiddleware(BaseHTTPMiddleware):
    """Fail-closed Starlette middleware enforcing API key transport authentication on MCP HTTP endpoints."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        auth_hdr = request.headers.get("authorization", "").strip()
        api_key = request.headers.get("x-api-key", "").strip()
        if not api_key and auth_hdr.startswith("Bearer "):
            api_key = auth_hdr[7:].strip()

        if not api_key:
            return JSONResponse(
                status_code=401,
                content={
                    "error": "UNAUTHENTICATED",
                    "detail": "MCP HTTP endpoint requires Bearer or X-API-Key authentication.",
                },
            )

        tok1 = _mcp_transport_api_key.set(api_key)
        tok2 = _mcp_transport_tenant_header.set(request.headers.get("x-tenant-id"))
        try:
            return await call_next(request)
        except ProofrailError as err:
            return JSONResponse(
                status_code=err.status_code,
                content={"error": err.code, "detail": err.message},
            )
        finally:
            _mcp_transport_api_key.reset(tok1)
            _mcp_transport_tenant_header.reset(tok2)


def create_mcp_http_app(session_api_key: str | None = None) -> Starlette:
    """Create Starlette Streamable-HTTP MCP ASGI app wrapped with fail-closed auth middleware."""
    server = build_proofrail_mcp_server(session_api_key=session_api_key)
    app = server.streamable_http_app()
    app.add_middleware(_McpHttpAuthMiddleware)
    return app


def main() -> None:
    parser = argparse.ArgumentParser(prog="proofrail-mcp")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default="stdio",
    )
    args = parser.parse_args()
    server = build_proofrail_mcp_server()
    server.run(transport=args.transport)


if __name__ == "__main__":
    main()
