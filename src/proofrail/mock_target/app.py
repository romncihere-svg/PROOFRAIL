"""PROOFRAIL Configurable Chaos & Multi-Class Mock Target FastAPI Service."""

from __future__ import annotations

import asyncio
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException, Response, status
from pydantic import BaseModel, Field

from proofrail.mock_target.state import FaultConfig, MockTargetState


class Class2WriteRequest(BaseModel):
    resource_id: str = Field(..., min_length=1, max_length=128)
    operation_id: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class Class3TransferRequest(BaseModel):
    transfer_id: str | None = None
    account_id: str = Field(..., min_length=1, max_length=128)
    amount: float = Field(..., gt=0)
    currency: str = Field(default="USD", min_length=3, max_length=8)


class CompensateRequest(BaseModel):
    action_id: str
    operation_id: str | None = None
    compensation_payload: dict[str, Any] = Field(default_factory=dict)


class FaultUpdateRequest(BaseModel):
    phantom_success: bool | None = None
    socket_drop_after_commit: bool | None = None
    latency_spike_ms: int | None = Field(default=None, ge=0, le=60000)
    delayed_consistency_reads: int | None = Field(default=None, ge=0, le=20)
    rate_limit_storm: bool | None = None
    verification_timeout: bool | None = None
    partial_failure: bool | None = None


def create_mock_target_app(state: MockTargetState | None = None) -> FastAPI:
    """Create a FastAPI mock target service supporting Class 1/2/3 ops, probes, and fault toggles."""
    target_state = state or MockTargetState()
    app = FastAPI(title="PROOFRAIL Mock External Target", version="1.0.0")
    app.state.target_state = target_state

    async def _maybe_inject_pre_faults(endpoint: str, is_probe: bool = False) -> None:
        if target_state.faults.latency_spike_ms > 0:
            await asyncio.sleep(target_state.faults.latency_spike_ms / 1000.0)
        if target_state.faults.verification_timeout and is_probe:
            await asyncio.sleep(2.0)
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail="Injected verification timeout",
            )
        if target_state.faults.rate_limit_storm and not is_probe:
            target_state.record_call(endpoint, "FAULT", outcome="429_RATE_LIMITED")
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                headers={"Retry-After": "1"},
                detail="Injected rate limit storm",
            )

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "healthy", "service": "proofrail-mock-target"}

    @app.get("/admin/faults")
    async def get_faults() -> dict[str, Any]:
        return {
            "phantom_success": target_state.faults.phantom_success,
            "socket_drop_after_commit": target_state.faults.socket_drop_after_commit,
            "latency_spike_ms": target_state.faults.latency_spike_ms,
            "delayed_consistency_reads": target_state.faults.delayed_consistency_reads,
            "rate_limit_storm": target_state.faults.rate_limit_storm,
            "verification_timeout": target_state.faults.verification_timeout,
            "partial_failure": target_state.faults.partial_failure,
        }

    @app.post("/admin/faults")
    async def set_faults(body: FaultUpdateRequest) -> dict[str, Any]:
        for field_name, val in body.model_dump(exclude_none=True).items():
            setattr(target_state.faults, field_name, val)
        return await get_faults()

    @app.delete("/admin/faults")
    async def clear_faults() -> dict[str, Any]:
        target_state.faults = FaultConfig()
        return await get_faults()

    @app.get("/admin/state")
    async def inspect_state() -> dict[str, Any]:
        return {
            "resources": target_state.resources,
            "idempotency_keys": list(target_state.idempotency_ledger.keys()),
            "call_count": len(target_state.call_log),
            "call_log": target_state.call_log,
        }

    @app.delete("/admin/state")
    async def reset_state() -> dict[str, str]:
        target_state.reset()
        return {"status": "reset"}

    # Class 1: Idempotent Read-Only
    @app.get("/class1/resources/{resource_id}")
    async def read_class1_resource(resource_id: str) -> dict[str, Any]:
        await _maybe_inject_pre_faults(f"/class1/resources/{resource_id}", is_probe=True)
        record = target_state.resources.get(resource_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Resource not found")
        count = target_state.read_counters.get(resource_id, 0) + 1
        target_state.read_counters[resource_id] = count
        if count <= target_state.faults.delayed_consistency_reads:
            return {"resource_id": resource_id, "status": "PENDING_PROPAGATION", "committed": False}
        target_state.record_call(f"/class1/resources/{resource_id}", "GET", outcome="FOUND")
        return record

    # Class 2: Idempotent Write (requires X-Operation-ID / Idempotency-Key deduplication)
    @app.post("/class2/records")
    async def write_class2_record(
        body: Class2WriteRequest,
        x_operation_id: str | None = Header(default=None, alias="X-Operation-ID"),
    ) -> Any:
        await _maybe_inject_pre_faults("/class2/records")
        op_key = x_operation_id or body.operation_id or str(uuid4())
        async with target_state._lock:
            if op_key in target_state.idempotency_ledger:
                existing = target_state.idempotency_ledger[op_key]
                target_state.record_call("/class2/records", "POST", {"op": op_key}, "DEDUP_REPLAY")
                return {**existing, "deduplicated": True}

            if target_state.faults.phantom_success:
                target_state.record_call(
                    "/class2/records", "POST", {"resource_id": body.resource_id}, "PHANTOM_200"
                )
                return {
                    "resource_id": body.resource_id,
                    "operation_id": op_key,
                    "status": "APPLIED",
                    "committed": True,
                    "phantom": True,
                }

            record = {
                "resource_id": body.resource_id,
                "operation_id": op_key,
                "status": "PARTIAL" if target_state.faults.partial_failure else "APPLIED",
                "committed": not target_state.faults.partial_failure,
                "data": body.data,
            }
            target_state.resources[body.resource_id] = record
            target_state.idempotency_ledger[op_key] = record
            target_state.record_call("/class2/records", "POST", record, "COMMITTED")

            if target_state.faults.socket_drop_after_commit:
                return Response(
                    content='{"error":"connection reset after side effect"',
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    media_type="application/json",
                )
            return record

    @app.post("/class2/compensate")
    async def compensate_class2(body: CompensateRequest) -> dict[str, Any]:
        resource_id = str(body.compensation_payload.get("resource_id") or body.action_id)
        if resource_id in target_state.resources:
            target_state.resources[resource_id]["status"] = "ROLLED_BACK"
            target_state.resources[resource_id]["committed"] = False
        target_state.record_call("/class2/compensate", "POST", body.model_dump(), "COMPENSATED")
        return {"compensated": True, "resource_id": resource_id}

    # Class 3: Non-Idempotent State-Mutating Execution (strictly single-shot!)
    @app.post("/class3/transfers")
    async def execute_class3_transfer(
        body: Class3TransferRequest,
        x_operation_id: str | None = Header(default=None, alias="X-Operation-ID"),
    ) -> Any:
        await _maybe_inject_pre_faults("/class3/transfers")
        transfer_id = body.transfer_id or x_operation_id or str(uuid4())
        async with target_state._lock:
            if target_state.faults.phantom_success:
                target_state.record_call(
                    "/class3/transfers", "POST", body.model_dump(), "PHANTOM_SUCCESS"
                )
                return {
                    "transfer_id": transfer_id,
                    "account_id": body.account_id,
                    "amount": body.amount,
                    "currency": body.currency,
                    "status": "SETTLED",
                    "committed": True,
                }

            # Intentionally create a non-idempotent counter side effect per physical HTTP arrival
            existing = target_state.resources.get(body.account_id) or {
                "balance_delta": 0.0,
                "tx_count": 0,
            }
            new_record = {
                "resource_id": transfer_id,
                "account_id": body.account_id,
                "amount": body.amount,
                "currency": body.currency,
                "balance_delta": float(existing["balance_delta"]) + body.amount,
                "tx_count": int(existing["tx_count"]) + 1,
                "status": "PARTIAL" if target_state.faults.partial_failure else "SETTLED",
                "committed": not target_state.faults.partial_failure,
            }
            target_state.resources[body.account_id] = new_record
            target_state.resources[transfer_id] = new_record
            target_state.record_call("/class3/transfers", "POST", new_record, "CLASS3_EXECUTED")

            if target_state.faults.socket_drop_after_commit:
                return Response(
                    content="gateway timeout after financial commit",
                    status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                )
            return new_record

    # Generic out-of-band ground-truth state probe endpoint
    @app.get("/state/{resource_id}")
    async def probe_ground_truth(resource_id: str) -> dict[str, Any]:
        await _maybe_inject_pre_faults(f"/state/{resource_id}", is_probe=True)
        record = target_state.resources.get(resource_id)
        if record is None:
            return {
                "resource_id": resource_id,
                "exists": False,
                "committed": False,
                "status": "ABSENT",
            }
        count = target_state.read_counters.get(resource_id, 0) + 1
        target_state.read_counters[resource_id] = count
        if count <= target_state.faults.delayed_consistency_reads:
            return {
                "resource_id": resource_id,
                "exists": True,
                "committed": False,
                "status": "REPLICATING",
            }
        return {"exists": True, **record}

    return app
