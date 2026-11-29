"""In-memory state store and deterministic fault-injection engine for proofrail-mock-target."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any


@dataclass
class FaultConfig:
    """Mutable chaos injection configuration for external target simulation."""

    phantom_success: bool = False
    socket_drop_after_commit: bool = False
    latency_spike_ms: int = 0
    delayed_consistency_reads: int = 0
    rate_limit_storm: bool = False
    verification_timeout: bool = False
    partial_failure: bool = False


@dataclass
class MockTargetState:
    """Thread-safe / async-safe target state ledger supporting Class 1/2/3 endpoints and verification probes."""

    faults: FaultConfig = field(default_factory=FaultConfig)
    resources: dict[str, dict[str, Any]] = field(default_factory=dict)
    idempotency_ledger: dict[str, dict[str, Any]] = field(default_factory=dict)
    read_counters: dict[str, int] = field(default_factory=dict)
    call_log: list[dict[str, Any]] = field(default_factory=list)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def reset(self) -> None:
        self.faults = FaultConfig()
        self.resources.clear()
        self.idempotency_ledger.clear()
        self.read_counters.clear()
        self.call_log.clear()

    def record_call(
        self,
        endpoint: str,
        method: str,
        payload: dict[str, Any] | None = None,
        outcome: str = "OK",
    ) -> None:
        self.call_log.append(
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "endpoint": endpoint,
                "method": method,
                "payload": payload or {},
                "outcome": outcome,
            }
        )
