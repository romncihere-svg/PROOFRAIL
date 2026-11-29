"""Temporal Worker Entrypoint (proofrail-worker CLI) with K8s Dependency Readiness Probe."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass

from temporalio.client import Client
from temporalio.worker import Worker

from proofrail.core.config import get_settings
from proofrail.core.logging import get_logger
from proofrail.infrastructure.database.session import check_database_health
from proofrail.infrastructure.redis.client import check_redis_health
from proofrail.orchestration.activities import ActionActivities
from proofrail.orchestration.workflows import ActionExecutionWorkflow, RecoveryWorkflow

logger = get_logger(__name__)


@dataclass
class WorkerRuntimeState:
    temporal_connected: bool = False
    worker_registered: bool = False
    temporal_host: str = ""
    temporal_namespace: str = ""
    task_queue: str = ""
    last_error: str | None = None


async def evaluate_worker_readiness(state: WorkerRuntimeState) -> tuple[bool, dict[str, object]]:
    """Evaluate database, Redis, and active Temporal worker readiness for K8s probe."""
    db_ok, db_err = await check_database_health()
    redis_ok, redis_err = await check_redis_health()
    temporal_ok = state.temporal_connected and state.worker_registered
    ready = db_ok and redis_ok and temporal_ok
    payload: dict[str, object] = {
        "status": "UP" if ready else "DOWN",
        "components": {
            "database": {"status": "UP" if db_ok else "DOWN", "error": db_err},
            "redis": {"status": "UP" if redis_ok else "DOWN", "error": redis_err},
            "temporal": {
                "status": "UP" if temporal_ok else "DOWN",
                "host": state.temporal_host,
                "namespace": state.temporal_namespace,
                "task_queue": state.task_queue,
                "error": state.last_error,
            },
        },
    }
    return ready, payload


async def start_worker_health_server(
    state: WorkerRuntimeState,
    *,
    host: str = "0.0.0.0",
    port: int = 8081,
) -> asyncio.Server:
    """Serve /livez and /readyz HTTP/1.1 probes for Kubernetes proofrail-worker pods."""

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            req_line = raw.decode("utf-8", errors="replace").splitlines()[0]
            path = req_line.split(" ")[1] if len(req_line.split(" ")) >= 2 else "/livez"
            if path.startswith("/readyz"):
                ready, body_obj = await evaluate_worker_readiness(state)
                code, reason = (200, "OK") if ready else (503, "Service Unavailable")
            else:
                code, reason = 200, "OK"
                body_obj = {"status": "UP", "service": "proofrail-worker"}

            body = json.dumps(body_obj).encode("utf-8")
            hdr = (
                f"HTTP/1.1 {code} {reason}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(hdr + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    return await asyncio.start_server(_handle, host=host, port=port)


async def run_worker() -> None:
    settings = get_settings()
    state = WorkerRuntimeState(
        temporal_host=settings.temporal_host,
        temporal_namespace=settings.temporal_namespace,
        task_queue=settings.temporal_task_queue,
    )
    server = await start_worker_health_server(state, port=settings.worker_health_port)
    try:
        logger.info(
            "Connecting Temporal worker to %s (namespace=%s, queue=%s)",
            settings.temporal_host,
            settings.temporal_namespace,
            settings.temporal_task_queue,
        )
        try:
            client = await Client.connect(
                settings.temporal_host,
                namespace=settings.temporal_namespace,
            )
            state.temporal_connected = True
        except Exception as err:
            state.last_error = str(err)
            raise

        activities = ActionActivities()
        worker = Worker(
            client,
            task_queue=settings.temporal_task_queue,
            workflows=[ActionExecutionWorkflow, RecoveryWorkflow],
            activities=[
                activities.evaluate_policy,
                activities.dispatch_via_proxy,
                activities.verify_target_outcome,
                activities.execute_recovery,
            ],
        )
        state.worker_registered = True
        await worker.run()
    finally:
        state.worker_registered = False
        server.close()
        await server.wait_closed()


def main() -> None:
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
