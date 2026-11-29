"""PROOFRAIL FastAPI Central API Router Aggregator."""

from fastapi import APIRouter

from proofrail.api.routes import (
    actions,
    approval,
    auth,
    evidence,
    execution,
    health,
    identity,
    policy,
    recovery,
)
from proofrail.egress.proxy import router as egress_router
from proofrail.observability.metrics import router as metrics_router

root_router = APIRouter()
root_router.include_router(health.router)
root_router.include_router(metrics_router)
root_router.include_router(egress_router)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health.router, prefix="/system")
api_v1_router.include_router(actions.system_control_router)
api_v1_router.include_router(auth.router)
api_v1_router.include_router(identity.router)
api_v1_router.include_router(execution.router)
api_v1_router.include_router(actions.router)
api_v1_router.include_router(policy.router)
api_v1_router.include_router(approval.router)
api_v1_router.include_router(recovery.quarantine_router)
api_v1_router.include_router(recovery.recovery_router)
api_v1_router.include_router(evidence.router)
