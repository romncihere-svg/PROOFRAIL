"""Locust Load-Testing Script for PROOFRAIL Action Propose & Verification Paths."""

from __future__ import annotations

import os
from uuid import uuid4

from locust import HttpUser, between, task


class ProofrailLoadUser(HttpUser):
    wait_time = between(0.05, 0.2)

    def on_start(self) -> None:
        self.api_key = os.environ.get("PROOFRAIL_BENCH_API_KEY", "")
        self.tenant_id = os.environ.get("PROOFRAIL_BENCH_TENANT_ID", "")
        self.env_id = os.environ.get("PROOFRAIL_BENCH_ENV_ID", "")
        self.headers = {
            "X-API-Key": self.api_key,
            "X-Tenant-ID": self.tenant_id,
        }

    @task(3)
    def propose_low_risk_action(self) -> None:
        if not self.api_key or not self.env_id:
            return
        self.client.post(
            "/api/v1/actions/propose",
            json={
                "environment_id": self.env_id,
                "action_type": "mock.ping",
                "target_system": "mock_target",
                "idempotency_key": f"locust-{uuid4()}",
                "payload": {"amount": 10},
                "risk_score": 0.1,
            },
            headers=self.headers,
        )

    @task(1)
    def health_check(self) -> None:
        self.client.get("/healthz")
