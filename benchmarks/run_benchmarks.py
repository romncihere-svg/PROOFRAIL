"""Reproducible PROOFRAIL Hypothesis Evaluation & Benchmark Runner (H-1..H-4)."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import statistics
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from proofrail.core.config import get_settings
from proofrail.evidence.merkle import MerkleTree, ProofElement, verify_merkle_proof
from proofrail.evidence.signers import LocalEd25519EvidenceSigner
from proofrail.idempotency.jcs import blake3_hash, blake3_mac, jcs_canonicalize
from proofrail.idempotency.lock import RedisFastLock
from proofrail.identity.crypto import generate_agent_api_key
from proofrail.infrastructure.database.models.identity import (
    Agent,
    ApiKey,
    Environment,
    Organization,
    Tenant,
)
from proofrail.infrastructure.database.session import close_database_engine
from proofrail.infrastructure.redis.client import close_redis_client, get_redis_client
from proofrail.main import create_app
from proofrail.policy.engine import CelPolicyEngine, PolicyEffect, PolicyRuleSpec


def _percentiles(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    n = len(ordered)
    if n == 0:
        return {
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "mean_ms": 0.0,
            "throughput_ops_sec": 0.0,
        }
    total_sec = sum(ordered) / 1000.0
    return {
        "p50_ms": round(ordered[int(0.50 * (n - 1))], 4),
        "p95_ms": round(ordered[int(0.95 * (n - 1))], 4),
        "p99_ms": round(ordered[int(0.99 * (n - 1))], 4),
        "mean_ms": round(statistics.mean(ordered), 4),
        "throughput_ops_sec": round(n / max(total_sec, 1e-9), 2),
    }


async def _measure_h2_durable_ingress(sample_count: int = 40) -> dict[str, Any]:
    """Measure complete local durable ingress (FastAPI -> Redis lock -> PG WAL + Action + Outbox)."""
    os.environ["ENVIRONMENT"] = "testing"
    os.environ["DATABASE_NAME"] = "proofrail_test"
    get_settings.cache_clear()
    settings = get_settings()
    mig_url = settings.migration_database_url.replace(
        "postgresql+psycopg://", "postgresql+asyncpg://"
    )

    org_id = uuid4()
    tid = uuid4()
    env_id = uuid4()
    agent_id = uuid4()
    raw_key, key_prefix, key_hash = generate_agent_api_key(is_production=False)
    scopes = ["actions:propose", "actions:read"]

    mig_engine = create_async_engine(mig_url, echo=False)
    mig_factory = async_sessionmaker(bind=mig_engine, expire_on_commit=False)
    try:
        async with mig_factory() as sess:
            sess.add(
                Organization(
                    id=org_id,
                    name=f"BenchOrg-{org_id.hex[:8]}",
                    slug=f"bench-org-{org_id.hex[:8]}",
                    billing_tier="enterprise",
                )
            )
            await sess.commit()
            await sess.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tid)},
            )
            sess.add(
                Tenant(
                    id=tid,
                    organization_id=org_id,
                    name=f"BenchTenant-{tid.hex[:8]}",
                    slug=f"bench-tenant-{tid.hex[:8]}",
                    status="active",
                )
            )
            sess.add(
                Environment(
                    id=env_id,
                    tenant_id=tid,
                    name="bench-env",
                    slug=f"bench-env-{env_id.hex[:8]}",
                    is_production=False,
                )
            )
            sess.add(
                Agent(
                    id=agent_id,
                    tenant_id=tid,
                    environment_id=env_id,
                    name="bench-worker",
                    framework="custom",
                    identity_urn=f"urn:proofrail:bench:{agent_id}",
                    permissions=scopes,
                    is_active=True,
                )
            )
            sess.add(
                ApiKey(
                    id=uuid4(),
                    tenant_id=tid,
                    agent_id=agent_id,
                    environment_id=env_id,
                    key_prefix=key_prefix,
                    key_hash=key_hash,
                    name="bench-key",
                    scopes=scopes,
                    is_active=True,
                )
            )
            await sess.commit()

        app = create_app()
        durations_ms: list[float] = []
        transport = httpx.ASGITransport(app=app)
        t_start = time.perf_counter()
        async with httpx.AsyncClient(transport=transport, base_url="http://bench.local") as client:
            for idx in range(sample_count):
                t0 = time.perf_counter()
                res = await client.post(
                    "/api/v1/actions/propose",
                    json={
                        "environment_id": str(env_id),
                        "action_type": "bench.ping",
                        "target_system": "bench_target",
                        "idempotency_key": f"bench-{tid.hex[:8]}-{idx}",
                        "payload": {"amount": 25},
                        "risk_score": 0.1,
                    },
                    headers={"X-API-Key": raw_key, "X-Tenant-ID": str(tid)},
                )
                assert res.status_code == 202, (
                    f"Expected 202 from durable ingress, got {res.status_code}: {res.text}"
                )
                durations_ms.append((time.perf_counter() - t0) * 1000.0)
        wall_sec = time.perf_counter() - t_start
        metrics = _percentiles(durations_ms)
        metrics["wall_throughput_req_sec"] = round(sample_count / max(wall_sec, 1e-9), 2)
        metrics["samples"] = sample_count
        return metrics
    finally:
        async with mig_factory() as cleanup:
            await cleanup.execute(
                text("SELECT set_config('app.current_tenant_id', :tid, true)"),
                {"tid": str(tid)},
            )
            await cleanup.execute(
                text("DELETE FROM evidence.evidence_records WHERE tenant_id = :tid"), {"tid": tid}
            )
            await cleanup.execute(
                text("DELETE FROM evidence.pending_events WHERE tenant_id = :tid"), {"tid": tid}
            )
            await cleanup.execute(
                text("DELETE FROM execution.dispatch_outbox WHERE tenant_id = :tid"), {"tid": tid}
            )
            await cleanup.execute(
                text("DELETE FROM execution.authorization_evidence WHERE tenant_id = :tid"),
                {"tid": tid},
            )
            await cleanup.execute(
                text("DELETE FROM execution.actions WHERE tenant_id = :tid"), {"tid": tid}
            )
            await cleanup.execute(
                text("DELETE FROM identity.api_keys WHERE tenant_id = :tid"), {"tid": tid}
            )
            await cleanup.execute(
                text("DELETE FROM identity.agents WHERE tenant_id = :tid"), {"tid": tid}
            )
            await cleanup.execute(
                text("DELETE FROM identity.environments WHERE tenant_id = :tid"), {"tid": tid}
            )
            await cleanup.execute(
                text("DELETE FROM identity.tenants WHERE id = :tid"), {"tid": tid}
            )
            await cleanup.execute(
                text("DELETE FROM identity.organizations WHERE id = :oid"), {"oid": org_id}
            )
            await cleanup.commit()
        await mig_engine.dispose()
        await close_database_engine()


def _measure_h4_blake3_1kb_throughput(payload_count: int = 20_000) -> dict[str, Any]:
    """H-4: Measure pure BLAKE3 digest & Merkle tree throughput on 1KB (1024-byte) payloads per core."""
    payloads = [f"{i:08d}".encode("ascii") + b"X" * (1024 - 8) for i in range(payload_count)]

    # 1. Pure 1KB BLAKE3 digest throughput
    t0 = time.perf_counter()
    digests = [blake3_hash(p) for p in payloads]
    digest_elapsed = time.perf_counter() - t0

    # 2. Pure BLAKE3 Merkle tree hashing over 1KB-derived leaf digests (batches of 500)
    t1 = time.perf_counter()
    tree_roots = 0
    for offset in range(0, payload_count, 500):
        _ = MerkleTree(digests[offset : offset + 500])
        tree_roots += 1
    tree_elapsed = time.perf_counter() - t1
    combined_elapsed = digest_elapsed + tree_elapsed

    digest_rate = payload_count / max(digest_elapsed, 1e-9)
    combined_rate = payload_count / max(combined_elapsed, 1e-9)

    return {
        "payload_bytes": 1024,
        "payload_count": payload_count,
        "digest_only_sec": round(digest_elapsed, 4),
        "digest_only_ops_sec": round(digest_rate, 2),
        "merkle_tree_build_sec": round(tree_elapsed, 4),
        "merkle_trees_built": tree_roots,
        "end_to_end_1kb_digests_and_tree_sec": round(combined_elapsed, 4),
        "end_to_end_ops_sec": round(combined_rate, 2),
        "target_ops_sec_per_core": 50000,
        "target_met_locally": digest_rate >= 50000 and combined_rate >= 50000,
    }


async def run_all_benchmarks(iterations: int = 500) -> dict[str, Any]:
    os.environ["ENVIRONMENT"] = "testing"

    # H-1: Canonicalization (JCS + BLAKE3) & In-Process CEL Policy Overhead
    sample_payload = {
        "transfer": {"amount": 2500, "currency": "USD", "account": "acct_01HXYZ"},
        "metadata": {"tags": ["settlement", "batch"], "priority": 1},
    }
    jcs_times: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        canon = jcs_canonicalize(sample_payload)
        _ = blake3_hash(canon)
        _ = blake3_mac(b"k" * 32, canon)
        jcs_times.append((time.perf_counter() - t0) * 1000.0)

    engine = CelPolicyEngine()
    rules = [
        PolicyRuleSpec(
            policy_id=uuid4(),
            version_number=i,
            target_system="stripe",
            action_type="payments.*",
            cel_expression=f"payload.transfer.amount >= {i * 100}",
            effect=PolicyEffect.REQUIRE_APPROVAL,
        )
        for i in range(1, 11)
    ]
    cel_times: list[float] = []
    tid = uuid4()
    for _ in range(iterations):
        t0 = time.perf_counter()
        await engine.evaluate(
            tenant_id=tid,
            agent_id=None,
            action_type="payments.transfer",
            target_system="stripe",
            payload=sample_payload,
            environment="production",
            context={},
            rules=rules,
        )
        cel_times.append((time.perf_counter() - t0) * 1000.0)

    # H-2: Tier-1 Redis Lua Lock Roundtrip + Full Local Durable Ingress (FastAPI+Redis+PG)
    redis = get_redis_client()
    lock = RedisFastLock(redis, default_ttl_ms=5000)
    redis_times: list[float] = []
    for idx in range(min(200, iterations)):
        t0 = time.perf_counter()
        lease = await lock.acquire(tenant_id=tid, key_scope=f"bench-{idx}")
        if lease is not None:
            await lock.release(lease)
        redis_times.append((time.perf_counter() - t0) * 1000.0)
    await close_redis_client()

    h2_durable = await _measure_h2_durable_ingress(sample_count=40)

    # H-3: Micro-batch Merkle Tree Construction (500 leaves) + Ed25519 Anchor Sign + Proof Verify
    signer = LocalEd25519EvidenceSigner(seed_material="bench-seed")
    hashes = [blake3_hash(f"leaf-{i}") for i in range(500)]
    merkle_times: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter()
        tree = MerkleTree(hashes)
        sig = signer.sign_digest(tree.root)
        elems = [ProofElement(e.sibling_hash, e.position) for e in tree.proof_for_index(42)]
        ok = verify_merkle_proof(hashes[42], elems, tree.root)
        assert ok and signer.verify_digest(tree.root, sig)
        merkle_times.append((time.perf_counter() - t0) * 1000.0)

    # H-4: Pure 1KB BLAKE3 digest & Merkle tree throughput per core
    h4_blake3 = _measure_h4_blake3_1kb_throughput(payload_count=20_000)

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "host_profile": {
            "os": platform.platform(),
            "python_version": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "environment": "local-workstation",
        },
        "environment_note": (
            "Measured locally on Windows workstation against local PostgreSQL 16.6 and Redis. "
            "AWS c6i.xlarge / Aurora Serverless v2 multi-node hardware targets are NOT provisioned here "
            "and must be executed on staging cluster using docs/BENCHMARK_REPORT.md protocol."
        ),
        "iterations": iterations,
        "hypotheses": {
            "H1_jcs_blake3_crypto": _percentiles(jcs_times),
            "H1_cel_10_rules_eval": _percentiles(cel_times),
            "H2_redis_lua_lock_roundtrip": _percentiles(redis_times),
            "H2_local_durable_ingress_tx": h2_durable,
            "H3_merkle_500_leaves_sign_verify": _percentiles(merkle_times),
            "H4_blake3_1kb_per_core": h4_blake3,
        },
    }


def main() -> None:
    report = asyncio.run(run_all_benchmarks())
    out_dir = Path("benchmarks/results")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "latest.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
