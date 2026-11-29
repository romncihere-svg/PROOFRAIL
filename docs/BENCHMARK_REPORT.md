# PROOFRAIL Empirical Benchmark Report & Cloud Runbook (P1-29)

**Measurement Timestamp:** 2026-11-26T21:41:12.040141+00:00  
**Raw Results Artifact:** [benchmarks/results/latest.json](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/benchmarks/results/latest.json)  
**Benchmark Script:** [benchmarks/run_benchmarks.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/benchmarks/run_benchmarks.py)  
**Distributed Load Harness:** [benchmarks/locustfile.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/benchmarks/locustfile.py)

---

## 1. Environment Separation Disclosure

- **Local Workstation Measurements (Executed):** Collected locally on `Windows-10-10.0.19045-SP0` (`Python 3.12.10`, `24` logical CPUs) against local `PostgreSQL 16.6` and local `Redis 5.0.14.1`.
- **Target Cloud Environment (Not Executed Here):** `AWS c6i.xlarge` compute nodes (`4 vCPU`, `8 GiB RAM`) paired with `Amazon Aurora PostgreSQL Serverless v2`, `ElastiCache Redis`, `PgBouncer`, and external `Vault Transit` / `AWS S3` were **not provisioned** in this local workstation environment. Zero cloud performance numbers are extrapolated or invented below.

---

## 2. Empirical Local Workstation Measurements

All numbers below come directly from [benchmarks/results/latest.json](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/benchmarks/results/latest.json):

| Hypothesis ID | Measured Path (Local Workstation) | Samples / Iters | Throughput | Mean | p50 | p95 | p99 |
|---|---|---|---|---:|---:|---:|---:|
| **H-1 (Crypto)** | `jcs_canonicalize` + `blake3_hash` + `blake3_mac` | 500 | `40,204.88 ops/sec` | `0.0249 ms` | `0.0228 ms` | `0.0267 ms` | `0.0346 ms` |
| **H-1 (CEL Policy)** | Sequential in-process `CelPolicyEngine` (10 rules) | 500 | `326.89 ops/sec` | `3.0591 ms` | `2.9974 ms` | `3.2347 ms` | `4.3416 ms` |
| **H-2 (Redis Lock)** | Local `RedisFastLock` (`acquire` + `release`) | 200 | `3,349.27 ops/sec` | `0.2986 ms` | `0.2490 ms` | `0.3433 ms` | `0.4880 ms` |
| **H-2 (Local Ingress)** | Sequential FastAPI `POST /api/v1/actions/propose` -> PG + Redis | 40 | `39.77 req/sec` | `25.1425 ms` | `16.6230 ms` | `21.5164 ms` | `25.6216 ms` |
| **H-3 (Merkle + Sign)** | 500-leaf `MerkleTree` build + Ed25519 sign + verify | 50 | `760.86 batches/sec` | `1.3143 ms` | `1.2684 ms` | `1.4403 ms` | `1.8068 ms` |
| **H-4 (Digest Only)** | Pure 1KB (`1024`-byte) `blake3_hash` single-core | 20,000 | **`602,197.42 ops/sec`** | — (`0.0332s` total) | — | — | — |
| **H-4 (Digest + Merkle)** | 1KB `blake3_hash` + 40 × 500-leaf `MerkleTree` builds | 20,000 | **`258,488.10 ops/sec`** | — (`0.0774s` total) | — | — | — |

### Hypothesis Evaluation Summary (Local Scope Only)

- **H-1 (In-Process CEL Latency `P95 <= 10 ms` / Aggregate `>= 2,000 req/sec`):**
  - Local single-coroutine latency meets the target (`p95 = 3.2347 ms`, `p99 = 4.3416 ms`). Aggregate `>= 2,000 req/sec` concurrency throughput across worker processes requires the multi-vCPU `c6i.xlarge` Locust run.
- **H-2 (Durable Single-Node Ingress `250–400 req/sec` Concurrent HTTP Target):**
  - Local sequential single-request measurement was `39.77 req/sec` (`p50 = 16.6230 ms`). Multi-connection concurrent HTTP throughput against `c6i.xlarge` + Aurora Serverless v2 + `PgBouncer` remains **blocked on AWS provisioning**.
- **H-3 (Multi-Node Horizontal Scaling `1,200–1,800 req/sec` Behind PgBouncer):**
  - Micro-batch tree construction + signature + inclusion-proof verify is verified locally at `1.2684 ms` p50 (`760.86` 500-leaf batches/sec). Horizontal cluster load scaling across API pods remains **blocked on AWS provisioning**.
- **H-4 (`>= 50,000` 1KB BLAKE3 Digests/sec Per Core):**
  - **Measured locally:** `602,197.42` 1KB digests/sec (digest only) and `258,488.10` ops/sec end-to-end (digest + 500-leaf Merkle tree construction), well above the `50,000/sec` per-core baseline.

---

## 3. Reproducible AWS Cloud Benchmark Protocol (Authenticated OIDC + EC2/Aurora Provenance)

To collect empirical cloud numbers on staging hardware without fabricated defaults or circular provenance:

1. **Provision Infrastructure (Terraform / EKS Staging):**
   - API pods (`proofrail-api`) and Egress Proxy pods (`proofrail-egress-proxy`) pinned to an explicit EC2 instance (`ec2_instance_id`) fronted by `target_host` (direct EC2 endpoint or verified healthy ELBv2 `load_balancer_arn`).
   - `Amazon Aurora PostgreSQL 16` Serverless v2 DB cluster (`rds_cluster_id`) fronted by `PgBouncer` (`transaction` pooling mode).
   - `ElastiCache Redis 7.x` for Tier-1 fast locks.
2. **Configure GitHub OIDC, Least-Privilege IAM & Explicit AWS `c6i.*` Target Verification (`P0-47`, `P0-48`):**
   - Trigger [.github/workflows/aws-benchmarks.yml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/.github/workflows/aws-benchmarks.yml) supplying `target_host` (`https://` URL), `aws_region`, explicit `c6i.*` `ec2_instance_id` (`i-...`), `rds_cluster_id`, optional `load_balancer_arn`, `users` (`1..1000`), and `run_time` (`1s..3600s`).
   - All `workflow_dispatch` and GitHub context values are passed solely through step-level `env:` bindings (`TARGET_HOST`, `AWS_REGION`, `EC2_INSTANCE_ID`, `RDS_CLUSTER_ID`, `LOAD_BALANCER_ARN`, `USERS`, `RUN_TIME`, `GH_REPOSITORY`, `GH_EVENT_NAME`, `GH_RUN_ID`) with zero `${{ ... }}` interpolation inside `run:` scripts, and are validated by [aws_benchmark_provenance.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/scripts/aws_benchmark_provenance.py) `validate-inputs` prior to AWS OIDC login (`mask-aws-account-id: true`).
   - Scope `AWS_BENCHMARK_OIDC_ROLE_ARN` read-only strictly to the benchmark verification APIs and target resources (`sts:GetCallerIdentity`, `ec2:DescribeInstances`, `ec2:DescribeImages`, `ssm:DescribeInstanceInformation`, `rds:DescribeDBClusters`, `rds:DescribeDBInstances`, and optional read-only `elasticloadbalancing:DescribeLoadBalancers`/`DescribeTargetGroups`/`DescribeTargetHealth`) with GitHub `sub` trust restriction to the repository/environment.
   - Workflow runs `verify-target` before and after Locust (`STS`, `EC2 describe_instances` enforcing `c6i.*`, `EC2 describe_images` + `SSM describe_instance_information` requiring `PingStatus == "Online"` and `LastPingDateTime` within `SSM_INVENTORY_MAX_AGE_SECONDS = 900s` — falling back to explicit `VERIFIED_AMI_PLATFORM` or `unknown`/`UNVERIFIED` when disconnected/stale/missing/future, never guessing from `x86_64`), `RDS describe_db_clusters`, and DNS/`ELBv2` target health binding), uploads raw evidence (`aws-c6i-benchmark-results`, whose `actions/upload-artifact@v4` ZIP uses flat root members `aws_c6i_run_stats.csv`, `aws_c6i_metadata.json`, `aws_resource_verification.json`), then downloads `downloaded_raw/aws-c6i-benchmark-results.zip` in `publish-detached-provenance` to bind exact member paths + SHA-256 digests and publish `aws-c6i-benchmark-provenance`.
3. **Validate Locally Against Detached Provenance (`verify_external_infra.py`):**
   - Download `aws-c6i-benchmark-provenance` (`aws_c6i_detached_provenance.json` + `.sig`) and run `python scripts/verify_external_infra.py --strict`, which retrieves `aws-c6i-benchmark-results` directly from GitHub, verifies signatures, exact ZIP member names (rejecting missing/duplicate/renamed/unexpected/circular members), all 4 SHA-256 digests, `c6i.*` instance family + CSV labels, separated `target_os` vs `runner_os`, and `Online` SSM inventory freshness (`<= 900s`, future skew `<= 300s`).
