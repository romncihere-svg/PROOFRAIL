# PROOFRAIL — Deployment Architecture & Infrastructure Topology

## 1. Production Deployment Topology Diagram

```mermaid
flowchart TD
    subgraph Internet ["Public Network & Clients"]
        Clients["AI Agents / SDKs / MCP Clients"]
        Operators["Security Operators (Web Browser)"]
    end

    subgraph Edge ["Cloud Edge & Ingress Layer"]
        Cloudflare["Cloud WAF / DDoS Protection / Edge TLS"]
        ALB["Cloud Application Load Balancer\n(AWS ALB / GCP HTTPS LB)"]
    end

    subgraph K8sCluster ["Kubernetes Production Cluster (EKS / GKE)"]
        subgraph IngressNamespace ["Namespace: proofrail-system"]
            IngressCtrl["Traefik / NGINX Ingress Controller"]
        end

        subgraph AppNamespace ["Namespace: proofrail-workloads"]
            WebPods["FastAPI Web Pods (Stateless)\n(HPA: 3 - 20 Replicas)\n[Ingress, Auth, CEL Policy, Tier-1 Lock]"]
            MCPPods["MCP Server Pods (Stateless)\n(HPA: 2 - 10 Replicas)\n[stdio / SSE Proxy with Safe Suspension]"]
            TemporalWorkers["Temporal Worker Pods (Stateless)\n(HPA: 4 - 30 Replicas)\n[Execution, Verification, Recovery]"]
            BatchCommitter["Evidence Micro-Batch Committer Pod\n(Single Leader / Distributed Lock)\n[100ms Event Chaining]"]
            DashboardPods["Operator UI Pods\n(Nginx Serving React SPA)"]
        end

        subgraph EgressNamespace ["Namespace: proofrail-egress"]
            EgressProxyPods["Controlled Egress Proxy Pods (proofrail-egress-proxy)\n(HPA: 3 - 15 Replicas)\n[mTLS Auth, Ticket & Fence Check, Dynamic Creds, Fail-Closed]"]
        end

        subgraph TemporalNamespace ["Namespace: temporal-cluster"]
            TemporalFrontend["Temporal Frontend Services"]
            TemporalHistory["Temporal History Engine"]
            TemporalMatching["Temporal Matching Engine"]
        end

        subgraph ObservabilityNamespace ["Namespace: monitoring"]
            OTelCollector["OpenTelemetry Collector Pods"]
            PrometheusInstance["Prometheus Server"]
            GrafanaInstance["Grafana Dashboard Server"]
        end
    end

    subgraph ManagedData ["Managed Persistence Layer (Cloud VPC)"]
        PgBouncer["PgBouncer Connection Pooler\n(Transaction Pooling Mode)"]
        PostgresPrimary[("Amazon Aurora PostgreSQL 16+ Primary\n(Fencing Counter Table & ACID State)")]
        PostgresReplica[("Amazon Aurora PostgreSQL Read Replica\n(Auto-Failover Standby)")]
        RedisCluster[("Amazon ElastiCache Redis 7.2+\n(Fast-Lock with Lease Heartbeats)")]
        S3WORM[("Amazon S3 Object Lock (Compliance Mode)\nSigned Merkle Roots & Ephemeral Vault")]
        CloudKMS["Vault Transit / CloudHSM / GCP KMS\n(Ed25519 Signing Engine)"]
    end

    %% Edge traffic
    Clients --> Cloudflare
    Operators --> Cloudflare
    Cloudflare --> ALB
    ALB --> IngressCtrl

    %% Internal routing
    IngressCtrl -->|/api/v1/*| WebPods
    IngressCtrl -->|/mcp/*| MCPPods
    IngressCtrl -->|/dashboard/*| DashboardPods

    %% Gateway to persistence & temporal
    WebPods <-->|Tier-1 Lock & Lease| RedisCluster
    WebPods -->|Start Workflow| TemporalFrontend
    WebPods --> PgBouncer
    PgBouncer --> PostgresPrimary

    %% Temporal internal
    TemporalFrontend <--> TemporalMatching
    TemporalFrontend <--> TemporalHistory
    TemporalHistory --> PgBouncer

    %% Worker Execution & Egress Enforcement
    TemporalMatching <-->|Poll Task Queues| TemporalWorkers
    TemporalWorkers <-->|UPDATE fencing_coordination RETURNING current_token| PgBouncer
    TemporalWorkers <-->|Conditional SQL Update| PgBouncer
    TemporalWorkers -.->|Read Verification Probes| PostgresReplica
    TemporalWorkers -->|mTLS + Dispatch Ticket| EgressProxyPods
    EgressProxyPods <-->|Fast-Fence & Slot Lease| RedisCluster
    EgressProxyPods -->|Write-Ahead Egress Journal| PgBouncer
    EgressProxyPods <-->|Dynamic Target Creds| CloudKMS
    EgressProxyPods -->|Outbound Mutation HTTPS| Cloudflare
    
    %% Micro-batch committer
    BatchCommitter --> PgBouncer
    BatchCommitter -->|Hourly Signed Merkle Roots| S3WORM
    BatchCommitter <-->|Ed25519 Signatures| CloudKMS

    %% Telemetry pipeline
    WebPods -.->|Spans & Metrics| OTelCollector
    TemporalWorkers -.->|Spans & Metrics| OTelCollector
    OTelCollector --> PrometheusInstance
    PrometheusInstance --> GrafanaInstance
```

---

## 2. Infrastructure Environments & Hardening

### 2.1 Local Development Environment (`docker-compose.yml`)
- Single command `docker compose up -d` boots:
  1. `proofrail-api`: FastAPI app running under `uvicorn` (`port 8000`).
  2. `proofrail-worker`: Temporal Python worker process listening on execution and verification queues.
  3. `postgres`: PostgreSQL 16 container pre-seeded with Alembic migrations, fencing coordination counter, and RLS policies (`port 5432`).
  4. `redis`: Redis 7.2 Alpine container (`port 6379`).
  5. `temporal`: Temporal Server standalone development container (`port 7233`).
  6. `temporal-ui`: Temporal Web Management Console (`port 8088`).
  7. `jaeger`: Jaeger all-in-one OTel tracing backend (`port 16686`).
  8. `proofrail-mock-target`: Configurable fault-injection mock server (`port 9000`).

### 2.2 Production Persistence & Replication Guarantees
- **Authoritative Production Fencing Token Generation:**
  - Production fencing tokens are drawn exclusively from transactionally updated row `execution.fencing_coordination` (`counter_name = 'global_action_fencing'`). PostgreSQL sequences are removed from production fencing.
  - Primary database must enforce synchronous replication:
    ```ini
    synchronous_commit = remote_apply
    synchronous_standby_names = 'FIRST 1 (standby1, standby2)'
    ```
  - Standby promotion eligibility requires zero WAL replication lag (`pg_wal_lsn_diff(pg_current_wal_lsn(), pg_last_wal_replay_lsn()) == 0`).
  - **Forced Failover, Split-Brain Prevention & Safe Traffic Restoration Runbook:**
    In an emergency un-synchronized forced failover, PROOFRAIL enforces a 5-gate recovery runbook:
    1. *Gate 1 (Hard Primary Isolation):* The old primary host is immediately isolated using STONITH / hypervisor power cutoff (AWS EC2 `StopInstances` / Patroni watchdog). PgBouncer immediately terminates all client connections to the old primary (`KILL CLIENTS`). If responsive, the old primary is forced into read-only mode (`ALTER SYSTEM SET default_transaction_read_only = on; SELECT pg_reload_conf();`), and network security groups sever port 5432 ingress to prevent split-brain writes.
    2. *Gate 2 (Worker Quiescence & Egress Revocation):*
       - **Measurable Worker Isolation Criteria:** All worker pods receive SIGTERM; Kubernetes API confirms worker `ready_replicas == 0` (`pgrep -c proofrail-worker == 0`) within 5.0 seconds (escalating to SIGKILL); Temporal Server confirms `pollers: []` on task queues `proofrail-action-execution` and `proofrail-reconciliation`; Redis command deletes all `lease:action:*` keys with verified zero remaining keys.
       - **Measurable Egress Revocation Criteria:** Vault immediately revokes all dynamic worker credentials (`vault lease revoke -prefix proofrail/creds/downstream-targets/`); Egress gateway applies `EgressDropAll` network policy (canary TCP probe confirms 100% packet drop); downstream OAuth tokens revoked via API within $\le 2.0$ seconds.
       *Critical Boundary:* Advancing the internal database fencing counter **does NOT protect non-cooperating external APIs** (e.g., payment gateways ignoring version tokens). Protection of non-cooperating targets relies strictly on worker isolation, egress credential cutoff, and out-of-band reconciliation.
    3. *Gate 3 (Counter Re-Seeding & Standby Quorum):* On the newly promoted primary, the fencing counter baseline is advanced by a safety margin:
       ```sql
       UPDATE execution.fencing_coordination
       SET current_token = current_token + 1000000,
           last_reseeded_at = clock_timestamp(),
           updated_at = clock_timestamp()
       WHERE counter_name = 'global_action_fencing'
       RETURNING current_token;
       ```
       Synchronous standby replication (`synchronous_commit = remote_apply`, `synchronous_standby_names = 'FIRST 1 (standby1, standby2)'`) is established and verified.
    4. *Gate 4 (In-Flight Action Reconciliation Sweep):* Before traffic resumes, an automated sweep queries all actions in `EXECUTING`, `MUTATION_APPLIED`, and `INDETERMINATE`. Phase 2 out-of-band verification probes are dispatched to external targets to reconcile ground-truth state before replaying or resuming. Unresolvable actions transition to `MANUAL_INTERVENTION_REQUIRED`.
    5. *Gate 5 (Safe Traffic Restoration):* Health checks return green, worker polling loops are resumed, and the API Gateway un-freezes ingress (`X-Proofrail-State: OPERATIONAL`).
- **PgBouncer Connection Pooling:** Deployed in transaction pooling mode to allow thousands of concurrent worker threads without exhausting PostgreSQL connection limits.
- **Amazon S3 Storage Architecture & Invariants:**
  - **Stream A WORM Ledger (Object Lock Compliance Mode):** Merkle root manifests are exported hourly to an S3 bucket configured in Compliance Mode, providing true mathematical non-repudiation against compromised database administrators.
  - **Stream C Ephemeral Raw Captures (Storage & Lifecycle Rules):** S3 bucket for ephemeral raw captures MUST NOT have Compliance Mode Object Lock that blocks 14-day deletion. If versioning is enabled, deletion workers must issue `DeleteObject` with explicit `VersionId` or configure S3 Lifecycle rule `NoncurrentVersionExpiration = 14 days` to eliminate historical versions.
- **Isolated Per-Record Crypto-Shredding (Two-Stage Erasure):** Ephemeral network captures in S3 are encrypted under dedicated, named keys in HashiCorp Vault Transit (`transit/keys/rec-{tenant_id}-{action_id}`) provisioned with `{"deletion_allowed": true}`. Key material is **never stored in PostgreSQL**, eliminating key leakage across MVCC dead tuples, WAL archives, streaming replicas, and database backups. On GDPR Article 17 erasure, the key is deleted via `DELETE /v1/transit/keys/...`. Active systems guarantee immediate erasure (Vault Transit GET returns 404, decrypt returns 404/400). Disaster recovery backups (Vault Raft snapshots) expire after the 14-day rolling backup retention window, after which all historical copies are purged. Verified via `GET /api/v1/evidence/{id}/shred-status` returning two-stage erasure receipts.

### 2.3 Controlled Egress Gateway Deployment (`proofrail-egress-proxy`)
- **Universal Routing Policy & Network Isolation (NetworkPolicy):**
  - **Every outbound external mutation across all target classes (Class 1, Class 2, and Class 3) must route through `proofrail-egress-proxy`.**
  - Temporal worker pods in namespace `proofrail-workloads` are strictly prohibited from opening direct outbound TCP sockets to public or external IP addresses (`CIDR 0.0.0.0/0:443 DENY`).
  - Worker pods can communicate only with internal cluster endpoints: `kube-dns`, `pgbouncer`, `redis`, `temporal-frontend`, and `proofrail-egress-proxy` (`port 8443`).
  - Only `proofrail-egress-proxy` pods in namespace `proofrail-egress` have egress firewall rules permitting outbound HTTPS connections to external APIs.
- **Durable Dispatch Gate Coordination, Heartbeat Leases & Positive Proxy Isolation:**
  - Deployed as a horizontally autoscaled service (HPA: min 3, max 15 replicas) with PodDisruptionBudget `minAvailable: 2`.
  - Proxy instances coordinate dispatch authorization strictly through the PostgreSQL durable gate `execution.action_dispatch_gates` with 10-second heartbeat leases (`heartbeat_expires_at`). Redis fast-fence keys provide low-latency caching, but PostgreSQL is the sole authoritative correctness arbiter.
  - **Distinction Between Process Health, Lease Expiration, and Positive Isolation:**
    - *Heartbeat Lease Expiration:* Merely indicates a proxy missed its lease deadline (e.g. process pause, GC freeze, or network partition). **Never treated as proof that a proxy process is dead.**
    - *Positive Execution-Environment Fencing:* Before any gate in `TRANSMISSION_AUTHORIZED` or `TRANSMITTED_AMBIGUOUS` can be released, the old proxy execution environment must be positively fenced from the network.
    - *Positive Fencing Mechanisms & Actual CNI Enforcement Point:*
      1. *Verifiable Pod Termination:* Immediate termination with `gracePeriodSeconds=0` and verification of container cgroup teardown via Kubelet/container runtime (`kill -0 <pid>` returns `ESRCH`).
      2. *Multi-Point Network Egress Quarantine & Conntrack Invalidation:*
         - In Kubernetes deployments using Cilium eBPF CNI, network isolation is enforced directly at the eBPF socket/tc egress layer (`cilium endpoint config <cep_id> DropAll=true`) and host `FORWARD` chain (`iptables -I FORWARD -m physdev --physdev-in lxc+ -s <proxy_pod_ip> -j DROP`), not merely pod `OUTPUT`.
         - *Stable Execution Identity (Immune to IP Reuse):* Quarantine is bound to the immutable **Pod UID (`metadata.uid`)**, container cgroup path, and Cilium Endpoint ID (CEP ID). Reallocation of the ephemeral IP by IPAM does not bypass endpoint quarantine.
         - *Connection Termination & Conntrack Flushed:* Outbound TCP sockets are actively severed via TCP RST (`ss -K dst <target_ip> dport <target_port> src <proxy_pod_ip>`), host conntrack entries flushed (`conntrack -D -s <proxy_pod_ip>`), and eBPF conntrack mappings deleted.
         - *Drop Verification:* Boundary packet drops are verified by polling Cilium drop monitors (`cilium monitor --type drop --endpoint <cep_id>`) or asserting byte/packet counter increment on the iptables `FORWARD` drop rule.
         - *Identity & Credential Containment:* Bound ServiceAccount token projections are revoked, SPIFFE/SPIRE workload SVIDs revoked, and HashiCorp Vault Kubernetes auth role denies token issuance for the old Pod UID.
      3. *Dynamic Credential Revocation (Containment, Not Isolation):*
         - Credential revocation in Vault Transit / OAuth IdP blocks *new authentication attempts*, but does **NOT** guarantee immediate rejection on *existing authenticated keep-alive/HTTP2 TCP connections* or *requests already accepted by target*.
         - Credential revocation is strictly an **additional defense-in-depth layer of containment**, NEVER a substitute for verifiable process termination or physical network quarantine.
      4. *Node STONITH for Unreachable Hosts:* If a proxy host is partitioned and pod termination cannot be confirmed, Node STONITH (IPMI power off / EC2 stop) is executed.
      5. *Quarantine Invariant:* If positive isolation cannot be proven, the gate remains permanently locked in `TRANSMITTED_AMBIGUOUS`, the action escalates to `MANUAL_INTERVENTION_REQUIRED`, and subsequent mutations are blocked.
  - **Reconciliation Safety Rule:** Reconciliation must **NEVER** release a gate solely because the target currently appears unmutated. A target may be unchanged simply because the paused proxy has not yet flushed its socket buffer. Gate release requires positive proxy isolation AND target state reconciliation.
  - **The Mandatory Gate-Release Evidence Bundle:**
    1. *Condition 1 (Positive Isolation Evidence):* Verified Hard Termination (PID absent, cgroup removed, Kubelet Terminated) OR Verified Live Network Isolation (eBPF DropAll, host FORWARD drop for Pod UID & CEP ID, conntrack flushed, TCP RST injected, boundary drop counter > 0) OR Hardware Node STONITH receipt. (If isolation cannot be proven, gate remains permanently quarantined in `TRANSMITTED_AMBIGUOUS`.)
    2. *Condition 2 (Credential Containment Evidence - Mandatory Defense-in-Depth):* Dynamic Vault credential lease or OAuth session associated with `:journal_id` revoked. (Explicit boundary: retained strictly as containment to block new auth attempts; never a substitute for process/network isolation as existing keep-alive connections or accepted requests cannot be revoked via API keys.)
    3. *Condition 3 (Target Ground-Truth Reconciliation Evidence):* Phase 2 out-of-band probe confirms target state is completely unmutated.
    4. *Condition 4 (Transactional Authorization & Audit Evidence):* Reconciler executes `TX_RELEASE_GATE(status='IDLE')` under `FOR UPDATE` lock or operator issues signed `OPERATOR_RECONCILE_MANUAL` audit receipt.
- **Dynamic Credential Injection & Egress Journaling:**
  - Downstream target credentials (API keys, OAuth client secrets) are held exclusively in HashiCorp Vault. Workers never see or handle raw target credentials.
  - The proxy queries Vault to inject ephemeral credentials immediately before socket transmission.
  - Every outbound mutation is tracked across the 7 discrete transmission states in `execution.egress_journal` with SHA-256 wire digests and fencing tokens.
- **Fail-Closed Policy:**
  - If the egress proxy cluster fails, network partitions, or crashes, outbound dispatches fail closed (`EgressProxyUnavailableError`). Zero un-fenced or un-audited requests can leak to external services.

### 2.4 Internal Authorization Secret Management & Dynamic Key Rotation (Remediations 11 & 12)
- **Zero Secrets in Source Control:** Database migrations and code repositories contain zero default, fallback, or hardcoded HMAC authorization secrets. Runtime defaults in `Settings` default to empty strings, and `production` / `staging` fail closed if unset.
- **Dynamic Provisioning CLI (`scripts/provision_auth_secret.py`):**
  - Standalone administrative utility using the migration database role:
    - `python scripts/provision_auth_secret.py generate`: Generates a cryptographically random, 256-bit hexadecimal secret.
    - `INTERNAL_AUTH_SECRET="$SECRET" python scripts/provision_auth_secret.py provision --key-id <id>`: Provisions a new active key into `identity.internal_auth_secrets` out-of-band (avoids leaking secrets in process arguments).
    - `INTERNAL_AUTH_SECRET="$NEW_SECRET" python scripts/provision_auth_secret.py rotate --new-key-id <id> [--retire-old-key-id <old_id> | --retire-all-other-keys]`: Rotates the active key with optional atomic retirement of older keys.
    - `python scripts/provision_auth_secret.py list-keys`: Lists active and retired authorization key identifiers and timestamps without exposing secret material.
- **In-Cluster Secret Injection & Standard Environment Variables:**
  - The application runtime receives the active `INTERNAL_AUTH_KEY_ID` and `INTERNAL_AUTH_SECRET` via Kubernetes Secrets or HashiCorp Vault Agent sidecar environment injection (with `PROOFRAIL_INTERNAL_AUTH_SECRET` supported as backward-compatible fallback).
  - In staging and production environments, startup configuration validation (`validate_production_configuration`) strictly rejects any known development secrets, empty values, or keys under 32 bytes (256 bits).
- **Safe Out-of-Band Deployment & Provisioning Sequence:**
  ```bash
  # Step 1: Generate high-entropy secret out-of-band:
  SECRET=$(python scripts/provision_auth_secret.py generate)

  # Step 2: Provision active secret in database out-of-band (via env var to avoid command-line / ps snooping):
  INTERNAL_AUTH_SECRET="$SECRET" python scripts/provision_auth_secret.py provision --key-id "prod_2026_11"

  # Step 3: Verify provisioned key state in database:
  python scripts/provision_auth_secret.py list-keys

  # Step 4: Inject into production secret store (Vault / AWS Secrets Manager / K8s Secret):
  # kubectl create secret generic proofrail-auth-secret \
  #   --from-literal=INTERNAL_AUTH_KEY_ID="prod_2026_11" \
  #   --from-literal=INTERNAL_AUTH_SECRET="$SECRET"

  # Step 5: Deploy application pods (rolling deployment)
  ```
- **Zero-Downtime Multi-Key Rotation Architecture:**
  1. *Overlap Window:* Operator generates new secret and provisions it under a new key ID (`prod_2026_12`) without retiring the existing key.
  2. *Application Rollout:* The application deployment is updated with `INTERNAL_AUTH_KEY_ID="prod_2026_12"` and the new secret. During the rolling restart, older pods issue tokens under `prod_2026_11` and newer pods issue tokens under `prod_2026_12`. Both are validated successfully by the database.
  3. *Atomic Key Retirement:* Once all pods have migrated, operator runs `INTERNAL_AUTH_SECRET="$NEW_SECRET" python scripts/provision_auth_secret.py rotate --new-key-id "prod_2026_12" --retire-all-other-keys` to deactivate previous keys atomically.

### 2.5 Explicit Environment Enforcement & Cryptographic Secret Provisioning (Remediations 14 & 15)
- **Mandatory Environment Specification:**
  - `ENVIRONMENT` is strictly mandatory across all deployments (`development`, `testing`, `staging`, `production`).
  - No implicit default is provided; initializing `Settings` without an explicit environment fails closed immediately with `ValidationError`.
  - Staging and production configurations cannot silently fall back to development settings or inherit insecure default passwords.
- **Out-of-Band Production JWT Signing Secret Generation:**
  - Production `SECRET_KEY` must never be hardcoded, checked into version control, or auto-generated at application startup (which would cause token verification failures across rolling pod restarts).
  - Operators generate cryptographic secrets out-of-band using an approved CSPRNG:
    ```bash
    python -c "import secrets; print(secrets.token_urlsafe(32))"
    ```
- **Enterprise Secret Manager Injection:**
  - Production and staging secrets (`SECRET_KEY`, `INTERNAL_AUTH_SECRET`, `REDIS_PASSWORD`, `DATABASE_PASSWORD`) must be stored in an enterprise secret manager:
    - **HashiCorp Vault:** Injected via Vault Agent sidecar or CSI Secret Store driver as environment variables.
    - **AWS Secrets Manager / SSM Parameter Store:** Injected into ECS tasks or EKS Kubernetes Secrets via External Secrets Operator (ESO).
    - **Google Cloud Secret Manager:** Injected via Workload Identity and Secret Manager CSI driver.
- **Heuristic Structural Smoke-Tests vs. Cryptographic Randomness:**
  - Startup validation enforces heuristic structural checks on `SECRET_KEY`:
    - Minimum length $\ge 32$ characters (256 bits).
    - Minimum distinct character count $\ge 12$.
    - Minimum Shannon entropy $\ge 3.5$ bits/char and total entropy $\ge 128.0$ bits.
  - *Architectural Distinction:* Shannon entropy and character diversity checks are heuristic structural filters to detect trivial, repeated, or low-diversity strings (e.g. `'a' * 36` or `'1234567890' * 3`). They do NOT mathematically prove cryptographic randomness or high computational unpredictability. Actual cryptographic entropy is derived strictly from the CSPRNG source (`secrets.token_urlsafe(32)`) and secure out-of-band secret management.

---

## 3. Performance Benchmark Requirements & Contention Hypotheses

PROOFRAIL retains the global transactional counter row (`global_action_fencing`) for monotonic token generation. All throughput and latency targets are **unverified empirical hypotheses** requiring reproducible benchmark validation:

### 3.1 Counter-Row Contention & Lock Wait Benchmarks
1. **Global Counter Row Contention:**
   - Execute synthetic Locust benchmark blasting `UPDATE execution.fencing_coordination SET current_token = current_token + 1 WHERE counter_name = 'global_action_fencing' RETURNING current_token` across 50, 100, 250, and 500 concurrent database connections.
   - Measure P50, P95, and P99 lock acquisition wait time (`pg_stat_activity` wait event `Lock:tuple`).
   - Hypothesis: On AWS `c6i.xlarge` with provisioned IOPS, single-row counter updates will sustain up to 1,500 acquisitions/second before lock contention exceeds 15ms P95.
2. **Authoritative Action Fence Lock Wait Time:**
   - Measure lock acquisition latency for `SELECT current_token FROM execution.fencing_coordination WHERE counter_name = 'action:' || :action_id FOR SHARE` under competing worker registration (`FOR UPDATE`).
   - Confirm Worker A holding `FOR SHARE` forces Worker B's `FOR UPDATE` to wait, and Worker B committing `FOR UPDATE` immediately forces Worker A to see updated token upon unblocking.
3. **End-to-End Ingress Throughput Hypotheses:**
   - Single-node ingress (FastAPI + Redis fast-lock + PostgreSQL pre-dispatch TX 1 & TX 2 + Temporal dispatch): hypothesized 250–400 req/sec per 4 vCPU node (P95 $\le 35\text{ms}$).
   - Multi-node cluster (5 web nodes + Aurora Serverless v2): hypothesized 1,200–1,800 req/sec. All figures marked strictly as hypotheses to be proven in M3 load testing.
