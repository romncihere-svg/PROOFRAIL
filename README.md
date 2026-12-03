# PROOFRAIL — Deterministic Execution & Cryptographic Evidence Platform

PROOFRAIL provides deterministic execution, cryptographic evidence chains, authoritative fencing coordination, and tamper-proof audit trails for autonomous AI agents interacting with enterprise systems.

---

## Approved Technology Stack

- **Runtime:** Python 3.12
- **Web Framework:** FastAPI (ASGI)
- **Database Engine:** PostgreSQL 16+
- **ORM & Data Layer:** SQLAlchemy 2.x (Async Engine via `asyncpg`, Sync Engine via `psycopg[binary]`)
- **Database Migrations:** Alembic (Multi-Schema Support)
- **Coordination & Caching:** Redis 7.2+ (`redis.asyncio`)
- **Authentication & Cryptography:** Argon2id (`argon2-cffi` RFC 9106), PyJWT (`pyjwt>=2.9.0`), Cryptography (`cryptography>=43.0.0`)
- **Containerization:** Docker & Docker Compose
- **Quality & Validation:** Pytest (with `pytest-asyncio`), Ruff (Linting & Formatting), Mypy (Strict Type Checking)
- **Data Validation:** Pydantic v2 & `pydantic-settings`

---

## Repository Structure

```
PROOFRAIL/
├── pyproject.toml              # Build configuration, dependencies, and tool settings
├── alembic.ini                 # Database migration configuration
├── docker-compose.yml          # Local development PostgreSQL 16 & Redis 7.2 services
├── .env.example                # Canonical environment variable template
├── .gitignore                  # Production Git ignore rules
├── README.md                   # Repository guide and execution instructions
├── docker/
│   └── postgres/
│       └── init-db.sql         # Fresh PostgreSQL container schema & extension initialization
├── migrations/
│   ├── env.py                  # Multi-schema Alembic migration environment
│   ├── script.py.mako          # Migration script template
│   └── versions/
│       └── 0001_initial_schema.py # Initial multi-schema DDL migration
├── src/
│   └── proofrail/
│       ├── __init__.py
│       ├── py.typed            # PEP 561 inline type annotation marker
│       ├── main.py             # Application entrypoint & FastAPI factory
│       ├── core/
│       │   ├── config.py       # Pydantic v2 application settings
│       │   ├── context.py      # Async task contextvars (Correlation & Tenant IDs)
│       │   ├── logging.py      # JSON and console structured loggers
│       │   └── errors.py       # Domain error hierarchy & RFC 7807 Problem Details
│       ├── api/
│       │   ├── router.py       # Root and versioned (/api/v1) route aggregation
│       │   ├── dependencies.py # Route dependencies (db, auth, tenant isolation, permissions)
│       │   ├── middleware.py   # Request correlation & tenant context middleware
│       │   └── routes/
│       │       ├── health.py   # Kubernetes /healthz, /livez, /readyz & /version endpoints
│       │       ├── auth.py     # Human authentication (/register, /login, /logout, /me)
│       │       └── identity.py # Agent provisioning, API key issuance/rotation, memberships
│       ├── identity/
│       │   ├── crypto.py       # Argon2id hashing, API key entropy & constant-time compare, JWT
│       │   ├── permissions.py  # Centralized RBAC, agent privilege segregation, deny-by-default
│       │   ├── schemas.py      # Pydantic v2 schemas for auth and identity endpoints
│       │   └── service.py      # Agent API key auth, human credential auth, lockout & rotation
│       └── infrastructure/
│           ├── database/
│           │   ├── base.py     # Declarative Base & common mixins
│           │   ├── session.py  # Async engine, sessionmaker & RLS tenant context
│           │   └── models/     # Declarative SQLAlchemy models by schema:
│           │       ├── identity.py     # Organizations, Tenants, Environments, Agents, Users, ApiKeys
│           │       ├── policy.py       # Policies, PolicyVersions
│           │       ├── execution.py    # FencingCoordination, Actions, ActionAttempts, ActionDispatchGates, EgressJournal
│           │       ├── approval.py     # ApprovalRequests, ApprovalVotes
│           │       ├── verification.py # VerificationProbes
│           │       ├── recovery.py     # ReconciliationJobs, QuarantinedEntities
│           │       └── evidence.py     # PendingEvents, EvidenceRecords, MerkleAnchors, EphemeralVaultKeys
│           └── redis/
│               └── client.py   # Async Redis connection pool and health checks
└── tests/
    ├── conftest.py             # Test fixtures and async client configuration
    ├── unit/
    │   ├── test_config.py      # Settings and URL resolution tests
    │   ├── test_context.py     # Context variable propagation tests
    │   ├── test_errors.py      # Problem Details and domain error tests
    │   ├── test_logging.py     # JSON and console logging tests
    │   └── test_models.py      # SQLAlchemy model schema and table mappings
    ├── integration/
    │   ├── test_health_api.py  # Health probes and readiness tests
    │   ├── test_redis_client.py# Redis pool and ping health check tests
    │   ├── test_tenant_isolation.py # Tenant header and context isolation tests
    │   ├── test_migrations_offline.py # Programmatic Alembic PostgreSQL DDL validation
    │   ├── test_rls_inventory.py # Machine-checkable 22-table RLS inventory test
    │   ├── test_real_postgres.py # Real PostgreSQL 16 unprivileged role & RLS tests
    │   └── test_real_redis.py  # Real Redis async command & health probe tests
    └── e2e/
        ├── test_app_lifecycle.py # FastAPI startup and graceful shutdown tests
        └── test_real_lifespan.py # Real end-to-end lifespan against PostgreSQL & Redis
```

---

## Windows Setup and Execution Instructions

All commands are executed from the repository root using Windows PowerShell.

### 1. Prerequisites

Ensure Python 3.12 is installed and accessible:
```powershell
python --version
# Expected: Python 3.12.x
```

### 2. Create and Activate Virtual Environment

```powershell
# Create virtual environment
python -m venv .venv

# Activate virtual environment
.\.venv\Scripts\Activate.ps1
```

*(If script execution is disabled in PowerShell, enable it for the process: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`)*

### 3. Install Dependencies in Editable Mode

```powershell
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### 4. Configure Environment Variables

```powershell
Copy-Item .env.example .env
```

Review `.env` to configure your runtime settings:
- **Mandatory Environment Setting:** `ENVIRONMENT` is strictly required (`development`, `testing`, `staging`, `production`). No implicit default is provided; the application fails closed if omitted.
- **Development vs. Production Secrets:**
  - For local `development` and `testing`, safe fallback secrets are applied automatically if `SECRET_KEY` and `INTERNAL_AUTH_SECRET` are left blank.
  - For `staging` and `production`, you MUST generate cryptographic secrets out-of-band using an approved CSPRNG:
    ```powershell
    python -c "import secrets; print(secrets.token_urlsafe(32))"
    ```
    and inject them via environment variables (`SECRET_KEY`, `INTERNAL_AUTH_SECRET`, `INTERNAL_AUTH_KEY_ID`). Production strictly fails closed if secrets are missing or weak.

### 5. Start Infrastructure

#### Option A: Docker Compose (Standard Workflow)

Start the PostgreSQL 16 and Redis 7.2 containers:
```powershell
docker compose up -d
```

Verify container health:
```powershell
docker compose ps
```

#### Option B: Standalone Windows Binaries (Non-Docker Workflow)

If Docker is unavailable on Windows, PROOFRAIL can run against portable PostgreSQL 16+ and Redis binaries:

1. **Initialize and Start PostgreSQL Cluster:**
```powershell
# Initialize with SCRAM password authentication (never use trust authentication)
# Create this file outside the repository and restrict its ACL to your Windows account.
& "C:\path\to\pgsql\bin\initdb.exe" -D "C:\path\to\pgdata" -U postgres --auth=scram-sha-256 --pwfile="C:\path\to\postgres-password.txt" -E UTF8

# Start PostgreSQL server as a background service
& "C:\path\to\pgsql\bin\pg_ctl.exe" -D "C:\path\to\pgdata" -l "C:\path\to\pgdata\postgres.log" start
```

2. **Bootstrap Database Roles and Schemas:**
```powershell
# Create proofrail database
& "C:\path\to\pgsql\bin\psql.exe" -W -U postgres -d postgres -c "CREATE DATABASE proofrail;"

# Execute role separation and schema bootstrap script
& "C:\path\to\pgsql\bin\psql.exe" -W -U postgres -d proofrail -f "docker/postgres/init-db.sql"
```

3. **Start Redis:**
```powershell
& "C:\path\to\redis\redis-server.exe" --port 6379
```

### 6. Run Database Migrations

#### Online Execution (Against Running PostgreSQL):
```powershell
alembic upgrade head
```

#### Offline SQL Generation (Deterministic Verification Without Running DB):
```powershell
alembic upgrade head --sql
```

### 7. Run Automated Tests

Execute the full test suite with coverage and short traceback:
```powershell
pytest
```

Run specific test categories:
```powershell
# Unit tests
pytest tests/unit

# Integration tests
pytest tests/integration

# End-to-end tests
pytest tests/e2e
```

### 8. Run Linting and Type Checking

```powershell
# Ruff Linting Check
ruff check src tests

# Ruff Auto-Formatting Check
ruff format --check src tests

# Mypy Strict Type Checking
mypy src tests
```

### 9. Launch the Application Server

Start the development server with live-reloading on port 8000:
```powershell
uvicorn proofrail.main:app --reload --host 0.0.0.0 --port 8000
```

### 10. Verify Health Endpoints

Once the server is running, probe the endpoints using PowerShell:

```powershell
# Liveness probe (Kubernetes /healthz)
Invoke-RestMethod -Uri "http://localhost:8000/healthz"
# Output: @{status=UP}

# Readiness probe (Kubernetes /readyz)
Invoke-RestMethod -Uri "http://localhost:8000/readyz"
# Output: @{status=UP; components=@{database=@{status=UP}; redis=@{status=UP}}}

# Version and metadata
Invoke-RestMethod -Uri "http://localhost:8000/version"
# Output: @{version=0.1.0; environment=development; service=proofrail-core}
```

Interactive OpenAPI documentation is available in development mode at:
- Swagger UI: `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`

---

## Multi-Tenant Isolation Architecture & Role Separation

PROOFRAIL enforces multi-tenant isolation at both application and database layers:

### 1. Database Role Separation (PostgreSQL 16+)
- **Administrator (`proofrail_admin`):** Used strictly for container and database bootstrap.
- **Migration Role (`proofrail_migrator`):** Schema owner. Owns all 7 multi-tenant schemas (`identity`, `policy`, `execution`, `approval`, `verification`, `recovery`, `evidence`) and all tables. Does NOT have `SUPERUSER` or `BYPASSRLS`.
- **Application Runtime (`proofrail_app`):** Unprivileged role used exclusively by the FastAPI application and background workers. Has DML-only privileges (`SELECT`, `INSERT`, `UPDATE`, `DELETE`). Does NOT own tables, cannot execute DDL, and CANNOT bypass Row-Level Security (`NOBYPASSRLS`).

### 2. Tenant Context & Authentication Boundary
- **Context Variables:** Each incoming request is processed by `RequestContextMiddleware`. Tenant context is derived from a verified `AuthenticatedPrincipal`; caller-supplied `X-Tenant-ID` values are checked against that principal's authorized tenant memberships and rejected when unauthorized.
- **Production Authentication:** Agent API keys and human JWT sessions are validated by the Milestone 1 authentication pipeline. Unauthenticated production/staging requests fail closed, and caller-supplied `X-Authenticated-Principal` headers are rejected in those environments.
- **Database Boundary:** The authentication pipeline binds the verified tenant ID to `app.current_tenant_id` transaction-locally before business database operations. Identity provisioning and administrative state changes additionally use restricted stored procedures and signed authorization assertions (see `SECURITY_MODEL.md`).

### 3. Row-Level Security (RLS) Coverage
All 20 tenant-scoped tables are protected by `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`, with both `USING` and `WITH CHECK` clauses:
- **Direct Tenant Tables (15):** Filtered directly by `tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID`.
- **Indirect Child Tables (5):** Tables without a native `tenant_id` column (`policy_versions`, `action_attempts`, `approval_votes`, `verification_probes`, `reconciliation_jobs`) are protected via parent `EXISTS` subqueries asserting the parent entity's `tenant_id` matches the current session tenant.

### 4. PostgreSQL Custom GUC Limitation & Security Boundaries
- **Caller-Settable GUC:** `app.current_tenant_id` is a PostgreSQL custom session parameter set by the application caller via `SELECT set_config('app.current_tenant_id', :tenant_id, true)`.
- **Defense Against Accidental Query Omissions:** Current RLS policies provide robust defense-in-depth against application bugs, accidental omission of tenant filters in SQL/ORM queries, and multi-tenant data leaks during regular operations.
- **Residual Limitation (Compromised Application Process):** The tenant GUC is transaction-local, but PostgreSQL permits the authenticated `proofrail_app` role to set this custom parameter. RLS therefore protects against accidental missing tenant predicates and ordinary application bugs, but it is not an independent security boundary against arbitrary SQL executed with a compromised runtime database credential.
- **Additional Identity Protections:** Milestone 1 adds credential-derived tenant context, restricted pre-authentication procedures, least-privilege identity table access, and signed authorization assertions for privileged identity mutations. These controls do not make the general runtime GUC unforgeable. A separately isolated authentication/database gateway is not currently part of the deployed architecture and must not be represented as implemented.

---

## Milestone Scope & Operational Boundaries

### Milestone 0 (Engineering Foundation) — APPROVED
- **Delivered:** Foundational repository structure, 3-tier PostgreSQL database role separation (`proofrail_admin`, `proofrail_migrator`, `proofrail_app`), configuration management with strict production safeguards, structured logging, RFC 7807 error handling, FastAPI application and health probes, PostgreSQL SQLAlchemy 2.x models (all 22 tables), Alembic migrations across all 7 schemas, tenant context foundation with fail-closed production enforcement, complete 20-table RLS policies with exhaustive catalog audit, real PostgreSQL 16 integration tests, real Redis integration tests, and 51 automated foundation tests.

### Milestone 1 (Identity, Authentication & Authorization) — APPROVED & CLOSED
- **Delivered:** Machine-to-machine Agent API key authentication (256-bit entropy, O(1) prefix lookup, constant-time `hmac.compare_digest` verification, SHA-256 storage, single-view issuance, rotation, revocation, and Redis rate limiting), Human operator authentication (RFC 9106 Argon2id password hashing, signed JWT access tokens, Redis session blacklist logout, and 5-strike brute-force lockout), Centralized authorization (deny-by-default role engine, environment scoping, and cryptographic prohibition of agents acquiring human-only administrative permissions), Authenticated tenant context strictly derived from validated principal credentials with fail-closed production enforcement, PostgreSQL RLS pre-auth security policy boundary, and 169 total tests passing.

### Milestone 2 (Transactional Execution Control) — IMPLEMENTED & VALIDATED
- **Delivered:**
  - Durable PostgreSQL state machine (`PROPOSED`, `AUTHORIZED`, `QUEUED`, `DISPATCHING`, `DISPATCHED`, `AWAITING_VERIFICATION`, `SUCCEEDED`, `FAILED`, `UNKNOWN`, `CANCELLED`, `EXPIRED`) enforced at the database level via trigger `trg_enforce_action_state_transitions`.
  - Durable PostgreSQL-backed idempotency scoped to tenant with canonical request fingerprinting (SHA-256) and deterministic conflict detection (HTTP 409 Conflict) on payload mismatch.
  - Worker execution leases and monotonic fencing tokens via `execution.fencing_coordination` (`execution.next_fencing_token`), fail-closed stale worker rejection, and heartbeat lease renewal.
  - Transactional dispatch intent and outbox pattern (`execution.dispatch_outbox`) protected by Row-Level Security (`tenant_isolation_dispatch_outbox`).
  - Retry safety and ambiguous outcome quarantine: external network drops/timeouts isolated in `UNKNOWN` state with `AMBIGUOUS` outbox status and `DISPATCH_OUTCOME_AMBIGUOUS` audit events in `evidence.pending_events`, prohibiting automated retries without explicit verification.
  - Central fail-closed dispatch authorization gate (`/api/v1/executions/{id}/dispatch/gate`) verifying tenant isolation, action expiration, active worker lease, and fencing token validity.
  - Comprehensive test suite: 204 passing automated tests (169 M0/M1 baseline tests preserved + 35 new M2 unit, concurrency, and real PostgreSQL integration tests).
  - Explicit architectural disclaimer: No system can guarantee exactly-once external execution over unreliable networks; PROOFRAIL guarantees exactly-once dispatch intent and at-most-once attempt coordination.

- **Historical M2 Scope Boundary:** At the M2 validation point, full egress proxy forward-tunneling (`proofrail-egress-proxy`), Temporal workflow orchestration, distributed 3-tier recovery, and cryptographic evidence signing were explicitly outside the M2 claims. Subsequent M3 code and CI cover portions of these capabilities; their production operation still depends on the external services and acceptance gates documented in `deploy/k8s/production/README.md` and `docs/PRODUCTION_READINESS.md`.


## Production deployment and readiness

The production Kubernetes overlay, deployment workflow, and operator acceptance gates are documented in [`docs/PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md) and [`deploy/k8s/production/README.md`](deploy/k8s/production/README.md). A successful CI run is not production readiness: keep `production_ready=false` until external infrastructure, strict verification, restore/failover drills, security review, and canary acceptance have passed for the exact release.

## Verified release bundles

Successful pushes to `main` run the release-bundle job only after the backend, dashboard, Linux network-isolation, and dual-stack Kubernetes/Cilium checks pass. The GitHub Actions artifact `proofrail-verified-release-bundles` contains the source and final ZIPs, SHA-256 checksums, and a machine-readable readiness report (30-day retention).

The bundle job verifies that the source and final archives are byte-identical, includes `.env.example`, and excludes common secrets, caches, and build directories. A successful CI run and clean archive do **not** mean production infrastructure is provisioned or production readiness is achieved; external Vault, independent signers, S3/KMS, OTLP, and production Kubernetes configuration remain separate prerequisites.

To retrieve the generated bundle, open **Actions → PROOFRAIL CI**, select the successful run for `main`, and download the `proofrail-verified-release-bundles` artifact. Verify the ZIPs with `sha256sum -c proofrail-bundles.sha256` after extracting the artifact.
