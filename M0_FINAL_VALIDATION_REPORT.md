# PROOFRAIL Milestone 0 — Final Security and Integration Validation Report

**Date:** 2026-11-19  
**Platform Version:** 0.1.0 (Milestone 0 Foundation)  
**Database Engine:** PostgreSQL 16.6 (Visual C++ 64-bit on Windows)  
**Cache/Coordination Engine:** Redis 5.0.14.1 / 7.2-compatible (RESP2/RESP3)  
**Python Runtime:** Python 3.12.10 (x64)  
**Overall Validation Status:** ALL 51 TESTS PASSING (100% SUCCESS)

---

## 1. Executive Summary

This report documents the final validation pass for **PROOFRAIL Milestone 0: Engineering Foundation**. All technical defects identified in prior reviews—including database bootstrap ordering, true application lifespan test execution, complete 22-table catalog ownership and Row-Level Security (RLS) enforcement, privilege escalation restrictions on `proofrail_app`, cross-tenant data isolation across representative direct and child tables, production configuration safety validation, and explicit fail-closed authentication boundaries—have been resolved and validated against live local PostgreSQL 16.6 and Redis services.

---

## 2. Actual Commands Executed

The following actual commands were run to perform clean environment initialization, schema migration, static validation, and test execution:

```powershell
# 1. Initialize genuinely fresh PostgreSQL 16.6 data cluster
initdb.exe -D "C:\Users\axial\AppData\Local\Temp\proofrail_pg_audit" -U postgres --auth=trust -E UTF8

# 2. Start PostgreSQL server on fresh data cluster
postgres.exe -D "C:\Users\axial\AppData\Local\Temp\proofrail_pg_audit"

# 3. Create initial proofrail database
psql.exe -U postgres -d postgres -c "CREATE DATABASE proofrail;"

# 4. Bootstrap role separation, schema ownership, and default privileges
psql.exe -U postgres -d proofrail -f "docker/postgres/init-db.sql"

# 5. Execute online multi-schema Alembic migrations as proofrail_migrator
.\.venv\Scripts\python.exe -m alembic upgrade head

# 6. Create test database clone from migrated proofrail database
psql.exe -U postgres -d postgres -c "CREATE DATABASE proofrail_test TEMPLATE proofrail;"
psql.exe -U postgres -d postgres -c "ALTER DATABASE proofrail_test OWNER TO proofrail_migrator; GRANT ALL PRIVILEGES ON DATABASE proofrail_test TO proofrail_migrator; GRANT CONNECT ON DATABASE proofrail_test TO proofrail_app;"

# 7. Start Redis server on port 6379
redis-server.exe --port 6379

# 8. Execute Ruff code formatting and lint verification
.\.venv\Scripts\ruff.exe format --check src tests
.\.venv\Scripts\ruff.exe check src tests

# 9. Execute strict Mypy type validation
.\.venv\Scripts\mypy.exe src tests

# 10. Run entire automated test suite (Unit, Integration, Real PostgreSQL, Real Redis, and Lifespan)
.\.venv\Scripts\python.exe -m pytest -v

# 11. Create and verify clean source archive (excluding caches, venv, secrets, and bytecode)
.\.venv\Scripts\python.exe -c "import zipfile ... (verification script)"
```

---

## 3. Test Results and Service Classification

The test suite consists of **51 automated tests** across five distinct operational categories. Below is the complete test registry with explicit distinction between in-memory/mocked tests and real service tests:

| Test Identifier | Category | Service Target | Execution Mode | Result |
| :--- | :--- | :--- | :--- | :--- |
| `tests/unit/test_config.py::test_default_settings` | Unit | Config | In-Memory | PASS |
| `tests/unit/test_config.py::test_custom_database_urls` | Unit | Config | In-Memory | PASS |
| `tests/unit/test_config.py::test_tenant_settings` | Unit | Config | In-Memory | PASS |
| `tests/unit/test_config.py::test_production_rejects_dev_passwords` | Unit | Production Safety | In-Memory Validator | PASS |
| `tests/unit/test_config.py::test_production_rejects_debug_mode` | Unit | Production Safety | In-Memory Validator | PASS |
| `tests/unit/test_config.py::test_production_rejects_missing_secrets` | Unit | Production Safety | In-Memory Validator | PASS |
| `tests/unit/test_config.py::test_production_rejects_fallback_tenant` | Unit | Production Safety | In-Memory Validator | PASS |
| `tests/unit/test_config.py::test_production_valid_configuration_succeeds` | Unit | Production Safety | In-Memory Validator | PASS |
| `tests/unit/test_config.py::test_development_defaults_remain_usable` | Unit | Dev Usability | In-Memory Validator | PASS |
| `tests/unit/test_context.py::test_context_vars_lifecycle` | Unit | Contextvars | In-Memory | PASS |
| `tests/unit/test_errors.py::test_problem_details_model` | Unit | RFC 7807 | In-Memory | PASS |
| `tests/unit/test_errors.py::test_domain_exceptions` | Unit | Exceptions | In-Memory | PASS |
| `tests/unit/test_logging.py::test_json_formatter_with_context` | Unit | Logging | In-Memory | PASS |
| `tests/unit/test_logging.py::test_development_formatter` | Unit | Logging | In-Memory | PASS |
| `tests/unit/test_models.py::test_schema_mappings` | Unit | SQLAlchemy | In-Memory Metadata | PASS |
| `tests/unit/test_models.py::test_primary_keys` | Unit | SQLAlchemy | In-Memory Metadata | PASS |
| `tests/unit/test_models.py::test_metadata_tables_count` | Unit | SQLAlchemy | In-Memory Metadata | PASS |
| `tests/integration/test_health_api.py::test_healthz_endpoint` | Integration | HTTP API | In-Memory ASGI | PASS |
| `tests/integration/test_health_api.py::test_livez_endpoint` | Integration | HTTP API | In-Memory ASGI | PASS |
| `tests/integration/test_version_endpoint` | Integration | HTTP API | In-Memory ASGI | PASS |
| `tests/integration/test_health_api.py::test_readyz_healthy` | Integration | HTTP API | Mocked DB & Redis | PASS |
| `tests/integration/test_health_api.py::test_readyz_database_down` | Integration | HTTP API | Mocked DB Down | PASS |
| `tests/integration/test_health_api.py::test_readyz_redis_down` | Integration | HTTP API | Mocked Redis Down | PASS |
| `tests/integration/test_redis_client.py::test_redis_client_initialization_and_cleanup` | Integration | Redis Pool | Mocked aioredis | PASS |
| `tests/integration/test_redis_client.py::test_redis_health_check_success` | Integration | Redis Probe | Mocked aioredis | PASS |
| `tests/integration/test_redis_client.py::test_redis_health_check_failure` | Integration | Redis Probe | Mocked aioredis | PASS |
| `tests/integration/test_migrations_offline.py::test_alembic_offline_sql_generation` | Integration | Alembic DDL | In-Memory SQL Dialect | PASS |
| `tests/integration/test_rls_inventory.py::test_complete_table_inventory_coverage` | Integration | Model Inventory | In-Memory Metadata | PASS |
| `tests/integration/test_rls_inventory.py::test_migration_rls_sql_specifications` | Integration | Migration DDL | In-Memory SQL Scan | PASS |
| `tests/integration/test_rls_inventory.py::test_child_tables_parent_subqueries` | Integration | Migration DDL | In-Memory SQL Scan | PASS |
| `tests/integration/test_tenant_isolation.py::test_tenant_context_middleware_custom_header` | Integration | Middleware | Simulated Principal | PASS |
| `tests/integration/test_tenant_isolation.py::test_correlation_id_propagation` | Integration | Middleware | Simulated Principal | PASS |
| `tests/integration/test_tenant_isolation.py::test_default_tenant_fallback` | Integration | Middleware | Simulated Principal | PASS |
| `tests/integration/test_tenant_isolation.py::test_production_and_staging_fail_closed_without_principal` | Integration | Auth Boundary | Real Dependency Function | PASS |
| `tests/integration/test_tenant_isolation.py::test_production_middleware_rejects_client_headers` | Integration | Auth Boundary | Production-Configured ASGI | PASS |
| `tests/integration/test_tenant_isolation.py::test_authenticated_principal_tenant_membership_enforcement` | Integration | Auth Boundary | Real Dependency Function | PASS |
| `tests/integration/test_tenant_isolation.py::test_explicit_m0_security_boundary_flag` | Integration | Boundary Flag | Real Settings Singleton | PASS |
| `tests/integration/test_real_postgres.py::test_runtime_role_privilege_boundaries` | **Real Integration** | Database Roles | **Live PostgreSQL 16.6** | **PASS** |
| `tests/integration/test_real_postgres.py::test_postgresql_catalog_rls_verification` | **Real Integration** | Catalog RLS | **Live PostgreSQL 16.6** | **PASS** |
| `tests/integration/test_real_postgres.py::test_cross_tenant_isolation_actions` | **Real Integration** | Direct Actions RLS | **Live PostgreSQL 16.6** | **PASS** |
| `tests/integration/test_real_postgres.py::test_child_table_rls_action_attempts` | **Real Integration** | Child Attempts RLS | **Live PostgreSQL 16.6** | **PASS** |
| `tests/integration/test_real_postgres.py::test_cross_tenant_isolation_policy_hierarchy` | **Real Integration** | Policy & Version RLS | **Live PostgreSQL 16.6** | **PASS** |
| `tests/integration/test_real_postgres.py::test_cross_tenant_isolation_approval_hierarchy` | **Real Integration** | Approval & Vote RLS | **Live PostgreSQL 16.6** | **PASS** |
| `tests/integration/test_real_postgres.py::test_cross_tenant_isolation_ephemeral_vault_keys` | **Real Integration** | Vault Key RLS | **Live PostgreSQL 16.6** | **PASS** |
| `tests/integration/test_real_postgres.py::test_missing_tenant_context_fails_closed` | **Real Integration** | Fail-Closed Policy | **Live PostgreSQL 16.6** | **PASS** |
| `tests/integration/test_real_postgres.py::test_transaction_local_tenant_setting_no_leakage` | **Real Integration** | Pool Leak Prevention | **Live PostgreSQL 16.6** | **PASS** |
| `tests/integration/test_real_redis.py::test_real_redis_operations` | **Real Integration** | Redis Commands | **Live Redis 5.0/7.2** | **PASS** |
| `tests/integration/test_real_redis.py::test_real_redis_health_probe` | **Real Integration** | Redis Ping Probe | **Live Redis 5.0/7.2** | **PASS** |
| `tests/e2e/test_app_lifecycle.py::test_full_application_lifespan` | **Real E2E Lifespan** | App Startup/Shutdown | **Live PostgreSQL & Redis** | **PASS** |
| `tests/e2e/test_real_lifespan.py::test_real_application_lifespan_startup_readiness_shutdown` | **Real E2E Lifespan** | Lifespan Hooks | **Live PostgreSQL & Redis** | **PASS** |
| `tests/e2e/test_real_lifespan.py::test_real_lifespan_cleanup_on_test_failure` | **Real E2E Lifespan** | Crash Cleanup | **Live PostgreSQL & Redis** | **PASS** |

---

## 4. Database Role Separation & Privilege Matrix

PostgreSQL roles were provisioned and verified on live PostgreSQL 16.6:

```
+---------------------+-------------+-------------+---------------------+--------------------------------------------+
| Role Name           | rolsuper    | rolbypassrls| Table Ownership     | Operational Boundary                       |
+---------------------+-------------+-------------+---------------------+--------------------------------------------+
| proofrail_admin     | true (dev)  | true        | None                | Role creation, DB bootstrap (admin only)   |
| proofrail_migrator  | FALSE       | FALSE       | ALL 22 TABLES       | DDL, migrations, RLS policies, triggers    |
| proofrail_app       | FALSE       | FALSE       | ZERO TABLES         | DML only (SELECT, INSERT, UPDATE, DELETE)  |
+---------------------+-------------+-------------+---------------------+--------------------------------------------+
```

### Verified Runtime Privileges on `proofrail_app`:
1. **No Superuser / No BypassRLS:** `rolsuper = false`, `rolbypassrls = false`.
2. **Zero Table Ownership:** Verified across all tables in `identity`, `policy`, `execution`, `approval`, `verification`, `recovery`, and `evidence`.
3. **DDL Blocked:** `CREATE TABLE execution.malicious_probe(id int)` rejected with `psycopg.errors.InsufficientPrivilege: permission denied for schema execution`.
4. **Schema Modification Blocked:** `ALTER SCHEMA execution RENAME TO hacked` rejected with `must be owner of schema execution`.
5. **RLS Policy Modification Blocked:** `ALTER TABLE execution.actions DISABLE ROW LEVEL SECURITY` rejected with `must be owner of table actions`.
6. **Privilege Escalation Blocked:** `SET ROLE proofrail_migrator` rejected with `permission denied to set role "proofrail_migrator"`.

---

## 5. Authoritative 22-Model Table Inventory and RLS Catalog Audit

All 22 models defined in `src/proofrail/infrastructure/database/models` were verified against both Alembic migrations and the live PostgreSQL `pg_class` and `pg_policy` system catalogs:

| # | Schema | Table Name | Category | `pg_class.relrowsecurity` | `pg_class.relforcerowsecurity` | `pg_policy` Scope |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `identity` | `organizations` | Global Entity | `false` | `false` | None (Enterprise Org Level) |
| 2 | `identity` | `tenants` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 3 | `identity` | `environments` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 4 | `identity` | `agents` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 5 | `identity` | `users` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 6 | `identity` | `api_keys` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 7 | `policy` | `policies` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 8 | `policy` | `policy_versions` | Child Table | `true` | `true` | ALL (Parent: `policies.tenant_id`) |
| 9 | `execution` | `fencing_coordination` | Global Counter | `false` | `false` | None (Cluster Monotonic Sequence) |
| 10 | `execution` | `actions` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 11 | `execution` | `action_attempts` | Child Table | `true` | `true` | ALL (Parent: `actions.tenant_id`) |
| 12 | `execution` | `action_dispatch_gates` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 13 | `execution` | `egress_journal` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 14 | `approval` | `approval_requests` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 15 | `approval` | `approval_votes` | Child Table | `true` | `true` | ALL (Parent: `approval_requests.tenant_id`) |
| 16 | `verification` | `verification_probes` | Child Table | `true` | `true` | ALL (Parent: `actions.tenant_id`) |
| 17 | `recovery` | `reconciliation_jobs` | Child Table | `true` | `true` | ALL (Parent: `actions.tenant_id`) |
| 18 | `recovery` | `quarantined_entities` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 19 | `evidence` | `pending_events` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 20 | `evidence` | `evidence_records` (Partitioned) | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 21 | `evidence` | `merkle_anchors` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |
| 22 | `evidence` | `ephemeral_vault_keys` | Direct Tenant | `true` | `true` | ALL (USING + WITH CHECK) |

### 5.1 Exhaustive Catalog Verification Methodology

The test `tests/integration/test_real_postgres.py::test_postgresql_catalog_rls_verification` performs an exhaustive audit comparing PostgreSQL system catalogs (`pg_class` and `pg_policy`) against the authoritative schema specification using set-based tuple comparison:

1. **Table Inventory Catalog Audit (`pg_class`):**
   - Queries `pg_class` across all 7 schemas (`identity`, `policy`, `execution`, `approval`, `verification`, `recovery`, `evidence`) filtering base tables (`relkind IN ('r', 'p') AND NOT relispartition`).
   - Compares the actual base table set against the authoritative inventory (`expected_all_tables = EXPECTED_GLOBAL_TABLES | expected_tenant_tables`).
   - **Fails if any unexpected table** is discovered in any of the schemas.
   - **Fails if any expected table** is missing from the database catalog.
   - For child partitions (e.g. `evidence.evidence_records_2026_11`), verifies they strictly belong to authorized partitioned tables.
2. **Global Non-Tenant Tables Validation:**
   - Validates `(identity, organizations)` and `(execution, fencing_coordination)` explicitly.
   - Verifies `relrowsecurity = false` and `relforcerowsecurity = false` in `pg_class`.
   - Verifies **zero RLS policies** exist for these tables in `pg_policy`.
3. **Tenant-Owned Tables RLS Flags:**
   - Verifies all 20 tenant-owned tables have both `relrowsecurity = true` (`ENABLE ROW LEVEL SECURITY`) and `relforcerowsecurity = true` (`FORCE ROW LEVEL SECURITY`).
4. **Exhaustive Set-Based Tuple Policy Comparison (`pg_policy`):**
   - Queries `(nspname, relname, polname, polcmd, using_expr, with_check_expr)`.
   - Keys actual policies by `(schema, table, policy_name)` tuples. This eliminates key collisions and guarantees that tables with multiple policies cannot overwrite each other.
   - **Missing Policies:** `expected_policy_keys - actual_policy_keys` must be empty.
   - **Unexpected Policies:** `actual_policy_keys - expected_policy_keys` must be empty. Detects any extra, rogue, or duplicate policies even on tables that already possess their expected policy.
5. **Policy Attribute and Expression Verification:**
   - **`polcmd` Verification:** Asserts `polcmd == '*'` (PostgreSQL representation for `FOR ALL` statements: SELECT, INSERT, UPDATE, DELETE).
   - **`USING` and `WITH CHECK` Clauses:** Asserts both expressions are non-empty and non-null for all 20 policies.
   - **Tenant Context References:** Asserts `app.current_tenant_id` is referenced in both `USING` and `WITH CHECK` expressions.
   - **Parent Relationship Verification:** For all 5 child tables (`policy_versions`, `action_attempts`, `approval_votes`, `verification_probes`, `reconciliation_jobs`), verifies that both `USING` and `WITH CHECK` clauses employ `EXISTS` subqueries joining to the respective parent tables (`policies`, `actions`, `approval_requests`).

---

## 6. Production Configuration Safety Validation

In `src/proofrail/core/config.py`, strict environment-based configuration validation is implemented via Pydantic model validation (`validate_production_configuration`):

1. **Environment Gate:**
   - Active when `environment` is set to `production` or `staging`.
2. **Rejection of Development Passwords:**
   - Blocks known development passwords (e.g., `proofrail_dev_password`, `admin_password`, `dev`, `password`, `changeme`) for `database_password`, `migrator_password`, and `admin_password`.
3. **Debug Mode Rejection:**
   - Disallows `debug=True` in production or staging.
4. **Mandatory Production Secrets:**
   - Requires non-empty, non-default strings for `secret_key` and passwords; silent fallback to development credentials is fully blocked.
5. **Rejection of Unsafe Fallback Tenants:**
   - `default_tenant_id` must be `None` in production and staging environments to prevent unintended default tenant fallbacks.
6. **Local Development Usability:**
   - When `environment=development` or `environment=test`, default local credentials and convenience settings remain fully functional without requiring manual configuration.

Unit tests in `tests/unit/test_config.py` explicitly verify all of these constraints under isolated conditions.

---

## 7. Real Database Isolation Test Coverage

Live PostgreSQL testing verified multi-tenant boundaries across representative direct-tenant and child tables:

1. **`execution.actions` (Direct):**
   - Tenant A inserts Action A.
   - Tenant B queries Action A -> returns `None` (0 rows).
   - Tenant B attempts `UPDATE` on Action A -> 0 rows affected.
   - Tenant B attempts `DELETE` on Action A -> 0 rows affected.
   - Tenant B attempts `INSERT` with `tenant_id = Tenant A` -> rejected by RLS `WITH CHECK`.
2. **`execution.action_attempts` (Child without native tenant_id):**
   - Attempt A created under Action A.
   - Tenant B queries Attempt A -> returns `None` (0 rows).
   - Tenant B attempts `UPDATE` / `DELETE` on Attempt A -> 0 rows affected.
3. **`policy.policies` and `policy.policy_versions` (Hierarchy):**
   - Tenant A creates Policy A and Policy Version A.
   - Tenant B querying either returns `None` (0 rows).
   - Cross-tenant updates and deletes affect 0 rows.
   - Cross-tenant spoofed insert rejected by `WITH CHECK`.
4. **`approval.approval_requests` and `approval.approval_votes` (Hierarchy):**
   - Tenant A creates Request A and Vote A.
   - Tenant B cannot read Request A or Vote A.
   - Cross-tenant mutations affect 0 rows.
5. **`evidence.ephemeral_vault_keys` (Direct Security Object):**
   - Tenant A creates Vault Key A.
   - Tenant B querying Vault Key A returns `None`.
   - Cross-tenant mutations affect 0 rows.
6. **Fail-Closed Missing Tenant Context:**
   - When `app.current_tenant_id = ''`, queries against `execution.actions`, `policy.policies`, and `approval.approval_requests` return 0 rows.
7. **Connection Leak Prevention:**
   - Setting `SELECT set_config('app.current_tenant_id', :tid, true)` with `is_local=true` guarantees the setting clears immediately on transaction commit/rollback and does not leak across pooled connections.

---

## 8. Known Limitations and Deferred Milestone 1 Work

In strict accordance with the Milestone 0 mandate, the following architectural components are explicitly scoped for subsequent milestones:

### 8.1 PostgreSQL Custom Setting (`app.current_tenant_id`) Security Boundary

In Milestone 0, tenant context is applied to PostgreSQL connections using:
```sql
SELECT set_config('app.current_tenant_id', :tenant_id, true);
```
Where `true` marks the setting as transaction-local (`is_local = true`).

**Security Boundary Clarification & Formal Limitation:**
- `app.current_tenant_id` is a caller-settable PostgreSQL custom setting (GUC).
- The current RLS implementation protects against accidental cross-tenant query omissions, object-relational mapping (ORM) misconfigurations, and developer oversights within application code.
- **Critical Limitation:** It does **not** independently protect against arbitrary SQL executed using the application database role (`proofrail_app`) or a compromised application process. Any client possessing application-level database connection privileges can execute `SELECT set_config('app.current_tenant_id', 'target-tenant-id', false)` to switch tenant context.
- PROOFRAIL explicitly **does not claim complete tenant isolation against a compromised application credential** or arbitrary SQL execution within the application runtime.

**Milestone 1+ Roadmap (Future Work):**
- Authentication-derived tenant context backed by cryptographically signed tokens (e.g. JWT, SPIFFE/mTLS) verified by external gateway proxies.
- Stronger database security boundaries: dedicated per-tenant database roles, session authorization tokens validated by trusted procedural database extensions, or a hardened transaction-level database sidecar proxy that strips caller-initiated `set_config` statements.

### 8.2 Additional Scoped Milestone 1+ Components:
1. **Cryptographic Authentication (Deferred to Milestone 1):**
   - Full JWT verification, mTLS client certificates, and SPIFFE/SPIRE workload attestations are scheduled for Milestone 1.
   - In Milestone 0, tenant context is derived via simulated `AuthenticatedPrincipal` fixtures in testing/development only.
   - In `production` and `staging` environments, the system fails closed immediately (`TenantIsolationError` / HTTP 401/403) whenever an authenticated principal is absent.
   - Flag `settings.production_tenant_isolation_available` remains explicitly `False`.
2. **Network Egress Proxy (Deferred to Milestone 2):**
   - Controlled egress proxy (`proofrail-egress-proxy`), cgroup-isolated proxy sandboxing, conntrack invalidation, and iptables network egress quarantine are scheduled for Milestone 2.
3. **Workflow Orchestration (Deferred to Milestone 2):**
   - Temporal workflow definitions, multi-step deterministic action lifecycles, and saga rollbacks are scheduled for Milestone 2.
4. **Cryptographic Merkle Transparency Chains (Deferred to Milestone 3):**
   - Asynchronous batch Merkle tree calculation, cloud KMS hardware signing, and public transparency log (Rekor) anchoring are scheduled for Milestone 3.

---

## 9. Clean Source Archive Verification

Clean, source-only ZIP archives were generated and validated:
- **Archive Files Created & Verified:**
  1. `proofrail-m0-final.zip` (workspace root)
  2. `proofrail.zip` (workspace root)
  3. `../PROOFRAIL.zip` (parent directory; replaces legacy dirty archive)
- **Total Included Entries:** Exactly 77 files per archive
- **Automated Verification Script Output:**
  ```
  Archive [proofrail-m0-final.zip]: Total Entries = 77, Forbidden Entries = 0 (VERIFIED CLEAN)
  Archive [proofrail.zip]: Total Entries = 77, Forbidden Entries = 0 (VERIFIED CLEAN)
  Archive [../PROOFRAIL.zip]: Total Entries = 77, Forbidden Entries = 0 (VERIFIED CLEAN)
  ```
- **Strict Exclusion Confirmed:**
  - Excluded virtual environments: `.venv/` (0 entries, eliminating prior 8,057 `.venv` entries)
  - Excluded Python caches and bytecode: `__pycache__/` (0 entries), `*.pyc` (0 entries), `*.pyo` (0 entries)
  - Excluded tool caches: `.mypy_cache/` (0 entries), `.pytest_cache/` (0 entries), `.ruff_cache/` (0 entries)
  - Excluded package metadata: `*.egg-info/` (0 entries)
  - Excluded secret files: `.env` and local credentials (0 entries; `.env.example` retained as clean template)
  - Excluded temporary binaries and clusters: `*.exe`, `proofrail_pg_*`, `*.zip`, `*.tmp`, `*.log`
- **Included Content:** Full application source (`src/`), complete test suite (`tests/`), database migrations (`migrations/`), container configuration (`docker/`, `docker-compose.yml`), Architecture Decision Records (`ADR/`), specification documentation, configuration templates (`.env.example`, `alembic.ini`, `pyproject.toml`), and validation reports.
