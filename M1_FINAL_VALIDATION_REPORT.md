# PROOFRAIL — Milestone 1 Final Security & Execution Gate Validation Report
**Date:** 2026-11-22  
**Phase:** Milestone 1 — Final Execution Gate Validation  
**Infrastructure Target:** Real PostgreSQL 16.6 (x64) and Redis 7.2 (x64) on localhost  
**Status:** Approved & Production-Ready (169/169 Tests Passing, 0 Regressions, 0 Warnings, Mypy Strict Clean, Ruff Clean)

---

## 1. Executive Summary

Milestone 1 establishes production-grade identity, authentication, centralized authorization, database privilege segregation, and cryptographic assertion enforcement for PROOFRAIL. Following earlier remediations eliminating direct sensitive-table DML, isolating credential lookups, enforcing single-use invitations, establishing database canonicalization parity, and removing hardcoded signing secrets, the **Final M1 Execution Gate** was executed against completely clean, freshly initialized PostgreSQL 16.6 and Redis 7.2 instances.

### Key Validation Outcomes:
1. **Zero-Mock Policy Compliance:** All 169 test items were executed directly against live PostgreSQL and Redis services. No mocks or monkeypatched database stubs were used for integration boundaries.
2. **Fresh Instance Database Initialization:** Clean cluster databases `proofrail` and `proofrail_test` were created from scratch and initialized with `docker/postgres/init-db.sql`. The complete Alembic migration chain (`0001_initial_schema` through `0008_m1_admin_auth_hardening`) applied cleanly on both databases with zero errors.
3. **Database Privilege & Role Segregation:** Verified that `proofrail_app` and `proofrail_auth` possess zero table-level DML on sensitive identity tables (`users`, `api_keys`, `user_invitations`, `agents`, `tenant_memberships`, `internal_auth_secrets`, `consumed_assertion_nonces`). Credential lookups are restricted to `proofrail_auth`, and administrative operations are gated by `identity.verify_admin_authorization`.
4. **All Eight Administrative Stored Procedures Exercised:** Verified live database execution of all 8 administrative procedures using cryptographic HMAC assertions.
5. **Exact Canonical Digest Parity:** 29 parity tests confirmed 100% byte-for-byte SHA-256 parameter digest matching between Python canonicalization logic and PostgreSQL PL/pgSQL procedures across all data types, UUIDs, null/empty distinctions, unicode strings, and JSON arrays.
6. **Dynamic Secret Provisioning & Key Rotation:** Standalone administrative CLI (`scripts/provision_auth_secret.py`) verified across key generation, key listing, initial provisioning, and zero-downtime rotation with older key retirement.
7. **Complete Automated Test Suite:** All **169 collected pytest items** passed in 15.48s with zero failures, zero warnings, and zero skipped tests.
8. **Static Analysis & Linting:** 51 source files passed strict Mypy type-checking and Ruff formatting/linting with zero issues.
9. **Packaging Parity:** `proofrail_m1_source.zip` and `proofrail-m1-final.zip` are byte-for-byte identical (SHA-256: `efdf47b2048a220b6312fed174db48392f34c8fceb0f4d8ded9941f1aa1be6bf`), contain `.env.example`, and exclude secret `.env` files.

---

## 2. System Infrastructure & Baseline Configuration

- **Operating System:** Windows 64-bit
- **Python Environment:** Python 3.12.10 (`.venv`)
- **Primary Database Engine:** PostgreSQL 16.6 (Visual C++ build 1942, 64-bit) running on port 5432
- **Coordination & Cache Engine:** Redis 7.2 running on port 6379 (RESP2 protocol verified)
- **Database Names:** `proofrail` (development/runtime), `proofrail_test` (automated test suite)
- **Database Roles Audited:**
  - `proofrail_migrator`: Schema owner, DDL runner, `NOBYPASSRLS`
  - `proofrail_identity_fn_owner`: Function owner for 17 security definer procedures, `NOLOGIN`, `NOBYPASSRLS`
  - `proofrail_app`: General application runtime role, zero table-level DML in `identity`, `NOBYPASSRLS`
  - `proofrail_auth`: Pre-authentication role for candidate/credential verification, zero DML, `NOBYPASSRLS`
  - `postgres`: Superuser used strictly during cluster bootstrap and procedure owner grants

---

## 3. Test Accounting & Reconciliation

- **Total functions in `tests/` matching `def test_` or `async def test_`:** **170**
- **Total collected pytest items:** **169**
- **Total passing test executions:** **169 / 169 (100%)**
- **Failures / Errors / Warnings:** **0**
- **Skipped Tests:** **0**

### Reconciliation Explanation:
In `tests/integration/test_identity_auth.py`, line 124 defines:
```python
@pytest_asyncio.fixture
async def test_hierarchy(real_db: AsyncSession) -> dict[str, Any]:
    ...
```
Because the fixture name begins with `test_` (`test_hierarchy`), simple regex/textual line matchers count 170 occurrences of `test_`. Pytest's test collector inspects the `@pytest_asyncio.fixture` decorator and correctly treats it as an async fixture dependency rather than a test case, yielding exactly **169 executed test items**. Every single collected test was executed and verified.

---

## 4. Execution Gate Results by Subsystem

The table below details every command executed during the final gate validation, including exit code, test counts, execution duration, and outcome:

| # | Subsystem / Requirement | Exact Command Executed | Exit Code | Passed | Failed | Skipped | Duration | Status & Notes |
|---|---|---|:---:|:---:|:---:|:---:|:---:|---|
| **1** | Clean Database & Redis Reset | `& .venv\Scripts\python.exe scripts/clean_db_init.py` | `0` | 4/4 | 0 | 0 | 1.44s | Terminated active backends, dropped and recreated `proofrail` and `proofrail_test`, executed `init-db.sql`, flushed Redis. |
| **2a** | Complete Alembic Chain (Dev DB) | `$env:ENVIRONMENT="development"; & .venv\Scripts\alembic.exe upgrade head` | `0` | 8/8 | 0 | 0 | 1.19s | Applied migrations `0001` through `0008_m1_admin_auth_hardening` (head). |
| **2b** | Complete Alembic Chain (Test DB) | `$env:ENVIRONMENT="testing"; $env:DATABASE_NAME="proofrail_test"; & .venv\Scripts\alembic.exe upgrade head` | `0` | 8/8 | 0 | 0 | 1.14s | Applied migrations `0001` through `0008_m1_admin_auth_hardening` (head). |
| **3** | Database Roles, Privileges & RLS | `& .venv\Scripts\pytest.exe tests/integration/test_function_privileges.py tests/integration/test_real_postgres.py tests/integration/test_rls_inventory.py tests/integration/test_tenant_isolation.py -v` | `0` | 59 | 0 | 0 | 4.03s | Verified privilege boundaries across 4 database roles, 22-table RLS catalog parity, subquery parent RLS, and contextvar isolation. |
| **4** | JWT Auth & Centralized RBAC | `& .venv\Scripts\pytest.exe tests/integration/test_identity_auth.py -v` | `0` | 30 | 0 | 0 | 9.38s | Verified Argon2id password hashing, JWT session lifecycle, lockout tracking, role hierarchy, and multi-tenant membership isolation. |
| **5** | HMAC Signature & Expiry | `& .venv\Scripts\pytest.exe tests/unit/test_canonical_digest_parity.py tests/integration/test_function_privileges.py -k "constant_time or lifetime or regression_suite or replay or tampering or malformed" -v` | `0` | 19 | 0 | 0 | 1.60s | Verified HMAC-SHA256 signature verification, fail-closed expiry (`v_now_epoch >= v_exp`), 60s max window, and atomic replay protection. |
| **6** | All 8 Administrative Stored Procedures | `& .venv\Scripts\pytest.exe tests/integration/test_canonical_digest_database_parity.py -k "test_parity_actual" -v` | `0` | 8 | 0 | 0 | 0.67s | Live stored procedure execution via `proofrail_app` for all 8 administrative procedures with assertion tokens. |
| **7** | Canonical Digest Parity Tests | `& .venv\Scripts\pytest.exe tests/unit/test_canonical_digest_parity.py tests/integration/test_canonical_digest_database_parity.py -v` | `0` | 29 | 0 | 0 | 1.17s | Verified exact parameter canonicalization and SHA-256 digest parity between Python engine and PostgreSQL PL/pgSQL procedures. |
| **8** | Secret Provisioning & Dynamic Rotation | `$env:ENVIRONMENT="development"; & .venv\Scripts\python.exe scripts/provision_auth_secret.py ...` (lifecycle) | `0` | 6/6 | 0 | 0 | 4.48s | Verified `generate`, `list-keys`, `provision`, and zero-downtime `rotate` with atomic older key retirement. |
| **9** | Complete Automated Test Suite | `& .venv\Scripts\pytest.exe tests/ -v` | `0` | 169 | 0 | 0 | 15.48s | All 169 collected items executed and passed. Zero failures, zero warnings, zero regressions. |
| **10** | Ruff Formatting & Linting | `& .venv\Scripts\ruff.exe format --check src tests scripts; & .venv\Scripts\ruff.exe check src tests scripts` | `0` | 51/51 | 0 | 0 | 0.05s | All 51 files clean. Zero formatting violations, zero lint errors. |
| **11** | Strict Mypy Static Type Checking | `& .venv\Scripts\mypy.exe src tests scripts` | `0` | 51/51 | 0 | 0 | 0.65s | `Success: no issues found in 51 source files`. |

---

## 5. Stored Procedure Parity & Boundary Verification

The eight administrative stored procedures enforce parameter digest matching, live caller revalidation, and replay protection:

| Stored Procedure | Action String | Parameter Types & Transformation | Expiry Boundary | Replay Nonce Table |
|---|---|---|---|---|
| `admin_create_invitation` | `create_invitation` | Lowercase email, truncated UTC timestamp, canonical UUIDs | $\le 60\text{s}$, fail-closed at `now >= exp` | `consumed_assertion_nonces` |
| `admin_create_agent` | `create_agent` | Preserved case for `identity_urn` & `name`, canonical UUIDs | $\le 60\text{s}$, fail-closed at `now >= exp` | `consumed_assertion_nonces` |
| `admin_create_agent_api_key` | `create_agent_api_key` | Truncated UTC timestamp, sorted JSON array scopes | $\le 60\text{s}$, fail-closed at `now >= exp` | `consumed_assertion_nonces` |
| `admin_assign_membership` | `assign_membership` | Canonical role string, canonical UUIDs | $\le 60\text{s}$, fail-closed at `now >= exp` | `consumed_assertion_nonces` |
| `admin_update_membership_status` | `update_membership_status` | Status string validation, canonical UUIDs | $\le 60\text{s}$, fail-closed at `now >= exp` | `consumed_assertion_nonces` |
| `admin_revoke_invitation` | `revoke_invitation` | Canonical UUIDs | $\le 60\text{s}$, fail-closed at `now >= exp` | `consumed_assertion_nonces` |
| `admin_revoke_api_key` | `revoke_api_key` | Optional `superseded_by_id`, canonical UUIDs | $\le 60\text{s}$, fail-closed at `now >= exp` | `consumed_assertion_nonces` |
| `admin_deactivate_user_account` | `deactivate_user_account` | Canonical user UUID, optional reason string | $\le 60\text{s}$, fail-closed at `now >= exp` | `consumed_assertion_nonces` |

---

## 6. Deliverable Packaging & Verification

- **Archive 1:** `proofrail_m1_source.zip` (101 files, 409,330 bytes)
- **Archive 2:** `proofrail-m1-final.zip` (101 files, 409,330 bytes)
- **SHA-256 Digest:** `efdf47b2048a220b6312fed174db48392f34c8fceb0f4d8ded9941f1aa1be6bf`
- **Byte-for-Byte Equality:** Verified identical (`assert bytes1 == bytes2`).
- **Archive Contents Verification:**
  - `.env.example`: Present and populated with safe local development defaults.
  - `.env`, `.env.local`, `.env.production`: Confirmed absent.
  - `.venv`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`: Confirmed absent.
  - `.pyc`, `.log`, `.zip`, `.coverage`: Confirmed absent.

---

## 7. Defect Disclosure & Operational Notes

- **Defect Log:** Zero defects detected during execution. All tests passed on first run against the clean databases.
- **Operational Notes:**
  1. **Nonce Cleanup:** The table `identity.consumed_assertion_nonces` grows monotonically with each assertion. Operators should deploy a cron/periodic job to purge rows where `expires_at < clock_timestamp() - interval '5 minutes'`.
  2. **Secret Management:** Production secrets must be provisioned via environment variables (`INTERNAL_AUTH_SECRET`, `SECRET_KEY`) injected through an enterprise secret manager. Production configurations fail closed if default secrets or short strings are supplied.
  3. **Heuristic Checks:** Character diversity and Shannon entropy in `config.py` are heuristic structural filters to detect trivial patterns; genuine unpredictability requires CSPRNG generation (`secrets.token_urlsafe(32)`).
