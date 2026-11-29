# PROOFRAIL Test & Verification Execution Report

**Execution Date:** 2026-11-27  
**Platform:** Windows (`win32`), Python `3.12.10`, Node `v24.20.0`, PostgreSQL `16.6`, Redis `5.0.14.1`

## 1. Backend Verification Summary
| Check | Scope | Result | Notes |
|---|---|---|---|
| **Pytest Full Suite** (`pytest -v --tb=short`) | `578` collected tests across `tests/unit`, `tests/integration`, `tests/e2e`, `tests/workflows`, `tests/chaos` | **577 passed, 1 skipped** | Single skip: `tests/integration/test_worker_instance_identity.py::test_06_fork_children_receive_unique_identities` (`os.fork` unsupported on Windows). Includes `P0-36`/`P0-42` TLS Secret + `ClusterIssuer` `proofrail-internal-ca` preflight tests and `P0-37`/`P0-40`–`P0-48` authenticated CI, exact `actions/upload-artifact@v4` ZIP layout roundtrip, AMI/fresh-Online-SSM `target_os` vs `runner_os`, `c6i.*` enforcement, zero-interpolation workflow shell injection tests, & detached signed provenance regression tests. |
| **Ruff Format & Lint** | `src`, `tests`, `benchmarks`, release/infra scripts (incl. `deployment_preflight.py`, `aws_benchmark_provenance.py`) | **PASSED** | `167 files`; `All checks passed!` |
| **Mypy Strict** (`mypy --strict src/proofrail`) | `97` source files | **PASSED** | `Success: no issues found in 97 source files`. |
| **Import Linter** (`lint-imports`) | `97` files, `314` dependencies, `3` architectural contracts | **PASSED** | `Contracts: 3 kept, 0 broken`. |
| **Pip Audit** (`pip-audit`) | Virtual environment packages | **0 vulnerabilities** | Local editable `proofrail (0.1.0)` skipped as non-PyPI package. |
| **Alembic Migrations** | `0001_initial_schema` -> `0026_p1_hourly_anchor_scope` | **PASSED** | Verified `0001..0026` against PostgreSQL 16.6 (`proofrail` / `proofrail_test`). |

## 2. Frontend Operator Dashboard Verification Summary (`P1-28`)
| Check | Directory | Result | Notes |
|---|---|---|---|
| **TypeScript Check** (`tsc --noEmit`) | `dashboard/` | **PASSED** | Exit code `0`. |
| **Vitest + React Testing Library** (`vitest run`) | `dashboard/` | **PASSED** | `3 passed (3)` in [App.test.tsx](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/dashboard/src/App.test.tsx). |
| **Production Build** (`vite build`) | `dashboard/` | **PASSED** | Built cleanly (`dist/index.html`, CSS, JS). |

## 3. External Infrastructure & Preflight Probes ([external_infra_validation_result.json](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/docs/external_infra_validation_result.json))
- `python scripts/verify_external_infra.py` evaluated all `9` external integrations strictly (authenticating Linux/Docker/K8s evidence via GitHub API CI run/job/artifact ZIP digests or trusted Ed25519 attestations, strict CNI JSON schema validation, OIDC/STS/EC2/RDS-bound [aws-benchmarks.yml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/.github/workflows/aws-benchmarks.yml) detached signed provenance & raw artifact ZIP retrieval, and trusted signer enforcement on S3 Object Lock), classifying all `9` unprovisioned targets under `blocked_missing_infra` (`passed: []`, `failed: []`, `all_external_verified: false`; exit code `0` default, `1` under `--strict`).
- `python scripts/deployment_preflight.py --namespace proofrail` fails closed until manifests are release-stamped and a cluster with `ClusterIssuer` `proofrail-internal-ca` (`Ready=True`) and valid TLS Secret `proofrail-egress-proxy-tls` is reachable.
- GitHub Actions run IDs, live AWS resource verification outputs, and downloadable CI/benchmark/release artifacts remain unavailable on this host because no `.git` remote, `gh` CLI, AWS OIDC credentials, Docker engine, Linux netns, or Kind/K8s cluster exists locally.
