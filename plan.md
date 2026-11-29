# PROOFRAIL Final Remediation & Validation Plan

1. **P0-20 — Production Evidence Signer Integration**:
   - Extend `Settings` (`config.py`) with `evidence_signer_backend`, `evidence_signer_url`, `evidence_signer_token`, `evidence_signer_ca_cert_path`, `evidence_signer_key_version`, `evidence_trusted_public_keys`, `stream_c_kms_url`, `stream_c_kms_token`, `otel_exporter_ca_cert_path`, `otel_exporter_verify_tls`.
   - Enforce environment-aware `get_evidence_signer()`, fail-closed startup & sign verification, reject local/HMAC-derived signers in staging/production, support key rotation & health checks.
2. **P0-21 — Actual S3 WORM Storage**:
   - Implement real `boto3` S3 Object Lock Compliance uploads (`head_bucket`, `get_object_lock_configuration`, `put_object(..., ObjectLockMode='COMPLIANCE')`, `get_object_retention` verification before returning `s3://...`).
   - Fail closed in staging/production when S3 WORM is unavailable; keep local filesystem archive strictly for development/testing.
3. **P0-22 — Stream C External KMS & S3 Ephemeral Storage**:
   - Implement `HttpKmsKeyManager` + `S3EphemeralBlobStore` using external KMS wrap/unwrap/destroy & S3 put/get/delete + expiry/backup-retention enforcement.
   - Prohibit local DEK/ciphertext storage outside development/testing and fail closed on unreachable KMS/S3.
4. **P0-23 — Trusted Offline Evidence Verification**:
   - Require independently supplied trusted public keys / key manifest in `proofrail-verify` & `verify_receipt_bundle`, enforce anchors, signatures, inclusion proofs, and key-version rotation checks.
5. **P0-24 — Kubernetes & Standalone Proxy App**:
   - Expose `app = create_proxy_app()` in `src/proofrail/egress/proxy.py`.
   - Align all K8s manifests to `namespace: proofrail`, port `8443`, `EGRESS_PROXY_URL`, immutable SHA-256 digests, and add automated YAML + worker-proxy consistency tests.
6. **P0-25 — MCP Tenant Authorization**:
   - Enforce strict transport/session API-key & permission authentication on ALL MCP tools & `proofrail://policies` resources; never trust `tenant_id` from resource URI; support header/session auth without exposing keys in tool args.
7. **P1-26 — Durable Evidence Batch Committer & Hourly Merkle Root**:
   - Migration `0025`: `evidence.discover_pending_evidence_tenants` + advisory-lock concurrency safety; integrate `EvidenceBatchCommitter` + drain into `main.py` lifespan + hourly Merkle root sealing.
8. **P1-27 — OpenTelemetry & Prometheus**:
   - Require TLS OTLP in staging/production without console fallback; start OTel in `main.py`; wire ASGI tracing + Prometheus metrics across API, approval, verification, quarantine, recovery.
9. **P1-28 — Dashboard Production Security**:
   - Remove JWT from `localStorage`; add short-lived login + HttpOnly cookie + memory session + `/auth/logout` + CSP headers (`index.html` & nginx) + comprehensive Vitest security/feature tests.
10. **P1-29 & P1-30 — H-4 Benchmark & Linux CI Validation**:
    - Implement H-1..H-4 including pure BLAKE3 1KB digest/sec benchmark (`>= 50k/s` target); clearly separate local from AWS `c6i.xlarge`/Aurora instructions.
    - Add real Linux netns, Docker, and Kind+CNI jobs to `.github/workflows/ci.yml` failing on unexecuted checks and saving firewall counters as artifacts.
11. **Final Audit & Verification**:
    - Re-run all tests (`pytest`, `vitest`, `mypy --strict`, `ruff`, `lint-imports`, `pip-audit`, `alembic` `0001`–`0025`), build clean identical release ZIPs, and report status strictly by category.
