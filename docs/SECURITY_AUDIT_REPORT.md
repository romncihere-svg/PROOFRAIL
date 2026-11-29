# PROOFRAIL Security Audit & Remediation Report (`P0-20` – `P1-28`)

**Audit Date:** 2026-11-27  
**Scope:** Application codebase (`src/proofrail`), PostgreSQL migrations (`0001`–`0025`), API & MCP authentication/authorization, egress proxy, HITL approvals, external KMS/WORM boundaries, frontend operator dashboard session handling, and dependency inventory.

---

## 1. Security Controls Verified Across Initial & Final Remediations

1. **Production Evidence Signer Separation (`P0-20`) — [evidence/signers.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/evidence/signers.py)**
   - Staging/production strictly forbid local Ed25519 signers and never derive signing material from `SECRET_KEY` or `ledger_hmac_secret`.
   - Enforces `ExternalHttpKmsEvidenceSigner` over HTTPS with verified TLS, Bearer authentication, external `evidence_trusted_public_keys` mapping, revoked-key checks, rotation validation, and startup `/health` + `/public-key` consistency probes.
2. **S3 WORM Object Lock `COMPLIANCE` Mode (`P0-21`) — [evidence/storage.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/evidence/storage.py)**
   - `S3WormArchive` validates `ObjectLockEnabled == 'Enabled'` and `DefaultRetention.Mode == 'COMPLIANCE'`, uploads with `ObjectLockMode='COMPLIANCE'`, and performs post-upload `get_object_retention` and `head_object` checks before returning an `s3://` URI.
   - `LocalWormArchive` fails closed if instantiated under staging/production.
3. **Stream C KMS + S3 Ephemeral Vault (`P0-22`) — [evidence/shredding.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/evidence/shredding.py)**
   - Staging/production require external HTTPS `HttpKmsKeyManager` and `S3EphemeralStore`; zero DEKs or wrapped keys are written to local disk outside development/testing.
   - Expired records (`expires_at <= now`) fail closed with HTTP `410 Gone` (`PayloadShreddedError`), and `enforce_retention_policy()` destroys KMS keys, deletes S3 ciphertext, and records `permanent_destruction_at` post backup retention.
4. **Offline Trust-Anchored Receipt Verification (`P0-23`) — [cli/verify.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/cli/verify.py)**
   - `proofrail-verify` refuses embedded-only `bundle.public_key_pem` by default and requires externally supplied `--trusted-key-pem` or `--trusted-keys` JSON trust manifest (plus `--revoked-key-versions`), signed Merkle anchors, valid Ed25519 signatures, contiguous chains, and per-record Merkle inclusion proofs.
5. **MCP Authentication & Tenant Resource Boundary (`P0-25`) — [mcp/server.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/mcp/server.py)**
   - Removed raw `api_key` arguments from LLM tool signatures; authenticates strictly via transport headers (`Authorization: Bearer` / `X-API-Key`), bound session key / `PROOFRAIL_MCP_API_KEY`, and fail-closed `_McpHttpAuthMiddleware` (`HTTP 401`).
   - Both `proofrail://policies/active` and `proofrail://policies/{tenant_id}` validate tenant membership from the authenticated principal (`TenantIsolationError` / `AuthorizationError`).
6. **Dashboard Session Hardening & CSRF Guard (`P1-28`) — [dashboard/src/App.tsx](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/dashboard/src/App.tsx), [api/routes/auth.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/api/routes/auth.py), [api/middleware.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/src/proofrail/api/middleware.py)**
   - Eliminated `localStorage` JWT persistence; uses `POST /api/v1/auth/login` (`HttpOnly; SameSite=Strict` cookie + short-lived in-memory session expiry countdown), explicit `POST /api/v1/auth/logout` revocation, middleware CSRF header enforcement (`HTTP 403` on missing `X-Requested-With`/`X-Tenant-ID`/`application/json` on cookie-backed mutations), and restrictive CSP headers in HTML and nginx.
7. **Database Trust Boundaries (`0001`–`0025`)**
   - Forced RLS across all 25 tenant-owned tables (`migrator_select_pending_events` and `evidence.discover_pending_evidence_tenants` added in `0025` for `proofrail_recovery` discovery while keeping `proofrail_app` completely isolated).

---

## 2. Production Sign-Off Caveats

Before production traffic cutover, infrastructure operators must provision live HashiCorp Vault / KMS signing and DEK endpoints, AWS S3 Object Lock (`Compliance`) buckets, verified OTLP TLS collector certificates, and run Linux netns/Kind CNI CI checks in an Ubuntu + Docker/Kubernetes environment.
