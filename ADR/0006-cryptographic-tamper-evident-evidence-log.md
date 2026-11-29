# ADR 0006: Cryptographic Evidence Ledger, Privacy & Tamper-Evidence

## Status
Accepted (Amended & Finalized)

## Context
Enterprise compliance (SOC 2, ISO 27001, HIPAA, EU AI Act) and post-incident forensic investigations require verifiable proof of agent proposals, policy decisions, approvals, mutations, and verification probe outcomes.

However, naive ledger architectures create severe regulatory and engineering challenges:
- **GDPR / Privacy Realities:** Cryptographic hashing is pseudonymization, not anonymization under GDPR Article 4(5). If personal data (PII) is hashed into an immutable append-only ledger, data cannot be erased under GDPR Article 17 without breaking the hash chain. Keyed digests are not automatically anonymous.
- **Permanent Raw Data Leakage:** Storing raw network requests, response bodies, and authentication headers in database tables violates data protection principles and PCI-DSS Requirement 3.
- **Silent Redaction Failures:** If a PII scrubber fails on malformed input and silently allows raw data through, compliance guarantees are compromised.
- **Threat Model Limits:** PostgreSQL database triggers protect against application-level SQL injection, but do not prevent database superusers from disabling triggers or altering historical rows.
- **Cryptographic Provider Realities:** Standard AWS KMS does not natively support Ed25519 asymmetric signing keys; provider selection must match actual cloud HSM capabilities.

## Decision
PROOFRAIL implements a **Two-Stream Cryptographic Evidence Architecture** with fail-closed sanitization, external WORM anchoring, and dedicated HSM/Vault signing:

### 1. Two-Stream Evidence Architecture & Retention Rules

| Data Stream | Content | Storage Location | Retention Lifecycle | Data Erasure / Privacy Mechanism |
| :--- | :--- | :--- | :--- | :--- |
| **Stream A: Keyed Cryptographic Wire Digest** | `BLAKE3-MAC(TenantSecret, CanonicalRawPayload)` | `evidence.evidence_records` (PostgreSQL) | Permanent (Immutable Chained Partition) | Pseudonymized digest; cannot be reversed without KMS secret. Contains zero plaintext PII. |
| **Stream B: Sanitized Operational View** | Scrubbed request/response headers and bodies (credit cards masked, secrets replaced) | `execution.actions`, `execution.action_attempts` (PostgreSQL JSONB) | Configurable per tenant (e.g. 90 days to 7 years) | Standard database row deletion or anonymization. |
| **Stream C: Ephemeral Raw Forensic Vault** | Raw unredacted wire payloads encrypted with per-record DEK (AES-256-GCM) | Amazon S3 (Encrypted Bucket) | Ephemeral (Strict 14-day lifecycle expiration) | **Crypto-Shredding:** KMS DEK is destroyed upon erasure request, rendering ciphertext unrecoverable. |

*Compliance Note:* This architecture provides technical controls to enable compliance with GDPR Article 17 and PCI-DSS Requirement 3, but does not confer "automatic compliance," which requires end-to-end customer governance.

### 2. Genuinely Independently Destroyable Per-Record Crypto-Shredding

#### 2.1 The Fallacy of Database-Level Key Zeroing (MVCC, WAL & Backups)
Previous architectures that store wrapped Data Encryption Keys (`wrapped_dek`) in PostgreSQL tables and attempt to "crypto-shred" via SQL:
```sql
UPDATE evidence.ephemeral_vault_keys SET wrapped_dek = 0 WHERE action_id = :id; -- UNSAFE!
```
are **technically flawed and do not guarantee irreversible cryptographic erasure**:
1. **MVCC Heap Dead Tuples:** PostgreSQL's Multi-Version Concurrency Control (MVCC) never overwrites data in place. An `UPDATE` writes a new tuple and marks the old tuple with `t_xmax`. The old tuple containing the valid `wrapped_dek` remains physically readable in the table heap page until an aggressive `VACUUM FULL` rewrites the relation.
2. **Write-Ahead Log (WAL) Archives:** The initial `INSERT` writing `wrapped_dek` is permanently recorded in PostgreSQL WAL files. These WAL segments are streamed to replicas and archived to durable cold storage (e.g., S3 via pgBackRest or WAL-G) with typical retention windows of 30 to 90 days.
3. **Physical & Cloud Backups:** Storage volume snapshots (AWS EBS, Aurora storage clones) and logical dumps (`pg_dump`) retain historical copies of heap pages and WAL records.
4. **Vulnerability:** If the tenant Key Encryption Key (KEK) in KMS/Vault remains active, any party with access to an archived WAL segment, storage snapshot, or backup dump can extract the historical `wrapped_dek`, call `kms:Decrypt(wrapped_dek)`, recover the plaintext DEK, and decrypt the raw payload!

#### 2.2 KMS/Vault-Isolated Per-Record Key Architecture
To guarantee true, irreversible cryptographic erasure without affecting unrelated records:
- **Zero Key Bytes in PostgreSQL:** Neither plaintext DEKs nor wrapped DEKs are EVER stored in PostgreSQL columns, tables, or database WAL.
- **Dedicated Destroyable Key Resource in Key Manager:** Every raw capture payload (Stream C) is encrypted under a dedicated, named key resource provisioned directly inside the Key Management Service:
  - **HashiCorp Vault Transit Engine:** `transit/keys/rec-{tenant_id}-{action_id}`
  - **AWS CloudHSM (via PKCS#11):** Isolated key object created with a unique `CKA_LABEL = "rec-{tenant_id}-{action_id}"`
- **Key Material Isolation:** The cryptographic key material exists **exclusively inside the cryptographic boundary of the HSM/Vault**.
- **PostgreSQL Ephemeral Registry:** The database table `evidence.ephemeral_vault_keys` stores strictly non-secret operational metadata:
  ```sql
  INSERT INTO evidence.ephemeral_vault_keys 
  (tenant_id, action_id, attempt_number, kms_key_path, s3_uri, iv, auth_tag, expires_at)
  VALUES (:tenant_id, :action_id, :attempt_number, :kms_key_path, :s3_uri, :iv, :auth_tag, clock_timestamp() + INTERVAL '14 days');
  ```

#### 2.3 Two-Stage Erasure Semantics, S3 Storage Invariants & Verifiable Receipt Specification
When a GDPR Article 17 Right to Erasure request or automated 14-day expiration triggers for `action_id`:

1. **Vault Transit Configuration & Required Deletion Semantics:**
   - In HashiCorp Vault Transit Engine, keys are created by default with `deletion_allowed = false` to protect against accidental loss.
   - PROOFRAIL provisioning automation explicitly configures per-record ephemeral keys with `deletion_allowed: true`:
     ```http
     POST /v1/transit/keys/rec-{tenant_id}-{action_id}/config
     {"deletion_allowed": true}
     ```
   - Active-system destruction is executed via:
     ```http
     DELETE /v1/transit/keys/rec-{tenant_id}-{action_id}
     ```
   - Vault unlinks and removes the key material from the active memory keyring and underlying integrated Raft storage backend.

2. **S3 Versioning, Object Lock, Replication & Historical Versions:**
   - **S3 Versioning Hazard:** If S3 bucket versioning is enabled, issuing a standard `DeleteObject` only writes a Delete Marker; all historical non-current object versions remain physically readable.
     *Enforced Storage Policy:* The ephemeral raw captures bucket must either have versioning disabled, or the deletion worker must issue `DeleteObject` explicitly specifying the exact `VersionId` for every version, paired with an S3 Lifecycle Rule:
     ```json
     {
       "Rules": [{
         "ID": "PurgeEphemeralNoncurrentVersions",
         "Status": "Enabled",
         "NoncurrentVersionExpiration": {"NoncurrentDays": 14},
         "ExpiredObjectDeleteMarker": true
       }]
     }
     ```
   - **S3 Object Lock Compliance Mode Boundary:** Stream C ephemeral raw captures MUST NEVER be placed under Compliance Mode Object Lock that outlasts 14 days. S3 Compliance Mode WORM is strictly reserved for Stream A Merkle root manifests.
   - **Cross-Region Replication (CRR):** S3 replication rules must enable Delete Marker Replication (`Status: "Enabled"`) so deletions propagate to backup buckets.

3. **Vault Raft Snapshots & Disaster Recovery Backup Implications:**
   - **Operational Reality:** Vault periodic Raft snapshots (`vault operator raft snapshot save`) capture the entire encrypted storage volume at a point in time.
   - If a Raft snapshot was captured *prior* to key deletion, the encrypted key material exists within that historical snapshot (encrypted under Vault's master unseal key).
   - If an operational disaster requires restoring an older pre-deletion Raft snapshot to a Vault cluster holding the master unseal key, the deleted key material would be restored to active storage.
   - **Rigorous Destruction Guarantee:** PROOFRAIL does **not** claim unconditional mathematical impossibility across historical disaster-recovery archives. Irreversible cryptographic destruction is guaranteed on all **active systems immediately**, and across disaster-recovery backups once the **14-day rolling Vault snapshot retention window** elapses and older snapshots are expunged from cold storage.

4. **Two-Stage Erasure Receipts & Verification Endpoints:**
   PROOFRAIL separates cryptographic erasure reporting into two distinct stages via `GET /api/v1/evidence/{action_id}/shred-status`:

   - **Stage 1: `ACTIVE_SYSTEM_ERASURE_COMPLETE` (Immediately after active deletion):**
     * *Key Endpoint Check:* `GET /v1/transit/keys/rec-{tenant_id}-{action_id}` $\to$ `HTTP 404 Not Found`.
     * *Active Decryption Check:* Explicitly calls `POST /v1/transit/decrypt/...` with ciphertext $\to$ asserts `HTTP 404 / 400 Bad Request` ("key not found").
     * *S3 Object Check:* S3 `HeadObject` on ciphertext $\to$ asserts `HTTP 404 NoSuchKey`.
     * *Audit Ledger Check:* Stream A BLAKE3-MAC hash chain confirmed unbroken ($H_{i-1} \to H_i$).
     * *Receipt Emitted:* Signed cryptographic receipt with `erasure_stage: "ACTIVE_SYSTEM_ERASURE_COMPLETE"`, `historical_backups_purged: false`, `backup_retention_expiry_at: "<T + 14d>"`.

   - **Stage 2: `PERMANENT_CRYPTOGRAPHIC_DESTRUCTION` (Final completion condition):**
     * Achieved when time $T_{\text{current}} \ge T_{\text{erasure}} + 14\text{ days}$.
     * Every pre-deletion Vault Raft snapshot, database WAL archive, and EBS snapshot has elapsed beyond retention and been expunged.
     * *Receipt Emitted:* Final signed cryptographic receipt with `erasure_stage: "PERMANENT_CRYPTOGRAPHIC_DESTRUCTION"`, `historical_backups_purged: true`.

5. **Database Audit Update:**
   PostgreSQL metadata is updated:
   ```sql
   UPDATE evidence.ephemeral_vault_keys
   SET erasure_stage = 'ACTIVE_SYSTEM_ERASURE_COMPLETE',
       is_shredded = TRUE,
       active_erasure_at = clock_timestamp(),
       kms_key_path = 'SHREDDED'
   WHERE tenant_id = :tenant_id AND action_id = :action_id;
   ```

6. **Preservation of Tenant KEK and Unrelated Records:**
   - Because each record possesses an isolated named key in Vault, deleting `rec-{tenant_id}-{action_id}` has zero effect on the tenant root KEK (`transit/keys/tenant-{tenant_id}-root`) or any other record's key (`rec-{tenant_id}-{other_action_id}`). Unrelated records remain fully decryptable.

### 3. Fail-Closed Redaction Policy
PROOFRAIL strictly forbids silent pass-through of unredacted data:
- If the PII/secret sanitizer encounters an unparseable payload, regex timeout, or encoding failure:
  1. The operational payload is **NOT** written to PostgreSQL JSONB.
  2. The database JSONB field is set to:
     ```json
     {"error": "REDACTION_FAILED_PAYLOAD_QUARANTINED", "timestamp": "..."}
     ```
  3. The raw capture is written to Stream C *only if* KMS encryption succeeds; otherwise, it is dropped.
  4. A high-priority P0 security alert is emitted.

### 3. Reconciled Database Schema
Permanent tables (`execution.actions`, `execution.action_attempts`) **NEVER** store unredacted raw requests or responses:
- `sanitized_request JSONB`
- `sanitized_response JSONB`
- `sanitized_request_headers JSONB`
- `sanitized_response_headers JSONB`
- `wire_payload_digest VARCHAR(64) NOT NULL` (Keyed BLAKE3-MAC)
- `ephemeral_vault_uri VARCHAR(1024)` (S3 pointer to KMS-encrypted temporary vault)

### 4. High-Throughput Micro-Batch Committers
To eliminate tenant-level lock contention on the sequential hash chain:
- Active workflows record signed event descriptors into an unchained staging table (`evidence.pending_events`).
- A background micro-batch committer running at 100ms intervals acquires the tenant lock once, sequences the batch into the chained `evidence.evidence_records` table, and commits the updated parent hash.

### 5. Ed25519 Signing Provider, Key Lifecycle & Verification

#### Supported Signing Providers
Because standard AWS KMS does not support Ed25519, PROOFRAIL defines an explicit provider configuration:
1. **Primary Cloud-Agnostic Provider:** **HashiCorp Vault Transit Engine** (Key type: `ed25519`).
2. **Dedicated Cloud HSM Providers:** **AWS CloudHSM** via PKCS#11 (`CKM_EDDSA`) or **Google Cloud KMS** (`EC_SIGN_ED25519`).
3. **AWS KMS Fallback Configuration:** If standard AWS KMS is mandated without CloudHSM/Vault, PROOFRAIL configures **`ECC_NIST_P256`** with **`ECDSA_SHA_256`** as the supported signing algorithm.

#### Cryptographic Lifecycle Operations
- **Signing Procedure:**
  1. Every 1 hour, background activity computes Merkle tree across sealed evidence records.
  2. The Merkle root hash is transmitted to the Vault/HSM transit endpoint (`/v1/transit/sign/proofrail-ledger-key`).
  3. Vault/HSM signs the root using the isolated private key and returns a detached Ed25519 signature.
  4. The signed manifest is exported to **Amazon S3 Object Lock in COMPLIANCE Mode**.
- **Verification Procedure:**
  1. Offline verification CLI `proofrail-verify` downloads the tenant's public key (RFC 8032 format).
  2. Verifier parses the manifest, recomputes the Merkle tree from downloaded receipts, and verifies:
     `ed25519_verify(public_key, merkle_root_digest, signature) == TRUE`.
- **Key Rotation Procedure:**
  - Automated annual rotation in Vault (`vault write -f transit/keys/proofrail-ledger-key/rotate`).
  - Existing signatures remain verifiable using historical key versions (`proofrail-ledger-key/v1`, `v2`).
  - Anchor records store `key_version` alongside the signature.
- **Compromise Recovery Procedure:**
  1. If private key compromise is suspected, administrator invokes emergency archive in Vault (`min_decryption_version`).
  2. A new signing key version is generated immediately.
  3. A signed cryptographic Revocation Certificate is published to public transparency logs (Sigstore Rekor).
  4. All unsealed records are re-anchored under the new key version. Previously written S3 WORM records remain immutable at their original write timestamps.

### 6. Post-Erasure Verification Capabilities
- **What Remains Verifiable:** Mathematical chain continuity ($H_{i-1} \to H_i$), Merkle inclusion proofs, platform digital signatures, and proof that *an* action occurred at timestamp $T$.
- **What Cannot Be Verified:** The deleted plaintext payload cannot be reconstructed from the hash digest. If a disputed payload is provided by a third party, it can be mathematically confirmed or refuted by rehashing with the tenant secret.

## Consequences

### Positive
- Transparent, operational cryptographic provider selection avoiding non-existent AWS KMS Ed25519 configurations.
- Enforces fail-closed sanitization: malformed payloads cannot leak into operational logs.
- Fulfills GDPR Article 17 technical enablement via crypto-shredding while preserving hash chain integrity.

### Negative / Trade-offs
- Using Ed25519 requires deploying HashiCorp Vault, AWS CloudHSM, or GCP Cloud KMS rather than basic AWS KMS.
