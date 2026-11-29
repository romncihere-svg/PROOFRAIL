# PROOFRAIL Production Deployment, Secrets, WORM Storage & Disaster Recovery Runbook

## 1. Deployment Artifacts
- **Application, Worker & Proxy Image:** [Dockerfile](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/Dockerfile) (`proofrail.main:app`, standalone proxy `proofrail.egress.proxy:app`, `proofrail-worker`, `proofrail-mcp`; non-root UID `10001`, healthcheck `/healthz`).
- **Automated Release Image Workflow (`P0-31`):** [.github/workflows/release.yml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/.github/workflows/release.yml) builds multi-stage image, runs Trivy CVE gating (`CRITICAL,HIGH`), pushes to GHCR with authorized credentials, records `IMAGE_DIGEST.txt`, stamps real SHA-256 digests across core pods via [stamp_k8s_image_digest.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/scripts/stamp_k8s_image_digest.py), and attests build provenance. Pre-release manifests omit fake digests (`UNPUBLISHED_STAMP_VIA_RELEASE_WORKFLOW`) and fail `stamp_k8s_image_digest.py --verify-only` cleanly.
- **Operator UI Container:** [dashboard/Dockerfile](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/dashboard/Dockerfile) (Vite React 18 build behind `nginx:1.27-alpine` on port `8080` with CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy`).
- **Kubernetes Workloads, Dependencies & Policies (`P0-24`, `P0-32`, `P0-36`):** All under `namespace: proofrail`, verified via [test_k8s_manifest_consistency.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/tests/unit/test_k8s_manifest_consistency.py):
  - [deploy/k8s/proofrail-deployments.yaml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/deploy/k8s/proofrail-deployments.yaml) (`Namespace`, `proofrail-api`, TLS-terminated `proofrail-egress-proxy` `:8443` mounting Secret `proofrail-egress-proxy-tls` read-only at `/etc/proofrail/tls` with `defaultMode: 0400` and explicit `tls.crt`/`tls.key` matching Uvicorn flags, `proofrail-worker` with `/readyz`/`/livez` on `:8081` and Temporal connectivity env vars, dual-stack Services, PDB).
  - [deploy/k8s/proxy-tls-certificate.yaml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/deploy/k8s/proxy-tls-certificate.yaml) (`cert-manager.io/v1` `Certificate` issuing short-lived SAN TLS certificates for `proofrail-egress-proxy.proofrail.svc.cluster.local` into Secret `proofrail-egress-proxy-tls` without committing keys or certificates to Git).
  - [deploy/k8s/dependencies.yaml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/deploy/k8s/dependencies.yaml) (`proofrail-postgres` `:5432`, `proofrail-redis` `:6379`, `proofrail-temporal` `:7233` gRPC; replaceable with managed ExternalName Services).
  - [deploy/k8s/network-policy-worker.yaml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/deploy/k8s/network-policy-worker.yaml) (egress limited strictly to DNS `:53`, Postgres `:5432`, Redis `:6379`, Temporal gRPC `:7233`, and Egress Proxy `:8443`; zero internet egress).
  - [deploy/k8s/network-policy-proxy.yaml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/deploy/k8s/network-policy-proxy.yaml) (ingress only from worker `:8443`; egress excludes all private/link-local/IMDS IPv4+IPv6 CIDRs, restricted to TCP `:443`).
- **Dual-Stack Cilium & Linux CI Validation (`P0-33`, `P1-30`):** [.github/workflows/ci.yml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/.github/workflows/ci.yml) executes `linux-netns-and-docker-isolation` (`--mode netns`, `--mode docker`) and `k8s-dual-stack-cilium-isolation` (Kind `ipFamily: dual` + Cilium `ipv6.enabled=true`, failing if either IPv4 or IPv6 untested and preserving counters/verdicts/logs as artifacts).

## 2. Proxy TLS Secret Provisioning, Required `proofrail-internal-ca` ClusterIssuer & Preflight (`P0-36`, `P0-42`)
1. **Required Cluster Prerequisite — `proofrail-internal-ca` ClusterIssuer:**
   - Before applying [proxy-tls-certificate.yaml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/deploy/k8s/proxy-tls-certificate.yaml), the cluster administrator MUST provision the cluster-wide cert-manager `ClusterIssuer` named **`proofrail-internal-ca`** backed by PROOFRAIL's internal PKI / Vault PKI CA and wait until its status condition reports `Ready=True`:
     ```bash
     kubectl get clusterissuer proofrail-internal-ca
     # Expected: NAME=proofrail-internal-ca, READY=True
     ```
2. **Never commit `tls.crt` or `tls.key` to Git.** Provision `proofrail-egress-proxy-tls` using either:
   - Automated `cert-manager` (`kubectl apply -f deploy/k8s/proxy-tls-certificate.yaml` targeting `ClusterIssuer: proofrail-internal-ca`), OR
   - Manual out-of-band Secret creation from a secure Vault/PKI issuer (for air-gapped clusters where cert-manager is managed externally):
     ```bash
     kubectl -n proofrail create secret tls proofrail-egress-proxy-tls \
       --cert=/run/secrets/proxy/tls.crt \
       --key=/run/secrets/proxy/tls.key
     ```
3. **Mandatory Pre-Deployment TLS Preflight Check (`deployment_preflight.py`):**
   - Run [deployment_preflight.py](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/scripts/deployment_preflight.py) prior to deploying or rolling out workloads:
     ```bash
     python scripts/deployment_preflight.py --namespace proofrail
     ```
   - Preflight fails closed (exit code `1`) unless:
     1. Manifest image digests are real SHA-256 pins and `/etc/proofrail/tls` read-only Secret mount is intact,
     2. `ClusterIssuer` `proofrail-internal-ca` exists and reports `Ready == "True"`,
     3. cert-manager `Certificate` `proofrail-egress-proxy-tls` exists in namespace `proofrail` and reports `Ready == "True"`, and
     4. Secret `proofrail-egress-proxy-tls` exists with non-empty valid X.509 `tls.crt` and matching private key `tls.key` (never expired, public keys verified to match).
4. **Certificate Rotation:**
   - With `cert-manager`, renewal triggers automatically `360h` (15 days) before expiry per `renewBefore: 360h`.
   - When rotating manually (`kubectl create secret tls ... --dry-run=client -o yaml | kubectl apply -f -`), reload the proxy Deployment so Uvicorn re-reads `/etc/proofrail/tls/tls.key` and `/etc/proofrail/tls/tls.crt`:
     ```bash
     kubectl -n proofrail rollout restart deployment/proofrail-egress-proxy
     kubectl -n proofrail rollout status deployment/proofrail-egress-proxy
     ```
   - Ensure `proofrail-worker` mounts the matching internal CA bundle (`ca.crt`) or updated `EGRESS_PROXY_CA_CERT_PATH` before cutover so worker-to-proxy TLS handshakes remain uninterrupted during PodDisruptionBudget-guarded rolling updates (`minAvailable: 1`).

## 3. Fail-Closed Runtime & Committer Reliability Requirements (`P0-20`–`P0-27`, `P1-34`)
1. `CREDENTIAL_AUTHORITY_BACKEND=vault_http` over HTTPS with Bearer token and startup health check.
2. `EVIDENCE_SIGNER_BACKEND=external_http_kms` over HTTPS with verified TLS and externally provisioned `EVIDENCE_TRUSTED_PUBLIC_KEYS`.
3. `S3_WORM_BUCKET` in Object Lock `COMPLIANCE` mode + `S3_EPHEMERAL_BUCKET` + HTTPS `STREAM_C_KMS_URL` & `STREAM_C_KMS_KEY_ID`.
4. `OTEL_EXPORTER_OTLP_ENDPOINT` over `https://` with `OTEL_EXPORTER_VERIFY_TLS=true` when `OTEL_ENABLED=true`.
5. `EGRESS_PROXY_URL=https://proofrail-egress-proxy.proofrail.svc.cluster.local:8443/egress/v1` and `TEMPORAL_ENABLED=true`.
6. **Evidence Committer Observability (`P1-34`):** Discovery failures increment `proofrail_evidence_discovery_failures_total` & `proofrail_evidence_discovery_consecutive_failures`, alert via `ProofrailEvidenceDiscoveryFailing` in [alerts.yml](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/deploy/observability/alerts.yml), degrade `/health/evidence` & `/readyz` (`HTTP 503` after threshold), and track durable hourly schedules via `evidence.merkle_anchors.anchor_scope='HOURLY'` (`0026_p1_hourly_anchor_scope`).

## 4. External Verification Gate (`P0-35`, `P0-37`), Offline Verify & Failover
```bash
python scripts/verify_external_infra.py --strict
proofrail-verify receipt.json --trusted-keys trusted_keys.json --json
python scripts/failover_recovery.py
```
See [EXTERNAL_INFRASTRUCTURE_VALIDATION.md](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/docs/EXTERNAL_INFRASTRUCTURE_VALIDATION.md) and [BENCHMARK_REPORT.md](file:///c:/Users/axial/OneDrive/Desktop/Project/PROOFRAIL/docs/BENCHMARK_REPORT.md).
