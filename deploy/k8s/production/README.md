# PROOFRAIL production Kubernetes overlay

This overlay is the production workload profile. It deliberately **does not** include
`deploy/k8s/dependencies.yaml`: PostgreSQL, Redis, and Temporal must be managed,
multi-zone services (or Temporal Cloud), not single-replica in-cluster demo Deployments.

## Required cluster components

Install and configure these before applying the overlay:

1. Kubernetes cluster with at least three schedulable worker nodes across at least two
   availability zones, Cilium with FQDN policy support, metrics-server, AWS Load Balancer
   Controller, an internet-facing ALB, AWS WAF, DNS, and an ACM certificate for the API.
2. External Secrets Operator and a Ready `ClusterSecretStore` named
   `proofrail-production`. Its workload identity must have read-only access to exactly
   the production secret object below.
3. cert-manager and a Ready `ClusterIssuer` named `proofrail-internal-ca`, backed by
   your organization PKI. Do not commit CA private keys.
4. Managed PostgreSQL 16+, Redis 7.2+, and Temporal (or Temporal Cloud), with multi-zone
   failover, encryption at rest, TLS in transit, private network connectivity, monitoring,
   point-in-time recovery, and tested restore procedures.
5. S3 WORM bucket with Object Lock enabled and default COMPLIANCE retention; separate
   ephemeral S3 bucket with lifecycle/version cleanup; Vault/KMS endpoints and an external
   Ed25519 evidence signer; an HTTPS OTLP collector.

## Public API ingress

The overlay intentionally does not guess your public domain or ACM/WAF ARNs. Copy
`deploy/k8s/production/platform/ingress.example.yaml`, replace the three
`REPLACE_WITH_...` values, and apply it after installing AWS Load Balancer Controller.
Create the DNS record for the resulting ALB hostname. The live preflight requires an
Ingress named `proofrail-api`, a matching TLS host, a provisioned load-balancer address,
and non-placeholder ACM certificate and WAF ARNs for ALB ingress.

## Platform prerequisites

Install External Secrets Operator with an IRSA-enabled ServiceAccount in the `external-secrets`
namespace. Grant its role read-only access to exactly the three Secrets Manager objects below,
then copy and apply `platform/cluster-secret-store.example.yaml` after setting the correct
AWS region and ServiceAccount identity. Do not grant broad Secrets Manager access.

Install cert-manager, provision your internal CA certificate and private key as Secret
`proofrail-internal-ca` in the `cert-manager` namespace, then apply
`platform/cluster-issuer.example.yaml`. Keep the CA private key outside this repository.

Install AWS Load Balancer Controller with its least-privilege IAM role and configure the
WAFv2 ACL and ACM certificate before applying the public API ingress example.

## Secret contract

The ExternalSecret reads a JSON object at `proofrail/production/runtime` from the
`proofrail-production` ClusterSecretStore and materializes it as Kubernetes Secret
`proofrail-secrets`. Supply these keys (values are never stored in this repository):

- Application: `SECRET_KEY`, `INTERNAL_AUTH_KEY_ID`, `INTERNAL_AUTH_SECRET`,
  `DEFAULT_TENANT_ID` (literal `null`, disabling the development tenant fallback),
  `CORS_ALLOWED_ORIGINS`.
- Database: `DATABASE_PASSWORD`, `MIGRATION_PASSWORD`, `AUTH_DATABASE_PASSWORD`,
  `RECOVERY_DATABASE_PASSWORD`, `DISPATCHER_DATABASE_PASSWORD`,
  `PROXY_DATABASE_PASSWORD`, `DATABASE_URL`, `DATABASE_SYNC_URL`,
  `MIGRATION_DATABASE_URL_OVERRIDE`, `AUTH_DATABASE_URL_OVERRIDE`,
  `RECOVERY_DATABASE_URL_OVERRIDE`, `DISPATCHER_DATABASE_URL_OVERRIDE`,
  `PROXY_DATABASE_URL_OVERRIDE`.
- Redis and Temporal: `REDIS_URL` (must use `rediss://` with certificate verification),
  `REDIS_PASSWORD`, `TEMPORAL_HOST` (TLS-enabled endpoint), and optional
  `TEMPORAL_API_KEY`. The production overlay sets `TEMPORAL_TLS_ENABLED=true` and
  mounts the client certificate/key/CA paths into API and worker pods.
- Vault credential authority: `CREDENTIAL_AUTHORITY_URL`, `CREDENTIAL_AUTHORITY_TOKEN`.
- Evidence signing: `EVIDENCE_SIGNER_URL`, `EVIDENCE_SIGNER_TOKEN`,
  `EVIDENCE_SIGNER_KEY_VERSION`, `EVIDENCE_TRUSTED_PUBLIC_KEYS`.
- Evidence storage and shredding: `S3_WORM_BUCKET`, `S3_WORM_RETENTION_DAYS`,
  `S3_EPHEMERAL_BUCKET`, `STREAM_C_KMS_URL`, `STREAM_C_KMS_TOKEN`,
  `STREAM_C_KMS_KEY_ID`.
- Telemetry: `OTEL_EXPORTER_OTLP_ENDPOINT` (HTTPS).

A second ExternalSecret reads `proofrail/production/temporal-mtls` and creates
`proofrail-temporal-client-tls`. That remote JSON object must contain PEM values
`tls.crt`, `tls.key`, and `ca.crt`. API and worker pods mount this Secret read-only;
the runtime uses the client certificate/key and CA bundle for verified Temporal mTLS.
Rotate this certificate through the secret manager and restart workloads after rotation.

A third ExternalSecret reads `proofrail/production/ghcr-pull` and creates the
`proofrail-ghcr-pull` `kubernetes.io/dockerconfigjson` Secret. Store a fine-scoped GHCR
credential with read:packages permission there; its JSON property `.dockerconfigjson`
must contain the Docker config JSON string with an `auths.ghcr.io` credential entry. It
is mounted as an imagePullSecret by all three workloads. Rotate it before expiry. The
live preflight checks the registry entry exists without printing the credential.

Production Cilium egress rules permit managed dependencies only on their expected DNS
suffixes and ports: RDS (`**.rds.amazonaws.com:5432`), ElastiCache
(`**.cache.amazonaws.com:6379`), Temporal Cloud (`**.tmprl.cloud:7233`), internal
private managed services (`**.internal` on 5432/6379/7233/443/8200/4317), and AWS S3/KMS endpoints
on 443. If your provider uses different DNS suffixes, update the Cilium policy with the
exact approved endpoint names before deployment; do not replace these rules with wildcard
internet access.

All PostgreSQL URLs must use the `ssl=verify-full` asyncpg / psycopg TLS mode and the
real managed database DNS name (not the in-cluster service alias). For private CA roots,
provision the CA trust bundle into the image/runtime trust store before deployment.
Do not put credentials in URLs in Git; URLs belong only in the secret manager.

The database URLs are deliberately separate for the application, auth, recovery,
dispatcher, proxy, and migration roles. Never reuse a privileged migration credential
for runtime services. The config validator checks that role passwords are distinct.

## Release and deployment

1. Publish a release image by pushing a `vX.Y.Z` tag. The release workflow scans the
   image, pushes it to GHCR, captures its real OCI digest, and stamps the digest into
   the release artifact. The `production` overlay is included in that artifact.
2. Configure repository/environment variables `AWS_REGION`, `EKS_CLUSTER_NAME`,
   and `AWS_DEPLOY_ROLE_ARN` (or adapt the deployment workflow for another provider).
   Configure the production GitHub Environment with required reviewers and protection
   rules before allowing deployments.
3. Ensure the External Secrets store and cert-manager ClusterIssuer are Ready, then run
   the `Deploy PROOFRAIL production` workflow with the exact release tag.
4. The workflow applies the stamped artifact, waits for API/proxy/worker rollouts, and
   runs live preflight checks for Cilium agents/operator, managed-egress policies, multi-zone
   nodes, HPA metrics, ExternalSecrets, Temporal mTLS, GHCR pulls, and the public ALB/WAF/TLS
   ingress. It does not create AWS accounts, databases, Vault, KMS,
   PKI, S3 buckets, or Kubernetes clusters for you.

## Operational gates

- Do not route production traffic until a real ingress/load balancer, DNS, WAF, TLS
  certificate, and rate limits are configured.
- Enable database TLS verification, Redis TLS verification, and Temporal TLS/mTLS.
  The API readiness check and worker now share the TLS-aware Temporal client helper;
  production configuration fails closed if Temporal is enabled without TLS and either
  an API key or a client certificate/key pair.
- Run `python scripts/verify_external_infra.py --strict` from a controlled Linux runner
  with production secret-manager/AWS/Vault/KMS credentials, Docker, kubectl, kind, and a
  GitHub token with Actions read access. The CI workflow now publishes
  `linux-netns-docker-provenance` and `k8s-dual-stack-cilium-provenance` artifacts; download
  them from the same successful CI run and set `PROOFRAIL_NETNS_PROVENANCE`,
  `PROOFRAIL_DOCKER_PROVENANCE`, and `PROOFRAIL_K8S_PROVENANCE` to the corresponding JSON
  file paths. Set `PROOFRAIL_AWS_PROVENANCE_PATH` to the detached AWS benchmark provenance
  file and `OTEL_COLLECTOR_VERIFY_URL` to the collector's trace lookup endpoint. The
  verifier checks the exact GitHub workflow run, successful job, artifact ID, artifact ZIP
  digest, and member digest through the GitHub API. Its default repository is
  `romncihere-svg/PROOFRAIL`. All nine external integration checks must pass.
- Verify encrypted backups and complete a restore drill; test Redis failover and Temporal
  namespace/task-queue recovery; document RPO/RTO and on-call escalation.
- Keep `production_ready=false` until the live preflight, external-infrastructure
  verification, security review, restore drill, and canary acceptance all pass.
