# PROOFRAIL Production Readiness Runbook

**Status: NOT PRODUCTION READY.** This document is an operator runbook and acceptance checklist. It does not assert that cloud infrastructure exists or that a deployment has occurred.

## Verified repository baseline

- Repository: `romncihere-svg/PROOFRAIL`
- Baseline commit: `1f92f79c9e569ef6c229ecf9419605d3153918d2`
- CI workflow run: [47156459629](https://github.com/romncihere-svg/PROOFRAIL/actions/runs/47156459629)
- The run completed successfully with six jobs: backend, dashboard, Linux network namespace/Docker isolation, dual-stack Kubernetes/Cilium isolation, production manifest validation, and verified release bundle packaging.
- The run's backend job included formatting, Ruff, strict mypy, import-linter, pip-audit, migration bootstrap through migration 0026, and the complete backend test suite.
- The run produced Linux/Docker and Kubernetes/Cilium evidence artifacts plus provenance manifests.
- The release readiness artifact explicitly records `production_deployed=false` and `production_ready=false`.

CI proves the checks executed in that workflow environment. It does not prove live AWS, Vault, managed database, DNS, WAF, KMS, S3 Object Lock, restore, or on-call readiness.

## Release identity and deployment boundary

Production deployment is gated by `.github/workflows/deploy-production.yml`. It requires a previously published semantic-version tag and a successful image-publish workflow for the exact tag commit. The workflow deploys the immutable image digest from the release artifact, not a mutable `latest` tag.

No release tag or published release artifact was present during this audit. Therefore there is currently no verified release candidate to deploy. Do not dispatch the production deployment workflow until a release tag has been created by the release process and all external acceptance gates below are met.

## External infrastructure prerequisites

Provision these in a dedicated production AWS account/VPC (or deliberately adapt the workflow and manifests for another provider). Use a written budget and approval before creating billable resources.

### 1. Kubernetes and network edge

- EKS cluster with at least three Ready worker nodes across at least two availability zones.
- Cilium installed and healthy on every node, with FQDN policy support.
- Metrics Server and working HPA metrics.
- AWS Load Balancer Controller, internet-facing ALB, AWS WAFv2 ACL, ACM certificate, public DNS, and HTTPS API ingress.
- Network routes and security groups restrict database, Redis, Temporal, Vault, KMS, S3, and OTLP traffic to explicitly approved endpoints.
- GitHub Actions deployment uses AWS OIDC federation; no long-lived AWS access key is stored in GitHub secrets.

### 2. Managed stateful services

- PostgreSQL 16+ with multi-zone failover, TLS hostname verification, point-in-time recovery, encryption at rest, and separate least-privilege runtime/migration/auth/recovery/dispatcher/proxy roles.
- Redis 7.2+ with TLS certificate verification, authentication, high availability, and tested failover.
- Temporal (or Temporal Cloud) with verified TLS and mTLS client credentials, namespace/task queue, availability, and recovery procedures.
- Do not deploy the development single-replica PostgreSQL, Redis, or Temporal manifests in production.

### 3. Secrets, cryptography, and evidence

- External Secrets Operator and a least-privilege `ClusterSecretStore` named `proofrail-production`.
- cert-manager and a Ready `ClusterIssuer` named `proofrail-internal-ca`, backed by organizational PKI.
- Vault-compatible credential authority endpoint and token.
- Independently operated Ed25519 evidence signer and trusted public-key set; signer private keys must not be stored in this repository or in the application container.
- S3 Object Lock bucket in COMPLIANCE mode with default retention, plus a separate ephemeral bucket with lifecycle cleanup.
- Stream C KMS endpoint/key and HTTPS OTLP collector.
- Fine-scoped GHCR read:packages credential stored only in the external secret manager.

Populate the three remote secret objects exactly as documented in `deploy/k8s/production/README.md`:
- `proofrail/production/runtime`
- `proofrail/production/temporal-mtls`
- `proofrail/production/ghcr-pull`

Never put production secret values, private keys, database passwords, tokens, or credential-bearing URLs in Git, issue comments, CI logs, or this runbook.

## GitHub deployment configuration

1. Create the GitHub Environment named `production`.
2. Add required reviewers and deployment protection rules.
3. Set environment variables `AWS_REGION`, `EKS_CLUSTER_NAME`, and `AWS_DEPLOY_ROLE_ARN`.
4. Configure the AWS IAM role trust policy for the repository's GitHub OIDC identity and restrict the subject to the protected production environment and intended repository/ref.
5. Grant the role only the EKS describe/access permissions and Kubernetes RBAC needed by the deployment workflow. Do not grant account-wide administrator access.
6. Configure EKS access entries/RBAC for that role.
7. Verify the release workflow's GHCR package permissions and immutable digest stamping.

## Verification sequence

Run these gates in order. Stop on the first failure; do not bypass a failed gate.

1. **Repository CI:** all required jobs pass on the exact release commit.
2. **Release artifact:** the release workflow publishes the image and production manifests; verify the OCI digest and source commit.
3. **Static preflight:** run `python scripts/production_preflight.py --manifest-dir <downloaded-release-artifact-directory>`.
4. **Cluster preflight:** after prerequisites are installed and the release is deployed to the intended production cluster, run `python scripts/production_preflight.py --manifest-dir <downloaded-release-artifact-directory> --cluster`.
5. **Deployment preflight:** run `python scripts/deployment_preflight.py` with the namespace and manifests specified by the deployment workflow.
6. **External integration verification:** on a controlled Linux runner with authorized AWS/Vault/KMS/GitHub credentials, Docker and kubectl, run `python scripts/verify_external_infra.py --strict`. Supply the three authenticated CI provenance artifact paths and AWS benchmark provenance exactly as described in `deploy/k8s/production/README.md`. All nine external checks must pass.
7. **Data protection:** prove S3 Object Lock COMPLIANCE retention by attempting a controlled deletion/overwrite before expiry and confirming AWS rejects it; verify the signer independently; verify key rotation and shredding behavior.
8. **Recovery:** perform and record PostgreSQL point-in-time restore, Redis failover, Temporal recovery, and evidence-store recovery drills. Record measured RPO/RTO.
9. **Security acceptance:** complete independent review of authentication, authorization, tenant boundaries, database roles/RLS, SSRF/egress controls, secret handling, image provenance, dependency vulnerabilities, ingress/WAF/rate limits, audit evidence, and incident response.
10. **Canary:** route only an approved, limited traffic slice; validate error rates, latency, saturation, correctness, evidence signing, and rollback. Obtain an accountable operator's written acceptance before increasing traffic.

## Operational acceptance

Before production traffic is enabled, assign named owners for:
- Primary and secondary on-call response.
- Security incident handling and credential revocation.
- Database backup/restore and failover.
- Temporal workflow recovery and stuck execution reconciliation.
- Evidence signer, WORM storage, KMS and retention.
- Vulnerability/patch management and release approvals.

Document alert destinations, escalation contacts, maintenance windows, retention/legal requirements, and rollback authority outside this repository.

## Production-ready decision

Set `production_ready=true` only after every applicable static, live, external, security, recovery, and canary gate has durable evidence tied to the exact release commit and environment. A green CI badge, rendered Kustomize overlay, successful local test suite, or successful deployment job alone is insufficient.

If any external service, credential, acceptance record, or restore drill is missing, the correct status remains `NOT PRODUCTION READY`.
