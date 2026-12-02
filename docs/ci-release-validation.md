# CI release validation

The `PROOFRAIL CI` workflow validates the repository before it creates a release bundle.

## Required validation jobs

- **Backend:** clean PostgreSQL bootstrap and migrations, Ruff, strict mypy, import-linter, dependency audit, and the complete pytest suite.
- **Dashboard:** dependency installation, TypeScript checks, unit tests, and production build.
- **Linux isolation:** IPv4/IPv6 network-namespace firewall checks and Docker internal-bridge isolation checks.
- **Kubernetes isolation:** a dual-stack Kind cluster with Cilium, node-level CNI evidence, worker-to-proxy reachability, controlled external HTTPS reachability, and policy-denial checks.

The Kubernetes CI job creates an isolated Docker bridge for its controlled external endpoint. It attaches the Kind nodes and the endpoint container to that bridge so the proxy can prove allowed outbound connectivity without depending on a third-party service. The endpoint is test infrastructure only; it is not a production dependency.

## Release bundle gate

The `package-release-bundles` job runs only on `main` after all four required jobs succeed. It packages the exact tested commit and verifies:

- `proofrail_m3_source.zip` and `proofrail-m3-final.zip` are byte-identical.
- The archives contain `.env.example` and exclude environment secrets, caches, dependency folders, and build output.
- `proofrail-bundles.sha256` contains the matching SHA-256 digest for both archives.
- `release-readiness.json` records the commit, workflow run, archive size, digest, and validation job list.

The uploaded artifact is named `proofrail-verified-release-bundles` and is retained for 30 days.

## Production-readiness boundary

Passing CI and generating clean bundles does **not** mean a production deployment is provisioned or approved. External Vault, independent signing infrastructure, S3/KMS, OTLP, and a production Kubernetes cluster remain separate deployment prerequisites. The generated readiness report deliberately records `production_ready: false` until those requirements are configured and verified.
