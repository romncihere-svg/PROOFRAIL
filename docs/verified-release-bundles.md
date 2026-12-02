# Verified release bundles

The `PROOFRAIL CI` workflow builds the source and final ZIP archives only after the backend, dashboard, Linux network-isolation, and dual-stack Kubernetes/Cilium jobs all pass on `main`.

Download the `proofrail-verified-release-bundles` artifact from the successful main-branch workflow run. It contains `proofrail_m3_source.zip`, `proofrail-m3-final.zip`, `proofrail-bundles.sha256`, and `release-readiness.json`.

After extracting the artifact, verify both archives with:

```bash
sha256sum -c proofrail-bundles.sha256
```

A successful CI run and clean archive do not mean production infrastructure is provisioned or production readiness has been achieved. Vault, independent signers, S3/KMS, OTLP, and production Kubernetes configuration remain external prerequisites.
