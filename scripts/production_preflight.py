"""Fail-closed static and live preflight for the PROOFRAIL production overlay."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.stamp_k8s_image_digest import verify_deployments_pinned

CORE_DEPLOYMENTS = {"proofrail-api", "proofrail-egress-proxy", "proofrail-worker"}
REQUIRED_EXTERNAL_SECRET = "proofrail-runtime"
REQUIRED_SECRET_NAME = "proofrail-secrets"
REQUIRED_CLUSTER_SECRET_STORE = "proofrail-production"
REQUIRED_CLUSTER_ISSUER = "proofrail-internal-ca"


class ProductionPreflightError(RuntimeError):
    """Raised when the production release or live cluster is not safe to deploy."""


def _load_yaml(path: Path) -> list[dict[str, Any]]:
    try:
        return [doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if doc]
    except (OSError, yaml.YAMLError) as exc:
        raise ProductionPreflightError(f"Cannot load {path}: {exc}") from exc


def verify_static_release(manifest_dir: Path) -> dict[str, Any]:
    """Verify the stamped release artifact and its production Kustomize overlay."""
    deployment_file = manifest_dir / "proofrail-deployments.yaml"
    if not deployment_file.is_file():
        deployment_file = manifest_dir / "deployments.yaml"
    if not deployment_file.is_file():
        raise ProductionPreflightError("Release artifact is missing proofrail-deployments.yaml.")

    pinned_image = verify_deployments_pinned(deployment_file)
    overlay = manifest_dir / "production"
    kustomization_file = overlay / "kustomization.yaml"
    if not kustomization_file.is_file():
        raise ProductionPreflightError("Release artifact is missing production/kustomization.yaml.")
    kustomization = yaml.safe_load(kustomization_file.read_text(encoding="utf-8"))
    resources = set(kustomization.get("resources") or [])
    required_resources = {
        "../proofrail-deployments.yaml",
        "../network-policy-worker.yaml",
        "../network-policy-proxy.yaml",
        "../proxy-tls-certificate.yaml",
        "external-secrets.yaml",
        "autoscaling.yaml",
    }
    missing = required_resources - resources
    if missing:
        raise ProductionPreflightError(f"Production overlay missing resources: {sorted(missing)}")
    if any("dependencies.yaml" in resource for resource in resources):
        raise ProductionPreflightError(
            "Production overlay must not deploy single-replica in-cluster PostgreSQL, Redis, or Temporal."
        )

    external_secret_docs = _load_yaml(overlay / "external-secrets.yaml")
    ext = next(
        (
            doc
            for doc in external_secret_docs
            if doc.get("kind") == "ExternalSecret"
            and doc.get("metadata", {}).get("name") == REQUIRED_EXTERNAL_SECRET
        ),
        None,
    )
    if ext is None:
        raise ProductionPreflightError("Production ExternalSecret proofrail-runtime is missing.")
    spec = ext.get("spec") or {}
    store = spec.get("secretStoreRef") or {}
    if store.get("kind") != "ClusterSecretStore" or store.get("name") != REQUIRED_CLUSTER_SECRET_STORE:
        raise ProductionPreflightError(
            f"ExternalSecret must use ClusterSecretStore '{REQUIRED_CLUSTER_SECRET_STORE}'."
        )
    if (spec.get("target") or {}).get("name") != REQUIRED_SECRET_NAME:
        raise ProductionPreflightError(f"ExternalSecret must materialize '{REQUIRED_SECRET_NAME}'.")
    extracts = spec.get("dataFrom") or []
    if not any(
        (item.get("extract") or {}).get("key") == "proofrail/production/runtime"
        for item in extracts
    ):
        raise ProductionPreflightError("ExternalSecret does not reference the required production secret object.")

    temporal_ext = next(
        (
            doc
            for doc in external_secret_docs
            if doc.get("kind") == "ExternalSecret"
            and doc.get("metadata", {}).get("name") == "proofrail-temporal-client-tls"
        ),
        None,
    )
    if temporal_ext is None:
        raise ProductionPreflightError("Production Temporal mTLS ExternalSecret is missing.")
    temporal_spec = temporal_ext.get("spec") or {}
    temporal_store = temporal_spec.get("secretStoreRef") or {}
    if temporal_store.get("kind") != "ClusterSecretStore" or temporal_store.get("name") != REQUIRED_CLUSTER_SECRET_STORE:
        raise ProductionPreflightError("Temporal mTLS ExternalSecret must use ClusterSecretStore proofrail-production.")
    if (temporal_spec.get("target") or {}).get("name") != "proofrail-temporal-client-tls":
        raise ProductionPreflightError("Temporal mTLS ExternalSecret must materialize proofrail-temporal-client-tls.")
    if not any(
        (item.get("extract") or {}).get("key") == "proofrail/production/temporal-mtls"
        for item in (temporal_spec.get("dataFrom") or [])
    ):
        raise ProductionPreflightError("Temporal mTLS ExternalSecret has the wrong remote secret object.")

    autoscaling_docs = _load_yaml(overlay / "autoscaling.yaml")
    base_docs = _load_yaml(deployment_file)
    pdb_docs = autoscaling_docs + base_docs
    pdbs = {
        (doc.get("spec", {}).get("selector", {}).get("matchLabels") or {}).get("app")
        for doc in pdb_docs
        if doc.get("kind") == "PodDisruptionBudget"
    }
    hpas = {
        (doc.get("spec", {}).get("scaleTargetRef") or {}).get("name")
        for doc in autoscaling_docs
        if doc.get("kind") == "HorizontalPodAutoscaler"
    }
    if not CORE_DEPLOYMENTS.issubset(pdbs):
        raise ProductionPreflightError(f"Missing PDB coverage for {sorted(CORE_DEPLOYMENTS - pdbs)}.")
    if not CORE_DEPLOYMENTS.issubset(hpas):
        raise ProductionPreflightError(f"Missing HPA coverage for {sorted(CORE_DEPLOYMENTS - hpas)}.")

    patch_expectations = {
        "api-production-patch.yaml": {"TEMPORAL_ENABLED", "TEMPORAL_TLS_ENABLED", "TEMPORAL_TLS_CLIENT_CERT_PATH", "TEMPORAL_TLS_CLIENT_KEY_PATH", "CREDENTIAL_AUTHORITY_BACKEND", "EVIDENCE_SIGNER_BACKEND", "OTEL_ENABLED"},
        "proxy-production-patch.yaml": {"CREDENTIAL_AUTHORITY_BACKEND"},
        "worker-production-patch.yaml": {"TEMPORAL_ENABLED", "TEMPORAL_TLS_ENABLED", "TEMPORAL_TLS_CLIENT_CERT_PATH", "TEMPORAL_TLS_CLIENT_KEY_PATH", "CREDENTIAL_AUTHORITY_BACKEND", "EVIDENCE_SIGNER_BACKEND"},
    }
    for filename, required_env in patch_expectations.items():
        patch = yaml.safe_load((overlay / filename).read_text(encoding="utf-8"))
        env_op = next(
            (op for op in patch if op.get("path") == "/spec/template/spec/containers/0/env"),
            None,
        )
        if not env_op or env_op.get("op") != "replace":
            raise ProductionPreflightError(f"{filename} must replace hard-coded base environment values.")
        env_names = {entry.get("name") for entry in env_op.get("value", [])}
        if not required_env.issubset(env_names):
            raise ProductionPreflightError(
                f"{filename} missing required production environment values: {sorted(required_env - env_names)}."
            )
        if env_names.intersection({"DATABASE_HOST", "DATABASE_PORT", "DATABASE_NAME", "REDIS_URL", "TEMPORAL_HOST"}):
            raise ProductionPreflightError(
                f"{filename} hard-codes managed dependency endpoints instead of sourcing them from ExternalSecret."
            )
        for op in patch:
            if op.get("path", "").endswith("/securityContext"):
                security = op.get("value") or {}
                if security.get("allowPrivilegeEscalation") is not False or security.get("readOnlyRootFilesystem") is not True:
                    raise ProductionPreflightError(f"{filename} lacks restricted container security settings.")
                if "ALL" not in (security.get("capabilities") or {}).get("drop", []):
                    raise ProductionPreflightError(f"{filename} must drop all Linux capabilities.")

    ns_patch = yaml.safe_load((overlay / "namespace-security-patch.yaml").read_text(encoding="utf-8"))
    labels = (ns_patch.get("metadata") or {}).get("labels") or {}
    if labels.get("pod-security.kubernetes.io/enforce") != "restricted":
        raise ProductionPreflightError("Production namespace must enforce the Kubernetes restricted Pod Security Standard.")

    for path in overlay.glob("*.yaml"):
        if "-----BEGIN " in path.read_text(encoding="utf-8"):
            raise ProductionPreflightError(f"Private key or certificate material found in {path}.")

    return {
        "status": "PASSED",
        "pinned_image": pinned_image,
        "core_deployments": sorted(CORE_DEPLOYMENTS),
        "external_secret": REQUIRED_EXTERNAL_SECRET,
        "cluster_secret_store": REQUIRED_CLUSTER_SECRET_STORE,
        "hpa_coverage": sorted(hpas),
        "pdb_coverage": sorted(pdbs),
        "pod_security": "restricted",
        "managed_stateful_dependencies": True,
    }


def _kubectl_json(args: list[str]) -> dict[str, Any]:
    proc = subprocess.run(["kubectl", *args], capture_output=True, text=True, check=False)
    if proc.returncode:
        raise ProductionPreflightError(proc.stderr.strip() or proc.stdout.strip() or f"kubectl {' '.join(args)} failed.")
    try:
        value = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ProductionPreflightError(f"kubectl {' '.join(args)} returned invalid JSON.") from exc
    if not isinstance(value, dict):
        raise ProductionPreflightError(f"kubectl {' '.join(args)} did not return a JSON object.")
    return value


def verify_live_cluster(namespace: str = "proofrail") -> dict[str, Any]:
    """Verify external secret delivery, issuer/certificate state, and completed workload rollouts."""
    store = _kubectl_json(["get", "clustersecretstore", REQUIRED_CLUSTER_SECRET_STORE, "-o", "json"])
    store_ready = next(
        (c for c in (store.get("status") or {}).get("conditions", []) if c.get("type") == "Ready"),
        None,
    )
    if not store_ready or store_ready.get("status") != "True":
        raise ProductionPreflightError("ClusterSecretStore proofrail-production is not Ready=True.")

    external = _kubectl_json(["get", "externalsecret", REQUIRED_EXTERNAL_SECRET, "-n", namespace, "-o", "json"])
    ext_ready = next(
        (c for c in (external.get("status") or {}).get("conditions", []) if c.get("type") == "Ready"),
        None,
    )
    if not ext_ready or ext_ready.get("status") != "True":
        raise ProductionPreflightError("ExternalSecret proofrail-runtime is not Ready=True.")
    _kubectl_json(["get", "secret", REQUIRED_SECRET_NAME, "-n", namespace, "-o", "json"])

    temporal_external = _kubectl_json(
        ["get", "externalsecret", "proofrail-temporal-client-tls", "-n", namespace, "-o", "json"]
    )
    temporal_ready = next(
        (c for c in (temporal_external.get("status") or {}).get("conditions", []) if c.get("type") == "Ready"),
        None,
    )
    if not temporal_ready or temporal_ready.get("status") != "True":
        raise ProductionPreflightError("Temporal mTLS ExternalSecret is not Ready=True.")
    _kubectl_json(["get", "secret", "proofrail-temporal-client-tls", "-n", namespace, "-o", "json"])

    issuer = _kubectl_json(["get", "clusterissuer", REQUIRED_CLUSTER_ISSUER, "-o", "json"])
    issuer_ready = next(
        (c for c in (issuer.get("status") or {}).get("conditions", []) if c.get("type") == "Ready"),
        None,
    )
    if not issuer_ready or issuer_ready.get("status") != "True":
        raise ProductionPreflightError("ClusterIssuer proofrail-internal-ca is not Ready=True.")

    deployments = _kubectl_json(["get", "deployments", "-n", namespace, "-o", "json"])
    states: dict[str, dict[str, int]] = {}
    for item in deployments.get("items", []):
        name = (item.get("metadata") or {}).get("name")
        if name not in CORE_DEPLOYMENTS:
            continue
        spec_replicas = int((item.get("spec") or {}).get("replicas", 0))
        status = item.get("status") or {}
        ready = int(status.get("readyReplicas", 0))
        available = int(status.get("availableReplicas", 0))
        if spec_replicas < 2 or ready != spec_replicas or available != spec_replicas:
            raise ProductionPreflightError(
                f"Deployment {name} is not fully available: desired={spec_replicas}, ready={ready}, available={available}."
            )
        states[name] = {"desired": spec_replicas, "ready": ready, "available": available}
    if set(states) != CORE_DEPLOYMENTS:
        raise ProductionPreflightError(f"Live cluster is missing deployments: {sorted(CORE_DEPLOYMENTS - set(states))}.")

    return {
        "status": "PASSED",
        "cluster_secret_store_ready": True,
        "external_secret_ready": True,
        "cluster_issuer_ready": True,
        "deployments": states,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PROOFRAIL production deployment preflight.")
    parser.add_argument("--manifest-dir", type=Path, default=Path("artifacts/release"))
    parser.add_argument("--namespace", default="proofrail")
    parser.add_argument("--cluster", action="store_true", help="Also verify live cluster prerequisites and rollouts.")
    args = parser.parse_args(argv)
    try:
        result: dict[str, Any] = {"static": verify_static_release(args.manifest_dir)}
        if args.cluster:
            result["cluster"] = verify_live_cluster(args.namespace)
    except (ProductionPreflightError, ValueError) as exc:
        print(f"PRODUCTION PREFLIGHT FAILED: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
