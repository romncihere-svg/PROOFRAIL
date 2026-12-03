"""Fail-closed static and live preflight for the PROOFRAIL production overlay."""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

import yaml

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.stamp_k8s_image_digest import verify_deployments_pinned  # noqa: E402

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
    digest_file = manifest_dir / "IMAGE_DIGEST.txt"
    if not digest_file.is_file() or digest_file.read_text(encoding="utf-8").strip() != pinned_image:
        raise ProductionPreflightError("IMAGE_DIGEST.txt does not match the pinned workload image in the release manifest.")
    overlay = manifest_dir / "production"
    kustomization_file = overlay / "kustomization.yaml"
    if not kustomization_file.is_file():
        raise ProductionPreflightError("Release artifact is missing production/kustomization.yaml.")
    kustomization = yaml.safe_load(kustomization_file.read_text(encoding="utf-8"))
    resources = set(kustomization.get("resources") or [])
    required_resources = {
        "proofrail-deployments.yaml",
        "network-policy-proxy.yaml",
        "proxy-tls-certificate.yaml",
        "external-secrets.yaml",
        "autoscaling.yaml",
        "cilium-managed-dependencies.yaml",
    }
    missing = required_resources - resources
    if missing:
        raise ProductionPreflightError(f"Production overlay missing resources: {sorted(missing)}")
    for name in ("proofrail-deployments.yaml", "network-policy-proxy.yaml", "proxy-tls-certificate.yaml"):
        overlay_copy = overlay / name
        root_copy = manifest_dir / name
        if not overlay_copy.is_file() or not root_copy.is_file() or overlay_copy.read_bytes() != root_copy.read_bytes():
            raise ProductionPreflightError(
                f"Production-local copy {name} is not byte-identical to the release-root manifest."
            )
    if any(Path(resource).name == "dependencies.yaml" for resource in resources):
        raise ProductionPreflightError(
            "Production overlay must not deploy single-replica in-cluster PostgreSQL, Redis, or Temporal."
        )
    if "../network-policy-worker.yaml" in resources:
        raise ProductionPreflightError(
            "Production must use the Cilium managed-dependency FQDN policy, not the in-cluster-only worker policy."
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

    ghcr_ext = next(
        (
            doc
            for doc in external_secret_docs
            if doc.get("kind") == "ExternalSecret"
            and doc.get("metadata", {}).get("name") == "proofrail-ghcr-pull"
        ),
        None,
    )
    if ghcr_ext is None:
        raise ProductionPreflightError("Production GHCR image-pull ExternalSecret is missing.")
    ghcr_spec = ghcr_ext.get("spec") or {}
    ghcr_store = ghcr_spec.get("secretStoreRef") or {}
    if ghcr_store.get("kind") != "ClusterSecretStore" or ghcr_store.get("name") != REQUIRED_CLUSTER_SECRET_STORE:
        raise ProductionPreflightError("GHCR ExternalSecret must use ClusterSecretStore proofrail-production.")
    ghcr_target = ghcr_spec.get("target") or {}
    if ghcr_target.get("name") != "proofrail-ghcr-pull" or (ghcr_target.get("template") or {}).get("type") != "kubernetes.io/dockerconfigjson":
        raise ProductionPreflightError("GHCR ExternalSecret must create a kubernetes.io/dockerconfigjson pull secret.")
    if not any(
        (item.get("extract") or {}).get("key") == "proofrail/production/ghcr-pull"
        for item in (ghcr_spec.get("dataFrom") or [])
    ):
        raise ProductionPreflightError("GHCR ExternalSecret references the wrong remote secret object.")

    proxy_policy = yaml.safe_load((overlay / "network-policy-proxy.yaml").read_text(encoding="utf-8"))
    proxy_ingress_apps = {
        (peer.get("podSelector") or {}).get("matchLabels", {}).get("app")
        for rule in (proxy_policy.get("spec", {}).get("ingress") or [])
        for peer in (rule.get("from") or [])
    }
    if not {"proofrail-api", "proofrail-worker"}.issubset(proxy_ingress_apps):
        raise ProductionPreflightError("The controlled egress proxy must accept API and worker ingress on its dispatch port.")

    cilium_docs = _load_yaml(overlay / "cilium-managed-dependencies.yaml")
    cilium_targets = {
        (doc.get("spec", {}).get("endpointSelector", {}).get("matchLabels") or {}).get("app")
        for doc in cilium_docs
        if doc.get("kind") == "CiliumNetworkPolicy"
    }
    if not CORE_DEPLOYMENTS.issubset(cilium_targets):
        raise ProductionPreflightError(
            f"Missing managed dependency CiliumNetworkPolicy coverage: {sorted(CORE_DEPLOYMENTS - cilium_targets)}."
        )
    cilium_fqdns = {
        item.get("matchPattern")
        for doc in cilium_docs
        for rule in (doc.get("spec", {}).get("egress") or [])
        for item in (rule.get("toFQDNs") or [])
    }
    required_fqdns = {
        "**.rds.amazonaws.com",
        "**.cache.amazonaws.com",
        "**.tmprl.cloud",
        "**.internal",
    }
    if not required_fqdns.issubset(cilium_fqdns):
        raise ProductionPreflightError(
            f"Managed dependency FQDN policy is missing patterns: {sorted(required_fqdns - cilium_fqdns)}."
        )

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
        pull_secret_op = next(
            (op for op in patch if op.get("path") == "/spec/template/spec/imagePullSecrets"),
            None,
        )
        if not pull_secret_op or {"name": "proofrail-ghcr-pull"} not in (pull_secret_op.get("value") or []):
            raise ProductionPreflightError(f"{filename} must use the externally managed private GHCR pull secret.")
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

    platform_examples = (
        "ingress.example.yaml",
        "cluster-secret-store.example.yaml",
        "cluster-issuer.example.yaml",
    )
    for example in platform_examples:
        example_path = overlay / "platform" / example
        if not example_path.is_file():
            raise ProductionPreflightError(f"Production platform example is missing: {example}.")
    ingress_example = overlay / "platform" / "ingress.example.yaml"
    if "REPLACE_WITH_" not in ingress_example.read_text(encoding="utf-8"):
        raise ProductionPreflightError("Ingress example must remain a clearly marked, non-applied template.")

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


_RUNTIME_SECRET_KEYS = {
    "SECRET_KEY",
    "INTERNAL_AUTH_KEY_ID",
    "INTERNAL_AUTH_SECRET",
    "DEFAULT_TENANT_ID",
    "CORS_ALLOWED_ORIGINS",
    "DATABASE_PASSWORD",
    "MIGRATION_PASSWORD",
    "AUTH_DATABASE_PASSWORD",
    "RECOVERY_DATABASE_PASSWORD",
    "DISPATCHER_DATABASE_PASSWORD",
    "PROXY_DATABASE_PASSWORD",
    "REDIS_PASSWORD",
    "DATABASE_URL",
    "DATABASE_SYNC_URL",
    "MIGRATION_DATABASE_URL_OVERRIDE",
    "AUTH_DATABASE_URL_OVERRIDE",
    "RECOVERY_DATABASE_URL_OVERRIDE",
    "DISPATCHER_DATABASE_URL_OVERRIDE",
    "PROXY_DATABASE_URL_OVERRIDE",
    "REDIS_URL",
    "TEMPORAL_HOST",
    "CREDENTIAL_AUTHORITY_URL",
    "CREDENTIAL_AUTHORITY_TOKEN",
    "EVIDENCE_SIGNER_URL",
    "EVIDENCE_SIGNER_TOKEN",
    "EVIDENCE_SIGNER_KEY_VERSION",
    "EVIDENCE_TRUSTED_PUBLIC_KEYS",
    "S3_WORM_BUCKET",
    "S3_WORM_RETENTION_DAYS",
    "S3_EPHEMERAL_BUCKET",
    "STREAM_C_KMS_URL",
    "STREAM_C_KMS_TOKEN",
    "STREAM_C_KMS_KEY_ID",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
}


def _decode_secret_value(secret: dict[str, Any], key: str) -> str:
    encoded = (secret.get("data") or {}).get(key)
    if not encoded:
        raise ProductionPreflightError(f"Production Secret is missing required key '{key}'.")
    try:
        return base64.b64decode(str(encoded), validate=True).decode("utf-8")
    except Exception as exc:
        raise ProductionPreflightError(f"Production Secret key '{key}' is not valid base64 UTF-8.") from exc


def _verify_runtime_secret_contract(secret: dict[str, Any]) -> dict[str, Any]:
    """Validate required runtime configuration without printing or returning secret values."""
    data = secret.get("data") or {}
    missing = sorted(_RUNTIME_SECRET_KEYS - set(data))
    if missing:
        raise ProductionPreflightError(f"Production runtime Secret is missing keys: {missing}.")

    values = {key: _decode_secret_value(secret, key) for key in _RUNTIME_SECRET_KEYS}
    if values["DEFAULT_TENANT_ID"].strip().lower() not in ("null", "none", ""):
        raise ProductionPreflightError("DEFAULT_TENANT_ID must be explicitly set to the null sentinel in production.")
    if len(values["SECRET_KEY"]) < 32 or len(values["INTERNAL_AUTH_SECRET"]) < 32:
        raise ProductionPreflightError("Production JWT and internal-auth secrets must each be at least 32 characters.")
    if values["INTERNAL_AUTH_KEY_ID"].strip().lower() in ("", "v1", "default", "dev"):
        raise ProductionPreflightError("INTERNAL_AUTH_KEY_ID must be a non-default production key identifier.")

    async_db_urls = (
        "DATABASE_URL",
        "AUTH_DATABASE_URL_OVERRIDE",
        "RECOVERY_DATABASE_URL_OVERRIDE",
        "DISPATCHER_DATABASE_URL_OVERRIDE",
        "PROXY_DATABASE_URL_OVERRIDE",
    )
    sync_db_urls = ("DATABASE_SYNC_URL", "MIGRATION_DATABASE_URL_OVERRIDE")
    expected_db_roles = {
        "DATABASE_URL": ("proofrail_app", "DATABASE_PASSWORD"),
        "AUTH_DATABASE_URL_OVERRIDE": ("proofrail_auth", "AUTH_DATABASE_PASSWORD"),
        "RECOVERY_DATABASE_URL_OVERRIDE": ("proofrail_recovery", "RECOVERY_DATABASE_PASSWORD"),
        "DISPATCHER_DATABASE_URL_OVERRIDE": ("proofrail_dispatcher", "DISPATCHER_DATABASE_PASSWORD"),
        "PROXY_DATABASE_URL_OVERRIDE": ("proofrail_proxy", "PROXY_DATABASE_PASSWORD"),
        "DATABASE_SYNC_URL": ("proofrail_app", "DATABASE_PASSWORD"),
        "MIGRATION_DATABASE_URL_OVERRIDE": ("proofrail_migrator", "MIGRATION_PASSWORD"),
    }
    for key in async_db_urls + sync_db_urls:
        parsed = urlparse(values[key])
        expected_user, password_key = expected_db_roles[key]
        if parsed.username != expected_user or unquote(parsed.password or "") != values[password_key]:
            raise ProductionPreflightError(
                f"{key} must authenticate as its dedicated role and match that role's configured password."
            )

    for key in async_db_urls:
        parsed = urlparse(values[key])
        query = parse_qs(parsed.query)
        if parsed.scheme != "postgresql+asyncpg" or query.get("ssl") != ["verify-full"]:
            raise ProductionPreflightError(f"{key} must be a postgresql+asyncpg URL with ssl=verify-full.")
        if (
            not parsed.hostname
            or parsed.hostname in ("localhost", "127.0.0.1")
            or parsed.hostname.endswith(".svc.cluster.local")
            or not (parsed.hostname.endswith(".rds.amazonaws.com") or parsed.hostname.endswith(".internal"))
        ):
            raise ProductionPreflightError(
                f"{key} must target an approved RDS or private .internal PostgreSQL DNS endpoint."
            )
        if not parsed.username or not parsed.password:
            raise ProductionPreflightError(f"{key} must use its dedicated database role credentials.")

    sync_db_urls = ("DATABASE_SYNC_URL", "MIGRATION_DATABASE_URL_OVERRIDE")
    for key in sync_db_urls:
        parsed = urlparse(values[key])
        query = parse_qs(parsed.query)
        if parsed.scheme != "postgresql+psycopg" or query.get("sslmode") != ["verify-full"]:
            raise ProductionPreflightError(f"{key} must be a postgresql+psycopg URL with sslmode=verify-full.")
        if (
            not parsed.hostname
            or parsed.hostname in ("localhost", "127.0.0.1")
            or parsed.hostname.endswith(".svc.cluster.local")
            or not (parsed.hostname.endswith(".rds.amazonaws.com") or parsed.hostname.endswith(".internal"))
        ):
            raise ProductionPreflightError(
                f"{key} must target an approved RDS or private .internal PostgreSQL DNS endpoint."
            )
        if not parsed.username or not parsed.password:
            raise ProductionPreflightError(f"{key} must use its dedicated database role credentials.")

    redis_url = urlparse(values["REDIS_URL"])
    if (
        redis_url.scheme != "rediss"
        or not redis_url.hostname
        or redis_url.hostname in ("localhost", "127.0.0.1")
        or not (redis_url.hostname.endswith(".cache.amazonaws.com") or redis_url.hostname.endswith(".internal"))
        or unquote(redis_url.password or "") != values["REDIS_PASSWORD"]
    ):
        raise ProductionPreflightError(
            "REDIS_URL must use rediss://, an approved managed Redis DNS endpoint, and the configured Redis password."
        )
    for key in ("CREDENTIAL_AUTHORITY_URL", "EVIDENCE_SIGNER_URL", "OTEL_EXPORTER_OTLP_ENDPOINT"):
        parsed = urlparse(values[key])
        if parsed.scheme != "https" or not parsed.hostname or not parsed.hostname.endswith(".internal"):
            raise ProductionPreflightError(f"{key} must use an HTTPS endpoint under the approved private .internal DNS suffix.")
    kms_url = urlparse(values["STREAM_C_KMS_URL"])
    if kms_url.scheme != "https" or not kms_url.hostname or not (
        kms_url.hostname.endswith(".internal")
        or (kms_url.hostname.startswith("kms.") and kms_url.hostname.endswith(".amazonaws.com"))
    ):
        raise ProductionPreflightError("STREAM_C_KMS_URL must use HTTPS on a private .internal or AWS KMS endpoint.")

    temporal_host = values["TEMPORAL_HOST"].strip()
    temporal_hostname = urlparse(f"//{temporal_host}").hostname or ""
    if not temporal_hostname or temporal_hostname.startswith(("localhost", "127.0.0.1")) or not (
        temporal_hostname.endswith(".tmprl.cloud") or temporal_hostname.endswith(".internal")
    ):
        raise ProductionPreflightError("TEMPORAL_HOST must use an approved Temporal Cloud or private .internal DNS endpoint.")
    try:
        cors_origins = json.loads(values["CORS_ALLOWED_ORIGINS"])
        trusted_keys = json.loads(values["EVIDENCE_TRUSTED_PUBLIC_KEYS"])
    except json.JSONDecodeError as exc:
        raise ProductionPreflightError("CORS_ALLOWED_ORIGINS and EVIDENCE_TRUSTED_PUBLIC_KEYS must contain valid JSON.") from exc
    if not isinstance(cors_origins, list) or "*" in cors_origins:
        raise ProductionPreflightError("CORS_ALLOWED_ORIGINS must be a non-wildcard JSON array.")
    active_key = values["EVIDENCE_SIGNER_KEY_VERSION"]
    if not isinstance(trusted_keys, dict) or active_key not in trusted_keys:
        raise ProductionPreflightError("Active evidence signing key version is absent from EVIDENCE_TRUSTED_PUBLIC_KEYS.")

    role_passwords = [
        values["DATABASE_PASSWORD"],
        values["MIGRATION_PASSWORD"],
        values["AUTH_DATABASE_PASSWORD"],
        values["RECOVERY_DATABASE_PASSWORD"],
        values["DISPATCHER_DATABASE_PASSWORD"],
        values["PROXY_DATABASE_PASSWORD"],
    ]
    if any(not value for value in role_passwords) or len(set(role_passwords)) != len(role_passwords):
        raise ProductionPreflightError("All six PostgreSQL role passwords must be present and distinct.")
    if not values["REDIS_PASSWORD"] or values["REDIS_PASSWORD"] in role_passwords:
        raise ProductionPreflightError("REDIS_PASSWORD must be present and distinct from every PostgreSQL role password.")
    if len(values["CREDENTIAL_AUTHORITY_TOKEN"]) < 16:
        raise ProductionPreflightError("CREDENTIAL_AUTHORITY_TOKEN must contain at least 16 characters.")
    if len(values["EVIDENCE_SIGNER_TOKEN"]) < 16 or len(values["STREAM_C_KMS_TOKEN"]) < 16:
        raise ProductionPreflightError("External signer and Stream C KMS tokens must each contain at least 16 characters.")
    if not values["S3_WORM_BUCKET"] or not values["S3_EPHEMERAL_BUCKET"]:
        raise ProductionPreflightError("Both WORM and ephemeral S3 buckets must be configured.")
    if values["S3_WORM_BUCKET"] == values["S3_EPHEMERAL_BUCKET"]:
        raise ProductionPreflightError("WORM and ephemeral evidence storage must use separate S3 buckets.")
    if not values["STREAM_C_KMS_KEY_ID"]:
        raise ProductionPreflightError("STREAM_C_KMS_KEY_ID must be configured.")
    try:
        retention_days = int(values["S3_WORM_RETENTION_DAYS"])
    except ValueError as exc:
        raise ProductionPreflightError("S3_WORM_RETENTION_DAYS must be a positive integer.") from exc
    if retention_days < 1:
        raise ProductionPreflightError("S3_WORM_RETENTION_DAYS must be at least 1.")
    if not all(
        isinstance(origin, str)
        and urlparse(origin).scheme == "https"
        and bool(urlparse(origin).hostname)
        for origin in cors_origins
    ):
        raise ProductionPreflightError("Every production CORS origin must be an explicit HTTPS origin.")

    return {
        "status": "PASSED",
        "required_keys": len(_RUNTIME_SECRET_KEYS),
        "postgres_role_urls_tls_verified": len(async_db_urls) + len(sync_db_urls),
        "redis_tls": True,
        "external_https_endpoints": 4,
        "active_evidence_key_trusted": True,
        "tenant_fallback_disabled": True,
    }


def _verify_temporal_mtls_secret(secret: dict[str, Any]) -> dict[str, Any]:
    """Verify the mounted Temporal client identity and CA without exposing private key bytes."""
    data = secret.get("data") or {}
    required = {"tls.crt", "tls.key", "ca.crt"}
    if not required.issubset(data):
        raise ProductionPreflightError(
            f"Temporal mTLS Secret is missing keys: {sorted(required - set(data))}."
        )
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        cert_pem = base64.b64decode(str(data["tls.crt"]), validate=True)
        key_pem = base64.b64decode(str(data["tls.key"]), validate=True)
        ca_pem = base64.b64decode(str(data["ca.crt"]), validate=True)
        cert = x509.load_pem_x509_certificate(cert_pem)
        key = serialization.load_pem_private_key(key_pem, password=None)
        x509.load_pem_x509_certificate(ca_pem)
        cert_public = cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        key_public = key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if cert_public != key_public:
            raise ProductionPreflightError("Temporal client certificate and private key do not match.")
        from datetime import UTC, datetime

        now = datetime.now(UTC)
        if cert.not_valid_before_utc > now or cert.not_valid_after_utc <= now:
            raise ProductionPreflightError("Temporal mTLS client certificate is not currently valid.")
    except ProductionPreflightError:
        raise
    except Exception as exc:
        raise ProductionPreflightError(f"Temporal mTLS certificate material is invalid: {type(exc).__name__}.") from exc
    return {"status": "PASSED", "client_certificate_valid": True, "private_key_matches": True, "ca_bundle_valid": True}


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
    runtime_secret = _kubectl_json(["get", "secret", REQUIRED_SECRET_NAME, "-n", namespace, "-o", "json"])
    runtime_contract = _verify_runtime_secret_contract(runtime_secret)

    temporal_external = _kubectl_json(
        ["get", "externalsecret", "proofrail-temporal-client-tls", "-n", namespace, "-o", "json"]
    )
    temporal_ready = next(
        (c for c in (temporal_external.get("status") or {}).get("conditions", []) if c.get("type") == "Ready"),
        None,
    )
    if not temporal_ready or temporal_ready.get("status") != "True":
        raise ProductionPreflightError("Temporal mTLS ExternalSecret is not Ready=True.")
    temporal_secret = _kubectl_json(
        ["get", "secret", "proofrail-temporal-client-tls", "-n", namespace, "-o", "json"]
    )
    temporal_mtls = _verify_temporal_mtls_secret(temporal_secret)

    ghcr_external = _kubectl_json(
        ["get", "externalsecret", "proofrail-ghcr-pull", "-n", namespace, "-o", "json"]
    )
    ghcr_ready = next(
        (c for c in (ghcr_external.get("status") or {}).get("conditions", []) if c.get("type") == "Ready"),
        None,
    )
    if not ghcr_ready or ghcr_ready.get("status") != "True":
        raise ProductionPreflightError("GHCR image-pull ExternalSecret is not Ready=True.")
    ghcr_secret = _kubectl_json(["get", "secret", "proofrail-ghcr-pull", "-n", namespace, "-o", "json"])
    if ghcr_secret.get("type") != "kubernetes.io/dockerconfigjson":
        raise ProductionPreflightError("GHCR pull Secret has the wrong Kubernetes Secret type.")
    docker_config = _decode_secret_value(ghcr_secret, ".dockerconfigjson")
    try:
        docker_auths = json.loads(docker_config).get("auths") or {}
    except json.JSONDecodeError as exc:
        raise ProductionPreflightError("GHCR dockerconfigjson is invalid JSON.") from exc
    ghcr_auth = docker_auths.get("ghcr.io")
    if not isinstance(ghcr_auth, dict) or not (
        ghcr_auth.get("auth") or (ghcr_auth.get("username") and ghcr_auth.get("password"))
    ):
        raise ProductionPreflightError("GHCR dockerconfigjson does not contain usable ghcr.io credentials.")

    issuer = _kubectl_json(["get", "clusterissuer", REQUIRED_CLUSTER_ISSUER, "-o", "json"])
    issuer_ready = next(
        (c for c in (issuer.get("status") or {}).get("conditions", []) if c.get("type") == "Ready"),
        None,
    )
    if not issuer_ready or issuer_ready.get("status") != "True":
        raise ProductionPreflightError("ClusterIssuer proofrail-internal-ca is not Ready=True.")

    _kubectl_json(["get", "crd", "ciliumnetworkpolicies.cilium.io", "-o", "json"])
    cilium_policies = _kubectl_json(["get", "ciliumnetworkpolicies", "-n", namespace, "-o", "json"])
    expected_policies = {
        "proofrail-api-managed-egress",
        "proofrail-worker-managed-egress",
        "proofrail-proxy-managed-database-egress",
    }
    observed_policies = {
        (item.get("metadata") or {}).get("name")
        for item in cilium_policies.get("items", [])
    }
    if not expected_policies.issubset(observed_policies):
        raise ProductionPreflightError(
            f"Live Cilium managed-egress policies missing: {sorted(expected_policies - observed_policies)}."
        )

    cilium_daemonset = _kubectl_json(["get", "daemonset", "cilium", "-n", "kube-system", "-o", "json"])
    cilium_desired = int(cilium_daemonset.get("status", {}).get("desiredNumberScheduled", 0))
    cilium_ready = int(cilium_daemonset.get("status", {}).get("numberReady", 0))
    if cilium_desired < 3 or cilium_ready != cilium_desired:
        raise ProductionPreflightError(
            f"Cilium agents must be Ready on every scheduled node (ready={cilium_ready}, desired={cilium_desired})."
        )
    system_deployments = _kubectl_json(["get", "deployments", "-n", "kube-system", "-o", "json"])
    operator_ready = any(
        (item.get("metadata") or {}).get("name", "").startswith("cilium-operator")
        and int(item.get("status", {}).get("readyReplicas", 0)) >= 1
        for item in system_deployments.get("items", [])
    )
    if not operator_ready:
        raise ProductionPreflightError("At least one Cilium operator replica must be Ready.")

    nodes = _kubectl_json(["get", "nodes", "-o", "json"])
    ready_nodes = []
    zones: set[str] = set()
    for node in nodes.get("items", []):
        node_status = node.get("status") or {}
        conditions = node_status.get("conditions") or []
        if any(condition.get("type") == "Ready" and condition.get("status") == "True" for condition in conditions):
            ready_nodes.append(node)
            zone = (node.get("metadata") or {}).get("labels", {}).get("topology.kubernetes.io/zone")
            if zone:
                zones.add(zone)
    if len(ready_nodes) < 3 or len(zones) < 2:
        raise ProductionPreflightError(
            f"Production cluster requires at least 3 Ready nodes across 2 zones (ready={len(ready_nodes)}, zones={len(zones)})."
        )

    ingress_list = _kubectl_json(["get", "ingresses", "-n", namespace, "-o", "json"])
    ingress_ready = False
    for ingress in ingress_list.get("items", []):
        if (ingress.get("metadata") or {}).get("name") != "proofrail-api":
            continue
        spec = ingress.get("spec") or {}
        if spec.get("ingressClassName") != "alb":
            continue
        annotations = (ingress.get("metadata") or {}).get("annotations") or {}
        rule_hosts = {
            rule.get("host")
            for rule in (spec.get("rules") or [])
            if rule.get("host")
        }
        tls_hosts = {
            host
            for tls in (spec.get("tls") or [])
            for host in (tls.get("hosts") or [])
        }
        load_balancer = (ingress.get("status") or {}).get("loadBalancer") or {}
        has_address = bool(load_balancer.get("ingress"))
        if not rule_hosts or not rule_hosts.intersection(tls_hosts) or not has_address:
            continue
        if spec.get("ingressClassName") == "alb":
            cert_arn = annotations.get("alb.ingress.kubernetes.io/certificate-arn", "")
            waf_arn = annotations.get("alb.ingress.kubernetes.io/wafv2-acl-arn", "")
            if not cert_arn or "REPLACE_WITH_" in cert_arn or not waf_arn or "REPLACE_WITH_" in waf_arn:
                continue
        ingress_ready = True
        break
    if not ingress_ready:
        raise ProductionPreflightError(
            "A live API Ingress with a matching TLS host and load-balancer address is required; ALB ingress also requires ACM and WAF ARNs."
        )

    hpas = _kubectl_json(["get", "hpa", "-n", namespace, "-o", "json"])
    hpa_states: dict[str, bool] = {}
    for item in hpas.get("items", []):
        name = (item.get("spec", {}).get("scaleTargetRef") or {}).get("name")
        if name not in CORE_DEPLOYMENTS:
            continue
        conditions = item.get("status", {}).get("conditions") or []
        able = any(c.get("type") == "AbleToScale" and c.get("status") == "True" for c in conditions)
        active = any(c.get("type") == "ScalingActive" and c.get("status") == "True" for c in conditions)
        hpa_states[name] = able and active
    if set(hpa_states) != CORE_DEPLOYMENTS or not all(hpa_states.values()):
        raise ProductionPreflightError("All three production HPAs must report AbleToScale=True and ScalingActive=True.")

    deployments = _kubectl_json(["get", "deployments", "-n", namespace, "-o", "json"])
    states: dict[str, dict[str, int]] = {}
    deployment_items = deployments.get("items", [])
    forbidden = {"proofrail-postgres", "proofrail-redis", "proofrail-temporal"}
    observed_names = {(item.get("metadata") or {}).get("name") for item in deployment_items}
    if forbidden.intersection(observed_names):
        raise ProductionPreflightError(
            f"Production cluster must not run in-cluster demo dependencies: {sorted(forbidden.intersection(observed_names))}."
        )
    for item in deployment_items:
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
        "ghcr_image_pull_secret_ready": True,
        "runtime_secret_contract": runtime_contract,
        "temporal_mtls": temporal_mtls,
        "cluster_issuer_ready": True,
        "cilium_fqdn_policies": sorted(expected_policies),
        "cilium_agents_ready": cilium_ready,
        "cilium_operator_ready": operator_ready,
        "ready_nodes": len(ready_nodes),
        "availability_zones": len(zones),
        "hpa_states": hpa_states,
        "public_ingress_ready": True,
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
