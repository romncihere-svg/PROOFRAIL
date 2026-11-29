"""Pre-deployment validation for PROOFRAIL Kubernetes TLS provisioning & cluster readiness (P0-36, P0-42)."""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.stamp_k8s_image_digest import verify_deployments_pinned  # noqa: E402


class DeploymentPreflightError(RuntimeError):
    """Raised when Kubernetes manifests or live cluster TLS prerequisites are incomplete."""


KubectlRunner = Callable[[list[str]], tuple[int, str, str]]


def _default_kubectl(args: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(["kubectl", *args], capture_output=True, text=True, check=False)
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 1, "", "kubectl CLI not found on PATH."


def verify_tls_manifests(
    *,
    deployments_manifest: Path = Path("deploy/k8s/proofrail-deployments.yaml"),
    certificate_manifest: Path = Path("deploy/k8s/proxy-tls-certificate.yaml"),
    verify_image_digest: bool = True,
) -> dict[str, Any]:
    """Validate proxy TLS Secret mount and cert-manager ClusterIssuer specification on disk."""
    if not certificate_manifest.exists():
        raise DeploymentPreflightError(f"Missing certificate manifest: {certificate_manifest}")
    cert_raw = certificate_manifest.read_text(encoding="utf-8")
    if "-----BEGIN " in cert_raw:
        raise DeploymentPreflightError(
            f"Committed PEM private key or certificate detected in {certificate_manifest}."
        )
    cert_doc = yaml.safe_load(cert_raw)
    if not isinstance(cert_doc, dict) or cert_doc.get("kind") != "Certificate":
        raise DeploymentPreflightError(
            f"Expected cert-manager Certificate in {certificate_manifest}."
        )

    spec = cert_doc.get("spec") or {}
    issuer_ref = spec.get("issuerRef") or {}
    if (
        issuer_ref.get("kind") != "ClusterIssuer"
        or issuer_ref.get("name") != "proofrail-internal-ca"
    ):
        raise DeploymentPreflightError(
            f"Certificate must reference ClusterIssuer 'proofrail-internal-ca' (got {issuer_ref!r})."
        )
    if spec.get("secretName") != "proofrail-egress-proxy-tls":
        raise DeploymentPreflightError(
            f"Certificate secretName must be 'proofrail-egress-proxy-tls' (got {spec.get('secretName')!r})."
        )

    dep_raw = deployments_manifest.read_text(encoding="utf-8")
    if "-----BEGIN " in dep_raw:
        raise DeploymentPreflightError(
            f"Committed PEM private key or certificate detected in {deployments_manifest}."
        )
    if verify_image_digest:
        pinned_image = verify_deployments_pinned(deployments_manifest)
    else:
        pinned_image = None

    return {
        "certificate_name": cert_doc["metadata"]["name"],
        "cluster_issuer": "proofrail-internal-ca",
        "secret_name": "proofrail-egress-proxy-tls",
        "pinned_image": pinned_image,
    }


def verify_cluster_tls_prerequisites(
    *,
    namespace: str = "proofrail",
    cluster_issuer: str = "proofrail-internal-ca",
    secret_name: str = "proofrail-egress-proxy-tls",
    certificate_name: str = "proofrail-egress-proxy-tls",
    kubectl_runner: KubectlRunner | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify ClusterIssuer Ready=True, cert-manager Certificate Ready, and valid TLS Secret entries."""
    runner = kubectl_runner or _default_kubectl
    ref_now = now or datetime.now(UTC)

    # 1. Verify ClusterIssuer exists and Ready condition is True
    rc, out, err = runner(["get", "clusterissuer", cluster_issuer, "-o", "json"])
    if rc != 0:
        raise DeploymentPreflightError(
            f"Required ClusterIssuer '{cluster_issuer}' missing or unreachable: {err.strip() or out.strip()}"
        )
    try:
        issuer_doc = json.loads(out)
    except Exception as exc:
        raise DeploymentPreflightError(
            f"Malformed ClusterIssuer JSON for '{cluster_issuer}': {exc}"
        ) from exc

    issuer_conditions = (issuer_doc.get("status") or {}).get("conditions") or []
    ready_cond = next(
        (c for c in issuer_conditions if isinstance(c, dict) and c.get("type") == "Ready"),
        None,
    )
    if not ready_cond or ready_cond.get("status") != "True":
        raise DeploymentPreflightError(
            f"ClusterIssuer '{cluster_issuer}' is not Ready (condition={ready_cond!r})."
        )

    # 2. Verify cert-manager Certificate object exists in target namespace and is Ready
    rc_cert, out_cert, err_cert = runner(
        ["get", "certificate", certificate_name, "-n", namespace, "-o", "json"]
    )
    if rc_cert != 0:
        raise DeploymentPreflightError(
            f"cert-manager Certificate '{namespace}/{certificate_name}' missing or unreachable: "
            f"{err_cert.strip() or out_cert.strip()}"
        )
    try:
        cert_obj = json.loads(out_cert)
    except Exception as exc:
        raise DeploymentPreflightError(f"Malformed Certificate JSON: {exc}") from exc
    cert_conditions = (cert_obj.get("status") or {}).get("conditions") or []
    cert_ready = next(
        (c for c in cert_conditions if isinstance(c, dict) and c.get("type") == "Ready"),
        None,
    )
    if not cert_ready or cert_ready.get("status") != "True":
        raise DeploymentPreflightError(
            f"Certificate '{namespace}/{certificate_name}' is not Ready (condition={cert_ready!r})."
        )

    # 3. Verify TLS Secret exists and contains valid matching tls.crt + tls.key (never emit key bytes)
    rc_sec, out_sec, err_sec = runner(["get", "secret", secret_name, "-n", namespace, "-o", "json"])
    if rc_sec != 0:
        raise DeploymentPreflightError(
            f"TLS Secret '{namespace}/{secret_name}' missing: {err_sec.strip() or out_sec.strip()}"
        )
    try:
        secret_obj = json.loads(out_sec)
    except Exception as exc:
        raise DeploymentPreflightError(f"Malformed Secret JSON for '{secret_name}': {exc}") from exc

    data = secret_obj.get("data") or {}
    if not isinstance(data, dict) or not data.get("tls.crt") or not data.get("tls.key"):
        raise DeploymentPreflightError(
            f"TLS Secret '{namespace}/{secret_name}' incomplete; both 'tls.crt' and 'tls.key' are required."
        )

    try:
        crt_pem = base64.b64decode(str(data["tls.crt"]), validate=True)
        key_pem = base64.b64decode(str(data["tls.key"]), validate=True)
    except Exception as exc:
        raise DeploymentPreflightError(
            f"TLS Secret '{namespace}/{secret_name}' contains invalid base64 encoding: {exc}"
        ) from exc

    if not crt_pem.strip() or not key_pem.strip():
        raise DeploymentPreflightError(
            f"TLS Secret '{namespace}/{secret_name}' contains empty certificate or private key."
        )

    try:
        loaded_cert = x509.load_pem_x509_certificate(crt_pem)
        loaded_key = serialization.load_pem_private_key(key_pem, password=None)
    except Exception as exc:
        raise DeploymentPreflightError(
            f"TLS Secret '{namespace}/{secret_name}' failed X.509 certificate or private key parsing: {exc}"
        ) from exc

    cert_pub_der = loaded_cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_pub_der = loaded_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if cert_pub_der != key_pub_der:
        raise DeploymentPreflightError(
            f"TLS Secret '{namespace}/{secret_name}' tls.key public key does not match tls.crt."
        )

    if loaded_cert.not_valid_after_utc <= ref_now:
        raise DeploymentPreflightError(
            f"TLS Secret '{namespace}/{secret_name}' certificate expired at {loaded_cert.not_valid_after_utc.isoformat()}."
        )

    return {
        "cluster_issuer": cluster_issuer,
        "cluster_issuer_ready": True,
        "certificate_name": certificate_name,
        "certificate_ready": True,
        "secret_name": secret_name,
        "namespace": namespace,
        "has_tls_crt": True,
        "has_tls_key": True,
        "not_after": loaded_cert.not_valid_after_utc.isoformat(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PROOFRAIL Kubernetes Deployment TLS Preflight.")
    parser.add_argument("--namespace", default="proofrail")
    parser.add_argument("--cluster-issuer", default="proofrail-internal-ca")
    parser.add_argument("--secret-name", default="proofrail-egress-proxy-tls")
    parser.add_argument("--certificate-name", default="proofrail-egress-proxy-tls")
    parser.add_argument(
        "--deployments-manifest",
        type=Path,
        default=Path("deploy/k8s/proofrail-deployments.yaml"),
    )
    parser.add_argument(
        "--certificate-manifest",
        type=Path,
        default=Path("deploy/k8s/proxy-tls-certificate.yaml"),
    )
    parser.add_argument(
        "--skip-digest-check",
        action="store_true",
        help="Skip image digest check during local pre-release static manifest verification.",
    )
    args = parser.parse_args(argv)

    try:
        manifest_info = verify_tls_manifests(
            deployments_manifest=args.deployments_manifest,
            certificate_manifest=args.certificate_manifest,
            verify_image_digest=not args.skip_digest_check,
        )
        cluster_info = verify_cluster_tls_prerequisites(
            namespace=args.namespace,
            cluster_issuer=args.cluster_issuer,
            secret_name=args.secret_name,
            certificate_name=args.certificate_name,
        )
    except DeploymentPreflightError as exc:
        print(f"DEPLOYMENT PREFLIGHT FAILED: {exc}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {"status": "PASSED", "manifests": manifest_info, "cluster_tls": cluster_info}, indent=2
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
