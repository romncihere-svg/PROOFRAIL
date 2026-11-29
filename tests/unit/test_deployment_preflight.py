"""Regression tests for Kubernetes TLS deployment preflight (ClusterIssuer proofrail-internal-ca & Secret)."""

from __future__ import annotations

import base64
import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from scripts.deployment_preflight import (
    DeploymentPreflightError,
    main,
    verify_cluster_tls_prerequisites,
    verify_tls_manifests,
)
from scripts.stamp_k8s_image_digest import stamp_deployments_image


def _generate_ephemeral_ecdsa_cert(*, expired: bool = False) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    not_before = now - timedelta(days=30 if expired else 1)
    not_after = now - timedelta(days=1) if expired else now + timedelta(days=90)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(
                NameOID.COMMON_NAME, "proofrail-egress-proxy.proofrail.svc.cluster.local"
            )
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


def test_verify_tls_manifests_validates_cluster_issuer_and_fails_on_bad_cert(
    tmp_path: Path,
) -> None:
    root = Path(__file__).resolve().parent.parent.parent
    dep_copy = tmp_path / "proofrail-deployments.yaml"
    cert_copy = tmp_path / "proxy-tls-certificate.yaml"
    shutil.copyfile(root / "deploy" / "k8s" / "proofrail-deployments.yaml", dep_copy)
    shutil.copyfile(root / "deploy" / "k8s" / "proxy-tls-certificate.yaml", cert_copy)

    # Unstamped manifest passes only when verify_image_digest=False, fails fail-closed by default
    with pytest.raises(ValueError):
        verify_tls_manifests(
            deployments_manifest=dep_copy,
            certificate_manifest=cert_copy,
            verify_image_digest=True,
        )

    real_digest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    stamp_deployments_image(
        dep_copy, image_repo="ghcr.io/proofrail-org/proofrail-api", digest=real_digest
    )
    res = verify_tls_manifests(
        deployments_manifest=dep_copy,
        certificate_manifest=cert_copy,
        verify_image_digest=True,
    )
    assert res["cluster_issuer"] == "proofrail-internal-ca"
    assert res["secret_name"] == "proofrail-egress-proxy-tls"

    # Wrong ClusterIssuer fails preflight
    cert_copy.write_text(
        cert_copy.read_text(encoding="utf-8").replace("proofrail-internal-ca", "wrong-issuer"),
        encoding="utf-8",
    )
    with pytest.raises(DeploymentPreflightError, match="proofrail-internal-ca"):
        verify_tls_manifests(
            deployments_manifest=dep_copy,
            certificate_manifest=cert_copy,
            verify_image_digest=True,
        )


def test_cluster_tls_preflight_requires_ready_issuer_certificate_and_valid_secret() -> None:
    cert_pem, key_pem = _generate_ephemeral_ecdsa_cert(expired=False)
    _, other_key_pem = _generate_ephemeral_ecdsa_cert(expired=False)
    expired_cert_pem, expired_key_pem = _generate_ephemeral_ecdsa_cert(expired=True)

    state: dict[str, Any] = {
        "issuer_rc": 0,
        "issuer_ready": "True",
        "cert_rc": 0,
        "cert_ready": "True",
        "secret_rc": 0,
        "crt_b64": base64.b64encode(cert_pem).decode("ascii"),
        "key_b64": base64.b64encode(key_pem).decode("ascii"),
    }

    def _mock_kubectl(args: list[str]) -> tuple[int, str, str]:
        if args[:2] == ["get", "clusterissuer"]:
            if state["issuer_rc"] != 0:
                return (
                    1,
                    "",
                    'Error from server (NotFound): clusterissuers.cert-manager.io "proofrail-internal-ca" not found',
                )
            return (
                0,
                json.dumps(
                    {"status": {"conditions": [{"type": "Ready", "status": state["issuer_ready"]}]}}
                ),
                "",
            )
        if args[:2] == ["get", "certificate"]:
            if state["cert_rc"] != 0:
                return 1, "", "certificates.cert-manager.io not found"
            return (
                0,
                json.dumps(
                    {"status": {"conditions": [{"type": "Ready", "status": state["cert_ready"]}]}}
                ),
                "",
            )
        if args[:2] == ["get", "secret"]:
            if state["secret_rc"] != 0:
                return 1, "", 'secrets "proofrail-egress-proxy-tls" not found'
            data: dict[str, str] = {}
            if state["crt_b64"] is not None:
                data["tls.crt"] = state["crt_b64"]
            if state["key_b64"] is not None:
                data["tls.key"] = state["key_b64"]
            return 0, json.dumps({"type": "kubernetes.io/tls", "data": data}), ""
        raise AssertionError(f"Unexpected kubectl invocation: {args}")

    # 1. Valid cluster state passes and leaks zero key material
    ok = verify_cluster_tls_prerequisites(kubectl_runner=_mock_kubectl)
    assert ok["cluster_issuer_ready"] is True
    assert ok["certificate_ready"] is True
    assert ok["has_tls_crt"] is True and ok["has_tls_key"] is True
    assert "BEGIN PRIVATE KEY" not in json.dumps(ok)

    # 2. Missing ClusterIssuer fails preflight
    state["issuer_rc"] = 1
    with pytest.raises(DeploymentPreflightError, match="proofrail-internal-ca"):
        verify_cluster_tls_prerequisites(kubectl_runner=_mock_kubectl)
    state["issuer_rc"] = 0

    # 3. Unready ClusterIssuer fails preflight
    state["issuer_ready"] = "False"
    with pytest.raises(DeploymentPreflightError, match="not Ready"):
        verify_cluster_tls_prerequisites(kubectl_runner=_mock_kubectl)
    state["issuer_ready"] = "True"

    # 4. Unready Certificate fails preflight
    state["cert_ready"] = "False"
    with pytest.raises(DeploymentPreflightError, match="Certificate"):
        verify_cluster_tls_prerequisites(kubectl_runner=_mock_kubectl)
    state["cert_ready"] = "True"

    # 5. Missing TLS Secret or missing tls.key / tls.crt fails preflight
    state["secret_rc"] = 1
    with pytest.raises(DeploymentPreflightError, match="Secret"):
        verify_cluster_tls_prerequisites(kubectl_runner=_mock_kubectl)
    state["secret_rc"] = 0

    state["key_b64"] = None
    with pytest.raises(DeploymentPreflightError, match="tls.key"):
        verify_cluster_tls_prerequisites(kubectl_runner=_mock_kubectl)

    # 6. Mismatched tls.key vs tls.crt fails preflight
    state["key_b64"] = base64.b64encode(other_key_pem).decode("ascii")
    with pytest.raises(DeploymentPreflightError, match="does not match"):
        verify_cluster_tls_prerequisites(kubectl_runner=_mock_kubectl)

    # 7. Expired certificate fails preflight
    state["crt_b64"] = base64.b64encode(expired_cert_pem).decode("ascii")
    state["key_b64"] = base64.b64encode(expired_key_pem).decode("ascii")
    with pytest.raises(DeploymentPreflightError, match="expired"):
        verify_cluster_tls_prerequisites(kubectl_runner=_mock_kubectl)


def test_deployment_preflight_cli_fails_closed_without_cluster(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = Path(__file__).resolve().parent.parent.parent
    dep_copy = tmp_path / "dep.yaml"
    shutil.copyfile(root / "deploy" / "k8s" / "proofrail-deployments.yaml", dep_copy)
    stamp_deployments_image(
        dep_copy,
        image_repo="ghcr.io/proofrail-org/proofrail-api",
        digest="sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    )

    def _failing_kubectl(_args: list[str]) -> tuple[int, str, str]:
        return 1, "", "connection refused"

    monkeypatch.setattr("scripts.deployment_preflight._default_kubectl", _failing_kubectl)
    rc = main(
        [
            "--deployments-manifest",
            str(dep_copy),
            "--certificate-manifest",
            str(root / "deploy" / "k8s" / "proxy-tls-certificate.yaml"),
        ]
    )
    assert rc == 1
