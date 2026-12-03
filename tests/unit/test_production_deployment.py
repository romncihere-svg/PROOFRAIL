"""Production overlay static preflight regression tests."""

from __future__ import annotations

import base64
import hashlib
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from scripts.production_preflight import (
    ProductionPreflightError,
    _verify_runtime_secret_contract,
    _verify_temporal_mtls_secret,
    verify_static_release,
)
from scripts.stamp_k8s_image_digest import stamp_deployments_image

ROOT = Path(__file__).resolve().parents[2]
K8S = ROOT / "deploy" / "k8s"


def _release_fixture(tmp_path: Path) -> Path:
    shutil.copy2(K8S / "proofrail-deployments.yaml", tmp_path / "proofrail-deployments.yaml")
    for name in (
        "network-policy-worker.yaml",
        "network-policy-proxy.yaml",
        "proxy-tls-certificate.yaml",
    ):
        shutil.copy2(K8S / name, tmp_path / name)
    shutil.copytree(K8S / "production", tmp_path / "production")
    digest = hashlib.sha256(b"proofrail-production-preflight-test-image").hexdigest()
    pinned = stamp_deployments_image(
        tmp_path / "proofrail-deployments.yaml",
        image_repo="ghcr.io/romncihere-svg/proofrail-api",
        digest=f"sha256:{digest}",
    )
    (tmp_path / "IMAGE_DIGEST.txt").write_text(pinned + "\n", encoding="utf-8")
    shutil.copy2(
        tmp_path / "proofrail-deployments.yaml",
        tmp_path / "production" / "proofrail-deployments.yaml",
    )
    return tmp_path


def test_production_overlay_passes_static_release_preflight(tmp_path: Path) -> None:
    release = _release_fixture(tmp_path)
    result = verify_static_release(release)

    assert result["status"] == "PASSED"
    assert result["external_secret"] == "proofrail-runtime"
    assert result["cluster_secret_store"] == "proofrail-production"
    assert set(result["hpa_coverage"]) == {
        "proofrail-api",
        "proofrail-egress-proxy",
        "proofrail-worker",
    }
    assert set(result["pdb_coverage"]) == {
        "proofrail-api",
        "proofrail-egress-proxy",
        "proofrail-worker",
    }
    assert result["pod_security"] == "restricted"
    assert result["managed_stateful_dependencies"] is True


def test_production_overlay_rejects_single_replica_demo_dependencies(tmp_path: Path) -> None:
    release = _release_fixture(tmp_path)
    path = release / "production" / "kustomization.yaml"
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    config["resources"].append("../dependencies.yaml")
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")

    with pytest.raises(ProductionPreflightError, match="single-replica"):
        verify_static_release(release)


def test_production_overlay_rejects_unready_external_secret_contract(tmp_path: Path) -> None:
    release = _release_fixture(tmp_path)
    path = release / "production" / "external-secrets.yaml"
    docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    docs[0]["spec"]["secretStoreRef"]["name"] = "default"
    path.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="utf-8")

    with pytest.raises(ProductionPreflightError, match="ClusterSecretStore"):
        verify_static_release(release)


def test_production_overlay_rejects_missing_hpa_coverage(tmp_path: Path) -> None:
    release = _release_fixture(tmp_path)
    path = release / "production" / "autoscaling.yaml"
    docs = [doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if doc]
    docs = [
        doc
        for doc in docs
        if not (
            doc.get("kind") == "HorizontalPodAutoscaler"
            and doc.get("metadata", {}).get("name") == "proofrail-worker"
        )
    ]
    path.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="utf-8")

    with pytest.raises(ProductionPreflightError, match="HPA coverage"):
        verify_static_release(release)


def _secret_doc(values: dict[str, str]) -> dict[str, dict[str, str]]:
    return {
        "data": {
            key: base64.b64encode(value.encode("utf-8")).decode("ascii")
            for key, value in values.items()
        }
    }


def _valid_runtime_secret_values() -> dict[str, str]:
    passwords = {
        "DATABASE_PASSWORD": "db-app-secret",
        "MIGRATION_PASSWORD": "db-migration-secret",
        "AUTH_DATABASE_PASSWORD": "db-auth-secret",
        "RECOVERY_DATABASE_PASSWORD": "db-recovery-secret",
        "DISPATCHER_DATABASE_PASSWORD": "db-dispatcher-secret",
        "PROXY_DATABASE_PASSWORD": "db-proxy-secret",
        "REDIS_PASSWORD": "redis-runtime-secret",
    }
    host = "postgres.cluster.rds.amazonaws.com"
    async_urls = {
        "DATABASE_URL": f"postgresql+asyncpg://proofrail_app:{passwords['DATABASE_PASSWORD']}@{host}:5432/proofrail?ssl=verify-full",
        "AUTH_DATABASE_URL_OVERRIDE": f"postgresql+asyncpg://proofrail_auth:{passwords['AUTH_DATABASE_PASSWORD']}@{host}:5432/proofrail?ssl=verify-full",
        "RECOVERY_DATABASE_URL_OVERRIDE": f"postgresql+asyncpg://proofrail_recovery:{passwords['RECOVERY_DATABASE_PASSWORD']}@{host}:5432/proofrail?ssl=verify-full",
        "DISPATCHER_DATABASE_URL_OVERRIDE": f"postgresql+asyncpg://proofrail_dispatcher:{passwords['DISPATCHER_DATABASE_PASSWORD']}@{host}:5432/proofrail?ssl=verify-full",
        "PROXY_DATABASE_URL_OVERRIDE": f"postgresql+asyncpg://proofrail_proxy:{passwords['PROXY_DATABASE_PASSWORD']}@{host}:5432/proofrail?ssl=verify-full",
    }
    sync_urls = {
        "DATABASE_SYNC_URL": f"postgresql+psycopg://proofrail_app:{passwords['DATABASE_PASSWORD']}@{host}:5432/proofrail?sslmode=verify-full",
        "MIGRATION_DATABASE_URL_OVERRIDE": f"postgresql+psycopg://proofrail_migrator:{passwords['MIGRATION_PASSWORD']}@{host}:5432/proofrail?sslmode=verify-full",
    }
    return {
        **passwords,
        **async_urls,
        **sync_urls,
        "SECRET_KEY": "s" * 48,
        "INTERNAL_AUTH_KEY_ID": "production-internal-v1",
        "INTERNAL_AUTH_SECRET": "i" * 48,
        "DEFAULT_TENANT_ID": "null",
        "CORS_ALLOWED_ORIGINS": '["https://app.proofrail.example"]',
        "REDIS_URL": f"rediss://default:{passwords['REDIS_PASSWORD']}@primary.cache.amazonaws.com:6379/0",
        "TEMPORAL_HOST": "temporal.prod.internal:7233",
        "CREDENTIAL_AUTHORITY_URL": "https://vault.prod.internal:8200",
        "CREDENTIAL_AUTHORITY_TOKEN": "vault-token-for-production",
        "EVIDENCE_SIGNER_URL": "https://signer.prod.internal:8200",
        "EVIDENCE_SIGNER_TOKEN": "evidence-signer-production-token",
        "EVIDENCE_SIGNER_KEY_VERSION": "production-ed25519-v1",
        "EVIDENCE_TRUSTED_PUBLIC_KEYS": '{"production-ed25519-v1":"trusted-public-key-pem"}',
        "S3_WORM_BUCKET": "proofrail-production-worm",
        "S3_WORM_RETENTION_DAYS": "365",
        "S3_EPHEMERAL_BUCKET": "proofrail-production-ephemeral",
        "STREAM_C_KMS_URL": "https://kms.us-east-1.amazonaws.com",
        "STREAM_C_KMS_TOKEN": "stream-c-production-kms-token",
        "STREAM_C_KMS_KEY_ID": "alias/proofrail-stream-c",
        "OTEL_EXPORTER_OTLP_ENDPOINT": "https://otel.prod.internal:4317",
    }


def test_production_runtime_secret_contract_requires_tls_and_separate_roles() -> None:
    result = _verify_runtime_secret_contract(_secret_doc(_valid_runtime_secret_values()))
    assert result["status"] == "PASSED"
    assert result["postgres_role_urls_tls_verified"] == 7
    assert result["redis_tls"] is True
    assert result["tenant_fallback_disabled"] is True


def test_production_runtime_secret_contract_rejects_plaintext_postgres() -> None:
    values = _valid_runtime_secret_values()
    values["DATABASE_URL"] = values["DATABASE_URL"].replace("ssl=verify-full", "ssl=disable")

    with pytest.raises(ProductionPreflightError, match="ssl=verify-full"):
        _verify_runtime_secret_contract(_secret_doc(values))


def test_temporal_mtls_preflight_validates_client_key_pair() -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "proofrail-temporal-client")])
    now = datetime.now(UTC).replace(tzinfo=None)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    secret = _secret_doc(
        {
            "tls.crt": cert_pem.decode("ascii"),
            "tls.key": key_pem.decode("ascii"),
            "ca.crt": cert_pem.decode("ascii"),
        }
    )

    result = _verify_temporal_mtls_secret(secret)
    assert result["status"] == "PASSED"
    assert result["private_key_matches"] is True
