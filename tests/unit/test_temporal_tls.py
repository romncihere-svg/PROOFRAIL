"""Temporal TLS/mTLS configuration tests."""

from __future__ import annotations

from pathlib import Path

from temporalio.client import TLSConfig

from proofrail.core.config import Settings
from proofrail.orchestration.temporal import build_temporal_connect_options


def test_development_temporal_connection_remains_plaintext_only_when_explicitly_unsecured() -> None:
    settings = Settings(environment="development", temporal_tls_enabled=False)
    assert build_temporal_connect_options(settings) == {}


def test_temporal_tls_can_use_system_trust_and_api_key() -> None:
    settings = Settings(
        environment="development",
        temporal_tls_enabled=True,
        temporal_api_key="temporal-api-key-for-tests",
    )
    options = build_temporal_connect_options(settings)
    assert options["tls"] is True
    assert options["api_key"] == "temporal-api-key-for-tests"


def test_temporal_mtls_loads_client_identity_and_private_ca(tmp_path: Path) -> None:
    ca = tmp_path / "ca.crt"
    cert = tmp_path / "client.crt"
    key = tmp_path / "client.key"
    ca.write_bytes(b"test-ca-pem")
    cert.write_bytes(b"test-client-cert-pem")
    key.write_bytes(b"test-client-key-pem")

    settings = Settings(
        environment="development",
        temporal_tls_enabled=True,
        temporal_tls_ca_cert_path=str(ca),
        temporal_tls_client_cert_path=str(cert),
        temporal_tls_client_key_path=str(key),
        temporal_tls_server_name="temporal.internal",
    )
    options = build_temporal_connect_options(settings)

    assert isinstance(options["tls"], TLSConfig)
    assert options["tls"].server_root_ca_cert == b"test-ca-pem"
    assert options["tls"].client_cert == b"test-client-cert-pem"
    assert options["tls"].client_private_key == b"test-client-key-pem"
    assert options["tls"].domain == "temporal.internal"
