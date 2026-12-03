"""Authenticated TLS connection helpers for the Temporal frontend."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from temporalio.client import Client, TLSConfig

from proofrail.core.config import Settings


def build_temporal_connect_options(settings: Settings) -> dict[str, Any]:
    """Build verified TLS and optional authentication arguments for Client.connect."""
    if not settings.temporal_tls_enabled:
        if settings.environment in ("staging", "production") and settings.temporal_enabled:
            raise RuntimeError(
                "Temporal TLS is mandatory when Temporal is enabled in staging/production."
            )
        return {"api_key": settings.temporal_api_key} if settings.temporal_api_key else {}

    cert_path = settings.temporal_tls_client_cert_path
    key_path = settings.temporal_tls_client_key_path
    if bool(cert_path) != bool(key_path):
        raise RuntimeError("Temporal mTLS requires both client certificate and private key paths.")

    tls_config: bool | TLSConfig
    ca_bytes = (
        Path(settings.temporal_tls_ca_cert_path).read_bytes()
        if settings.temporal_tls_ca_cert_path
        else None
    )
    if cert_path and key_path:
        tls_config = TLSConfig(
            server_root_ca_cert=ca_bytes,
            client_cert=Path(cert_path).read_bytes(),
            client_private_key=Path(key_path).read_bytes(),
            domain=settings.temporal_tls_server_name,
        )
    elif ca_bytes is not None or settings.temporal_tls_server_name:
        tls_config = TLSConfig(
            server_root_ca_cert=ca_bytes,
            domain=settings.temporal_tls_server_name,
        )
    else:
        tls_config = True

    options: dict[str, Any] = {"tls": tls_config}
    if settings.temporal_api_key:
        options["api_key"] = settings.temporal_api_key
    return options


async def connect_temporal_client(
    settings: Settings,
    *,
    temporal_host: str | None = None,
    temporal_namespace: str | None = None,
) -> Client:
    """Connect to Temporal using the configured TLS/mTLS and authentication policy."""
    return await Client.connect(
        temporal_host or settings.temporal_host,
        namespace=temporal_namespace or settings.temporal_namespace,
        **build_temporal_connect_options(settings),
    )
