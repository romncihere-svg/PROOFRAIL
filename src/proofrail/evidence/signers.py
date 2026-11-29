"""Evidence Ledger Signing Adapters (External HTTPS KMS/Vault + Local Dev/Test Ed25519)."""

from __future__ import annotations

import hashlib
import os
from typing import Protocol

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from proofrail.core.config import Settings, get_settings
from proofrail.core.logging import get_logger

logger = get_logger(__name__)


class EvidenceSignerUnavailableError(RuntimeError):
    """Raised fail-closed when production external evidence signer is misconfigured or unreachable."""


class EvidenceSignatureVerificationError(RuntimeError):
    """Raised when signature verification fails or key version is untrusted/revoked."""


def _validate_ed25519_public_pem(pem_str: str) -> Ed25519PublicKey:
    try:
        loaded = serialization.load_pem_public_key(pem_str.encode("utf-8"))
    except Exception as err:
        raise EvidenceSignatureVerificationError(f"Invalid PEM public key: {err}") from err
    if not isinstance(loaded, Ed25519PublicKey):
        raise EvidenceSignatureVerificationError("Trusted public key must be Ed25519.")
    return loaded


def _normalize_pem(pub_key: Ed25519PublicKey) -> str:
    return pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


class EvidenceSigner(Protocol):
    """Protocol implemented by external KMS/Vault signers and dev Ed25519 signers."""

    key_version: str
    signer_kind: str

    def public_key_pem(self) -> str: ...
    def sign_digest(self, digest_hex: str) -> str: ...
    def verify_digest(self, digest_hex: str, signature_str: str) -> bool: ...


class LocalEd25519EvidenceSigner:
    """Deterministic Ed25519 evidence signer strictly for local development and testing."""

    def __init__(
        self,
        *,
        seed_material: str,
        key_version: str = "dev-ed25519-v1",
        allow_outside_dev: bool = False,
    ) -> None:
        if not allow_outside_dev:
            raw_env = os.environ.get("ENVIRONMENT", "").strip().lower()
            if raw_env in ("staging", "production"):
                raise EvidenceSignerUnavailableError(
                    f"LocalEd25519EvidenceSigner is prohibited in '{raw_env}'."
                )
            try:
                env = get_settings().environment
            except Exception as err:
                if raw_env in ("development", "testing"):
                    env = raw_env
                else:
                    raise EvidenceSignerUnavailableError(
                        "Cannot verify non-production environment for LocalEd25519EvidenceSigner."
                    ) from err
            if env in ("staging", "production"):
                raise EvidenceSignerUnavailableError(
                    f"LocalEd25519EvidenceSigner is prohibited in '{env}'."
                )
        self.key_version = key_version
        self.signer_kind = "local_ed25519_dev"
        seed = hashlib.sha256(f"proofrail-ledger-ed25519:{seed_material}".encode()).digest()
        self._private_key = Ed25519PrivateKey.from_private_bytes(seed)
        self._public_key = self._private_key.public_key()

    def public_key_pem(self) -> str:
        return _normalize_pem(self._public_key)

    def sign_digest(self, digest_hex: str) -> str:
        sig = self._private_key.sign(digest_hex.encode("utf-8"))
        return f"ed25519:{sig.hex()}"

    def verify_digest(self, digest_hex: str, signature_str: str) -> bool:
        return verify_ed25519_signature(self.public_key_pem(), digest_hex, signature_str)


class ExternalHttpKmsEvidenceSigner:
    """Fail-closed external Vault Transit / KMS HTTPS signing adapter for staging/production."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        auth_token: str,
        trusted_public_keys: dict[str, str],
        key_version: str = "kms-ed25519-v1",
        revoked_key_versions: list[str] | set[str] | None = None,
        ca_cert_path: str | None = None,
        verify_tls: bool = True,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not endpoint_url.startswith("https://"):
            raise EvidenceSignerUnavailableError(
                "External KMS evidence signer requires an HTTPS endpoint."
            )
        if not auth_token or len(auth_token.strip()) < 16:
            raise EvidenceSignerUnavailableError(
                "External KMS evidence signer requires an authenticated token (>=16 chars)."
            )
        if not verify_tls:
            raise EvidenceSignerUnavailableError(
                "TLS certificate verification cannot be disabled on external KMS evidence signer."
            )
        self.endpoint_url = endpoint_url.rstrip("/")
        self.auth_token = auth_token.strip()
        self.revoked_key_versions: set[str] = set(revoked_key_versions or ())
        self.trusted_public_keys: dict[str, str] = {
            kv: _normalize_pem(_validate_ed25519_public_pem(pem))
            for kv, pem in trusted_public_keys.items()
        }
        if key_version in self.revoked_key_versions:
            raise EvidenceSignerUnavailableError(
                f"Configured signing key_version '{key_version}' is marked revoked."
            )
        if key_version not in self.trusted_public_keys:
            raise EvidenceSignerUnavailableError(
                f"Active key_version '{key_version}' is missing from independently provisioned trusted_public_keys."
            )
        self.key_version = key_version
        self.signer_kind = "external_http_kms"
        self.verify_tls: bool | str = ca_cert_path if ca_cert_path else True
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def _client(self) -> httpx.Client:
        if self._transport is not None:
            return httpx.Client(transport=self._transport, timeout=self.timeout_seconds)
        return httpx.Client(verify=self.verify_tls, timeout=self.timeout_seconds)

    def public_key_pem(self) -> str:
        if self.key_version not in self.trusted_public_keys:
            raise EvidenceSignerUnavailableError(
                f"Trusted public key unavailable for active key_version '{self.key_version}'."
            )
        return self.trusted_public_keys[self.key_version]

    def rotate_key_version(self, new_key_version: str, new_public_pem: str) -> None:
        """Rotate signing key version with explicit trusted public key validation."""
        if not new_key_version.strip():
            raise ValueError("new_key_version cannot be empty.")
        if new_key_version in self.revoked_key_versions:
            raise EvidenceSignerUnavailableError(
                f"Cannot rotate to revoked key_version '{new_key_version}'."
            )
        norm = _normalize_pem(_validate_ed25519_public_pem(new_public_pem))
        self.trusted_public_keys[new_key_version] = norm
        self.key_version = new_key_version

    def verify_startup_health(self) -> None:
        """Execute authenticated external health and public-key consistency check; fail closed on mismatch."""
        headers = {"Authorization": f"Bearer {self.auth_token}"}
        try:
            with self._client() as client:
                h_resp = client.get(f"{self.endpoint_url}/health", headers=headers)
                h_resp.raise_for_status()
                pk_resp = client.get(
                    f"{self.endpoint_url}/public-key",
                    params={"key_version": self.key_version},
                    headers=headers,
                )
                pk_resp.raise_for_status()
                data = pk_resp.json()
        except Exception as err:
            raise EvidenceSignerUnavailableError(
                f"External KMS evidence signer health/key verification failed: {err}"
            ) from err

        reported_pem = str(data.get("public_key_pem") or "")
        reported_kv = str(data.get("key_version") or "")
        if reported_kv != self.key_version:
            raise EvidenceSignerUnavailableError(
                f"External KMS key_version mismatch: expected '{self.key_version}', got '{reported_kv}'."
            )
        norm_reported = _normalize_pem(_validate_ed25519_public_pem(reported_pem))
        if norm_reported != self.public_key_pem():
            raise EvidenceSignerUnavailableError(
                f"External KMS public key for '{self.key_version}' does not match trusted public key provision."
            )

    def sign_digest(self, digest_hex: str) -> str:
        """Request Ed25519 signature from external KMS and verify against trusted local public key."""
        if self.key_version in self.revoked_key_versions:
            raise EvidenceSignerUnavailableError(
                f"Signing aborted: key_version '{self.key_version}' is revoked."
            )
        headers = {"Authorization": f"Bearer {self.auth_token}"}
        try:
            with self._client() as client:
                resp = client.post(
                    f"{self.endpoint_url}/sign",
                    json={"digest": digest_hex, "key_version": self.key_version},
                    headers=headers,
                )
                resp.raise_for_status()
                body = resp.json()
        except Exception as err:
            raise EvidenceSignerUnavailableError(
                f"External KMS signing request failed: {err}"
            ) from err

        returned_kv = str(body.get("key_version") or self.key_version)
        if returned_kv != self.key_version:
            raise EvidenceSignerUnavailableError(
                f"External KMS signed with unexpected key_version '{returned_kv}' (expected '{self.key_version}')."
            )
        sig = str(body.get("signature") or "")
        if not self.verify_digest(digest_hex, sig):
            raise EvidenceSignatureVerificationError(
                "External KMS returned signature that failed local trusted public-key verification."
            )
        return sig

    def verify_digest(self, digest_hex: str, signature_str: str) -> bool:
        return verify_ed25519_signature(self.public_key_pem(), digest_hex, signature_str)


def verify_ed25519_signature(public_key_pem: str, digest_hex: str, signature_str: str) -> bool:
    """Verify an Ed25519 signature offline using a PEM-encoded public key."""
    if not signature_str.startswith("ed25519:"):
        return False
    raw_hex = signature_str.removeprefix("ed25519:")
    try:
        sig_bytes = bytes.fromhex(raw_hex)
        loaded = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        if not isinstance(loaded, Ed25519PublicKey):
            return False
        loaded.verify(sig_bytes, digest_hex.encode("utf-8"))
        return True
    except (ValueError, InvalidSignature):
        return False


def get_evidence_signer(
    settings: Settings | None = None,
    *,
    external_transport: httpx.BaseTransport | None = None,
) -> EvidenceSigner:
    """Environment-aware evidence signer factory failing closed in staging/production."""
    cfg = settings or get_settings()
    backend = (cfg.evidence_signer_backend or "").strip().lower()

    if cfg.environment in ("staging", "production"):
        if backend in ("local", "local_ed25519", "local_ed25519_dev"):
            raise EvidenceSignerUnavailableError(
                f"Local evidence signer is strictly forbidden in '{cfg.environment}'."
            )
        if not cfg.evidence_signer_url:
            raise EvidenceSignerUnavailableError(
                f"EVIDENCE_SIGNER_URL is mandatory in '{cfg.environment}'."
            )
        if not cfg.evidence_signer_token:
            raise EvidenceSignerUnavailableError(
                f"EVIDENCE_SIGNER_TOKEN is mandatory in '{cfg.environment}'."
            )
        return ExternalHttpKmsEvidenceSigner(
            endpoint_url=cfg.evidence_signer_url,
            auth_token=cfg.evidence_signer_token,
            trusted_public_keys=cfg.evidence_trusted_public_keys,
            key_version=cfg.evidence_signer_key_version,
            revoked_key_versions=cfg.evidence_revoked_key_versions,
            ca_cert_path=cfg.evidence_signer_ca_cert_path,
            verify_tls=cfg.evidence_signer_verify_tls,
            transport=external_transport,
        )

    # Development / testing: opt-in external KMS when explicitly configured
    if backend == "external_http_kms":
        if not cfg.evidence_signer_url or not cfg.evidence_signer_token:
            raise EvidenceSignerUnavailableError(
                "EVIDENCE_SIGNER_URL and EVIDENCE_SIGNER_TOKEN are required when backend='external_http_kms'."
            )
        return ExternalHttpKmsEvidenceSigner(
            endpoint_url=cfg.evidence_signer_url,
            auth_token=cfg.evidence_signer_token,
            trusted_public_keys=cfg.evidence_trusted_public_keys,
            key_version=cfg.evidence_signer_key_version,
            revoked_key_versions=cfg.evidence_revoked_key_versions,
            ca_cert_path=cfg.evidence_signer_ca_cert_path,
            verify_tls=cfg.evidence_signer_verify_tls,
            transport=external_transport,
        )

    return LocalEd25519EvidenceSigner(
        seed_material=cfg.ledger_hmac_secret or "dev-evidence-seed",
        key_version=cfg.evidence_signer_key_version or f"{cfg.environment}-ed25519-v1",
    )


def initialize_evidence_signer_startup(
    settings: Settings | None = None,
    *,
    external_transport: httpx.BaseTransport | None = None,
) -> EvidenceSigner:
    """Validate and health-check active evidence signer during application startup."""
    cfg = settings or get_settings()
    signer = get_evidence_signer(cfg, external_transport=external_transport)
    if isinstance(signer, ExternalHttpKmsEvidenceSigner):
        signer.verify_startup_health()
    return signer
