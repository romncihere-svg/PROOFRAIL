"""Real S3 Object Lock COMPLIANCE WORM Storage and Stream C Ephemeral S3 Store."""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import boto3  # type: ignore[import-untyped]
from botocore.exceptions import BotoCoreError, ClientError  # type: ignore[import-untyped]

from proofrail.core.config import Settings, get_settings


class WormStorageUnavailableError(RuntimeError):
    """Raised fail-closed when WORM object storage or Compliance lock verification fails."""


class EphemeralStorageUnavailableError(RuntimeError):
    """Raised fail-closed when Stream C ephemeral object storage or KMS fails."""


class WormArchiveBackend(Protocol):
    """Protocol implemented by S3 Object Lock WORM archive and local dev/test archive."""

    def verify_compliance_ready(self) -> None: ...
    def write_manifest(self, *, key: str, payload: bytes) -> str: ...


class S3WormArchive:
    """AWS S3 / S3-compatible WORM uploader enforcing Bucket Object Lock COMPLIANCE mode."""

    def __init__(
        self,
        *,
        bucket: str,
        retention_days: int = 365,
        endpoint_url: str | None = None,
        verify_tls: bool | str = True,
        s3_client: Any = None,
    ) -> None:
        if not bucket or not bucket.strip():
            raise WormStorageUnavailableError("S3_WORM_BUCKET must be configured and non-empty.")
        self.bucket = bucket.strip()
        self.retention_days = max(1, retention_days)
        self.endpoint_url = endpoint_url
        self._client = s3_client or boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            verify=verify_tls,
        )

    def verify_compliance_ready(self) -> None:
        """Confirm bucket exists and Object Lock COMPLIANCE mode is enabled."""
        try:
            self._client.head_bucket(Bucket=self.bucket)
            lock_cfg = self._client.get_object_lock_configuration(Bucket=self.bucket)
        except (BotoCoreError, ClientError) as err:
            raise WormStorageUnavailableError(
                f"S3 WORM bucket '{self.bucket}' unreachable or Object Lock unconfigured: {err}"
            ) from err

        cfg = lock_cfg.get("ObjectLockConfiguration") or {}
        if cfg.get("ObjectLockEnabled") != "Enabled":
            raise WormStorageUnavailableError(
                f"S3 WORM bucket '{self.bucket}' does not have ObjectLockEnabled='Enabled'."
            )
        rule = (cfg.get("Rule") or {}).get("DefaultRetention") or {}
        mode = rule.get("Mode")
        if mode != "COMPLIANCE":
            raise WormStorageUnavailableError(
                f"S3 WORM bucket '{self.bucket}' DefaultRetention Mode must be 'COMPLIANCE' (got {mode!r})."
            )

    def write_manifest(self, *, key: str, payload: bytes) -> str:
        """Verify bucket Compliance lock, upload manifest with Compliance retention, and verify stored metadata."""
        self.verify_compliance_ready()
        retain_until = datetime.now(UTC) + timedelta(days=self.retention_days)
        content_md5 = base64.b64encode(hashlib.md5(payload, usedforsecurity=False).digest()).decode(
            "ascii"
        )
        try:
            self._client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=payload,
                ContentType="application/json",
                ContentMD5=content_md5,
                ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate=retain_until,
            )
            ret = self._client.get_object_retention(Bucket=self.bucket, Key=key)
            head = self._client.head_object(Bucket=self.bucket, Key=key)
        except (BotoCoreError, ClientError) as err:
            raise WormStorageUnavailableError(
                f"Failed writing or verifying S3 WORM manifest s3://{self.bucket}/{key}: {err}"
            ) from err

        retention_info = ret.get("Retention") or {}
        if retention_info.get("Mode") != "COMPLIANCE":
            raise WormStorageUnavailableError(
                f"Post-upload verification failed: s3://{self.bucket}/{key} Mode={retention_info.get('Mode')!r} != 'COMPLIANCE'."
            )
        if int(head.get("ContentLength", -1)) != len(payload):
            raise WormStorageUnavailableError(
                f"Post-upload verification failed: length mismatch for s3://{self.bucket}/{key}."
            )
        return f"s3://{self.bucket}/{key}"


class LocalWormArchive:
    """Development/testing-only filesystem archive for Merkle manifests (prohibited in staging/production)."""

    def __init__(
        self, base_dir: Path | str | None = None, settings: Settings | None = None
    ) -> None:
        cfg = settings or get_settings()
        if cfg.environment in ("staging", "production"):
            raise WormStorageUnavailableError(
                f"LocalWormArchive is strictly prohibited in '{cfg.environment}'; real S3 WORM COMPLIANCE storage required."
            )
        self.base_dir = Path(base_dir or cfg.worm_archive_local_dir or ".proofrail_worm")

    def verify_compliance_ready(self) -> None:
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def write_manifest(self, *, key: str, payload: bytes) -> str:
        self.verify_compliance_ready()
        target = self.base_dir / key
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_bytes(payload)
        return f"file://{target.resolve().as_posix()}"


def get_worm_archive(
    settings: Settings | None = None,
    *,
    s3_client: Any = None,
) -> WormArchiveBackend:
    """Return environment-appropriate WORM archive backend, failing closed in staging/production."""
    cfg = settings or get_settings()
    if cfg.environment in ("staging", "production") or (
        cfg.s3_worm_bucket and s3_client is not None
    ):
        if not cfg.s3_worm_bucket:
            raise WormStorageUnavailableError(
                f"S3_WORM_BUCKET is mandatory in '{cfg.environment}' (local filesystem fallback prohibited)."
            )
        verify_tls: bool | str = cfg.s3_worm_ca_cert_path or cfg.s3_worm_verify_tls
        return S3WormArchive(
            bucket=cfg.s3_worm_bucket,
            retention_days=cfg.s3_worm_retention_days,
            endpoint_url=cfg.s3_endpoint_url,
            verify_tls=verify_tls,
            s3_client=s3_client,
        )
    if cfg.s3_worm_bucket:
        verify_tls_cfg: bool | str = cfg.s3_worm_ca_cert_path or cfg.s3_worm_verify_tls
        return S3WormArchive(
            bucket=cfg.s3_worm_bucket,
            retention_days=cfg.s3_worm_retention_days,
            endpoint_url=cfg.s3_endpoint_url,
            verify_tls=verify_tls_cfg,
        )
    return LocalWormArchive(settings=cfg)


class S3EphemeralStore:
    """S3 object store for Stream C encrypted ciphertext and KMS-wrapped DEK blobs."""

    def __init__(
        self,
        *,
        bucket: str,
        endpoint_url: str | None = None,
        verify_tls: bool | str = True,
        s3_client: Any = None,
    ) -> None:
        if not bucket or not bucket.strip():
            raise EphemeralStorageUnavailableError("S3_EPHEMERAL_BUCKET is required.")
        self.bucket = bucket.strip()
        self._client = s3_client or boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            verify=verify_tls,
        )

    def health_check(self) -> None:
        try:
            self._client.head_bucket(Bucket=self.bucket)
        except (BotoCoreError, ClientError) as err:
            raise EphemeralStorageUnavailableError(
                f"S3 ephemeral bucket '{self.bucket}' unavailable: {err}"
            ) from err

    def put_encrypted_object(self, *, key: str, ciphertext: bytes, metadata: dict[str, str]) -> str:
        try:
            self._client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=ciphertext,
                Metadata=metadata,
            )
        except (BotoCoreError, ClientError) as err:
            raise EphemeralStorageUnavailableError(
                f"Failed writing Stream C ciphertext to s3://{self.bucket}/{key}: {err}"
            ) from err
        return f"s3://{self.bucket}/{key}"

    def get_encrypted_object(self, *, key: str) -> tuple[bytes, dict[str, str]]:
        try:
            resp = self._client.get_object(Bucket=self.bucket, Key=key)
            data: bytes = resp["Body"].read()
            meta = dict(resp.get("Metadata") or {})
            return data, meta
        except (BotoCoreError, ClientError) as err:
            raise EphemeralStorageUnavailableError(
                f"Failed reading Stream C ciphertext from s3://{self.bucket}/{key}: {err}"
            ) from err

    def delete_object(self, *, key: str) -> None:
        try:
            self._client.delete_object(Bucket=self.bucket, Key=key)
        except (BotoCoreError, ClientError) as err:
            raise EphemeralStorageUnavailableError(
                f"Failed deleting Stream C object s3://{self.bucket}/{key}: {err}"
            ) from err
