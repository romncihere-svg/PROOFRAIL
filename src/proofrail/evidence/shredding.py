"""Stream C Ephemeral Encrypted Payload Store & GDPR Cryptographic Shredding."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID, uuid4

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from proofrail.core.config import Settings, get_settings
from proofrail.core.errors import ProofrailError
from proofrail.core.logging import get_logger
from proofrail.evidence.storage import (
    EphemeralStorageUnavailableError,
    S3EphemeralStore,
)
from proofrail.infrastructure.database.models.evidence import EphemeralVaultKey, PendingEvent

logger = get_logger(__name__)

_DEFAULT_EPHEMERAL_DIR = Path(".proofrail_ephemeral")


class PayloadShreddedError(ProofrailError):
    """Raised on Stream C payload retrieval after cryptographic erasure or expiry (HTTP 410 Gone)."""

    def __init__(self, action_id: str, reason: str | None = None) -> None:
        super().__init__(
            message=f"Sensitive payload for action '{action_id}' has been cryptographically shredded",
            code="PAYLOAD_CRYPTO_SHREDDED",
            status_code=410,
            detail=reason
            or "Ephemeral encryption key was permanently destroyed per privacy/retention policy.",
        )


class KeyManagementAdapter(Protocol):
    """External KMS or local dev DEK envelope wrapper/unwrapper."""

    def health_check(self) -> None: ...
    def wrap_dek(self, *, key_path: str, plaintext_dek: bytes, context: str) -> str: ...
    def unwrap_dek(self, *, key_path: str, wrapped_dek: str, context: str) -> bytes: ...
    def destroy_key(self, *, key_path: str) -> None: ...


class HttpKmsKeyManager:
    """External Vault Transit / KMS HTTPS DEK envelope encryption adapter for staging/production."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        auth_token: str,
        key_id: str,
        ca_cert_path: str | None = None,
        verify_tls: bool = True,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not endpoint_url.startswith("https://"):
            raise EphemeralStorageUnavailableError("External Stream C KMS URL must use HTTPS.")
        if not auth_token or len(auth_token.strip()) < 16:
            raise EphemeralStorageUnavailableError(
                "External Stream C KMS token is missing or too short."
            )
        if not key_id or not key_id.strip():
            raise EphemeralStorageUnavailableError("STREAM_C_KMS_KEY_ID must be configured.")
        if not verify_tls:
            raise EphemeralStorageUnavailableError(
                "TLS verification cannot be disabled for Stream C KMS."
            )
        self.endpoint_url = endpoint_url.rstrip("/")
        self.auth_token = auth_token.strip()
        self.key_id = key_id.strip()
        self.verify_tls: bool | str = ca_cert_path if ca_cert_path else True
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def _client(self) -> httpx.Client:
        if self._transport is not None:
            return httpx.Client(transport=self._transport, timeout=self.timeout_seconds)
        return httpx.Client(verify=self.verify_tls, timeout=self.timeout_seconds)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.auth_token}"}

    def health_check(self) -> None:
        try:
            with self._client() as client:
                resp = client.get(f"{self.endpoint_url}/health", headers=self._headers())
                resp.raise_for_status()
        except Exception as err:
            raise EphemeralStorageUnavailableError(
                f"External Stream C KMS unreachable: {err}"
            ) from err

    def wrap_dek(self, *, key_path: str, plaintext_dek: bytes, context: str) -> str:
        try:
            with self._client() as client:
                resp = client.post(
                    f"{self.endpoint_url}/wrap",
                    json={
                        "key_id": self.key_id,
                        "key_path": key_path,
                        "plaintext": base64.b64encode(plaintext_dek).decode("ascii"),
                        "context": base64.b64encode(context.encode()).decode("ascii"),
                    },
                    headers=self._headers(),
                )
                resp.raise_for_status()
                return str(resp.json()["ciphertext"])
        except Exception as err:
            raise EphemeralStorageUnavailableError(f"Stream C KMS wrap failed: {err}") from err

    def unwrap_dek(self, *, key_path: str, wrapped_dek: str, context: str) -> bytes:
        try:
            with self._client() as client:
                resp = client.post(
                    f"{self.endpoint_url}/unwrap",
                    json={
                        "key_id": self.key_id,
                        "key_path": key_path,
                        "ciphertext": wrapped_dek,
                        "context": base64.b64encode(context.encode()).decode("ascii"),
                    },
                    headers=self._headers(),
                )
                if resp.status_code in (404, 410):
                    raise PayloadShreddedError(key_path, "External KMS key destroyed or revoked.")
                resp.raise_for_status()
                return base64.b64decode(resp.json()["plaintext"])
        except PayloadShreddedError:
            raise
        except Exception as err:
            raise EphemeralStorageUnavailableError(f"Stream C KMS unwrap failed: {err}") from err

    def destroy_key(self, *, key_path: str) -> None:
        try:
            with self._client() as client:
                resp = client.post(
                    f"{self.endpoint_url}/destroy",
                    json={"key_id": self.key_id, "key_path": key_path},
                    headers=self._headers(),
                )
                resp.raise_for_status()
        except Exception as err:
            raise EphemeralStorageUnavailableError(
                f"Stream C KMS key destruction failed: {err}"
            ) from err


class LocalDevKeyManager:
    """Development/testing local AES-GCM KEK wrapper (strictly prohibited in staging/production)."""

    def __init__(
        self, key_dir: Path, *, secret_seed: str, settings: Settings | None = None
    ) -> None:
        cfg = settings or get_settings()
        if cfg.environment in ("staging", "production"):
            raise EphemeralStorageUnavailableError(
                f"LocalDevKeyManager is strictly prohibited in '{cfg.environment}'."
            )
        self.key_dir = key_dir
        self.key_dir.mkdir(parents=True, exist_ok=True)
        self._kek = hashlib.sha256(f"proofrail-dek-kek:{secret_seed}".encode()).digest()

    def health_check(self) -> None:
        self.key_dir.mkdir(parents=True, exist_ok=True)

    def _key_file(self, key_path: str) -> Path:
        safe_name = hashlib.sha256(key_path.encode()).hexdigest()
        return self.key_dir / f"{safe_name}.dek"

    def wrap_dek(self, *, key_path: str, plaintext_dek: bytes, context: str) -> str:
        iv = secrets.token_bytes(12)
        ct = AESGCM(self._kek).encrypt(iv, plaintext_dek, context.encode())
        wrapped = base64.b64encode(iv + ct).decode("ascii")
        self._key_file(key_path).write_text(wrapped, encoding="utf-8")
        return wrapped

    def unwrap_dek(self, *, key_path: str, wrapped_dek: str, context: str) -> bytes:
        kfile = self._key_file(key_path)
        if not kfile.exists():
            raise PayloadShreddedError(key_path, "Local dev wrapped DEK file has been shredded.")
        raw = base64.b64decode(wrapped_dek or kfile.read_text(encoding="utf-8"))
        return AESGCM(self._kek).decrypt(raw[:12], raw[12:], context.encode())

    def destroy_key(self, *, key_path: str) -> None:
        kfile = self._key_file(key_path)
        if kfile.exists():
            kfile.write_bytes(os.urandom(len(kfile.read_bytes())))
            kfile.unlink(missing_ok=True)


class CryptoShreddingVault:
    """Manages per-action-attempt AES-256-GCM Stream C encrypted payloads and KMS/S3 erasure."""

    def __init__(
        self,
        storage_dir: Path | None = None,
        *,
        settings: Settings | None = None,
        kms_adapter: KeyManagementAdapter | None = None,
        s3_store: S3EphemeralStore | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        is_prod_like = self._settings.environment in ("staging", "production")

        if is_prod_like:
            if kms_adapter is not None:
                self._kms: KeyManagementAdapter = kms_adapter
            else:
                if not self._settings.stream_c_kms_url or not self._settings.stream_c_kms_token:
                    raise EphemeralStorageUnavailableError(
                        f"STREAM_C_KMS_URL and STREAM_C_KMS_TOKEN are mandatory in '{self._settings.environment}'."
                    )
                self._kms = HttpKmsKeyManager(
                    endpoint_url=self._settings.stream_c_kms_url,
                    auth_token=self._settings.stream_c_kms_token,
                    key_id=self._settings.stream_c_kms_key_id or "proofrail-stream-c",
                    ca_cert_path=self._settings.stream_c_kms_ca_cert_path,
                    verify_tls=self._settings.stream_c_kms_verify_tls,
                )
            if s3_store is not None:
                self._s3: S3EphemeralStore | None = s3_store
            else:
                if not self._settings.s3_ephemeral_bucket:
                    raise EphemeralStorageUnavailableError(
                        f"S3_EPHEMERAL_BUCKET is mandatory in '{self._settings.environment}'."
                    )
                self._s3 = S3EphemeralStore(
                    bucket=self._settings.s3_ephemeral_bucket,
                    endpoint_url=self._settings.s3_endpoint_url,
                )
            self.storage_dir: Path | None = None
            self._blob_dir: Path | None = None
        else:
            # Development/testing supports optional injected external S3/KMS OR local dev dirs
            self._s3 = s3_store or (
                S3EphemeralStore(
                    bucket=self._settings.s3_ephemeral_bucket,
                    endpoint_url=self._settings.s3_endpoint_url,
                )
                if self._settings.s3_ephemeral_bucket
                else None
            )
            base_dir = storage_dir or Path(
                self._settings.worm_archive_local_dir or _DEFAULT_EPHEMERAL_DIR
            )
            if kms_adapter is not None:
                self._kms = kms_adapter
            elif self._settings.stream_c_kms_url and self._settings.stream_c_kms_token:
                self._kms = HttpKmsKeyManager(
                    endpoint_url=self._settings.stream_c_kms_url,
                    auth_token=self._settings.stream_c_kms_token,
                    key_id=self._settings.stream_c_kms_key_id or "proofrail-stream-c",
                    ca_cert_path=self._settings.stream_c_kms_ca_cert_path,
                    verify_tls=self._settings.stream_c_kms_verify_tls,
                )
            else:
                self._kms = LocalDevKeyManager(
                    base_dir / "keys",
                    secret_seed=self._settings.secret_key or "dev-stream-c-seed",
                    settings=self._settings,
                )
            self.storage_dir = base_dir
            self._blob_dir = base_dir / "blobs"
            self._blob_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _s3_key(tenant_id: UUID, action_id: UUID, attempt_number: int) -> str:
        return f"{tenant_id}/{action_id}/{attempt_number}.enc"

    def _blob_file(self, action_id: UUID, attempt_number: int) -> Path:
        assert self._blob_dir is not None
        return self._blob_dir / f"{action_id}_{attempt_number}.bin"

    def verify_startup_health(self) -> None:
        self._kms.health_check()
        if self._s3 is not None:
            self._s3.health_check()

    async def store_encrypted_payload(
        self,
        db: AsyncSession,
        *,
        tenant_id: UUID,
        action_id: UUID,
        attempt_number: int,
        payload: dict[str, Any],
        ttl_hours: int = 24,
        backup_retention_days: int = 30,
    ) -> EphemeralVaultKey:
        """Encrypt raw payload under an action-unique AES-256-GCM DEK via KMS & S3/dev store."""
        now = datetime.now(UTC)
        key_id = uuid4()
        kms_path = f"kms/proofrail/{tenant_id}/{action_id}/{key_id}"

        dek = secrets.token_bytes(32)
        iv = secrets.token_bytes(12)
        aad = f"{tenant_id}:{action_id}:{attempt_number}".encode()
        plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

        ct_and_tag = AESGCM(dek).encrypt(iv, plaintext, aad)
        ciphertext, auth_tag = ct_and_tag[:-16], ct_and_tag[-16:]

        wrapped_dek = self._kms.wrap_dek(
            key_path=kms_path,
            plaintext_dek=dek,
            context=str(key_id),
        )

        s3_key = self._s3_key(tenant_id, action_id, attempt_number)
        if self._s3 is not None:
            s3_uri = self._s3.put_encrypted_object(
                key=s3_key,
                ciphertext=ciphertext,
                metadata={"wrapped-dek": wrapped_dek, "kms-key-path": kms_path},
            )
        else:
            blob_path = self._blob_file(action_id, attempt_number)
            blob_path.write_bytes(ciphertext)
            (blob_path.with_suffix(".wdek")).write_text(wrapped_dek, encoding="utf-8")
            s3_uri = f"file://{blob_path.resolve().as_posix()}"

        row = EphemeralVaultKey(
            id=key_id,
            tenant_id=tenant_id,
            action_id=action_id,
            attempt_number=attempt_number,
            kms_key_path=kms_path,
            s3_uri=s3_uri,
            iv=iv,
            auth_tag=auth_tag,
            erasure_stage="ACTIVE",
            is_shredded=False,
            backup_retention_expires_at=now + timedelta(days=backup_retention_days),
            expires_at=now + timedelta(hours=ttl_hours),
            created_at=now,
        )
        db.add(row)
        await db.flush()
        return row

    async def decrypt_payload(
        self,
        db: AsyncSession,
        *,
        tenant_id: UUID,
        action_id: UUID,
        attempt_number: int = 1,
    ) -> dict[str, Any]:
        """Decrypt Stream C payload if active and unexpired; raise HTTP 410 otherwise."""
        now = datetime.now(UTC)
        row = (
            await db.execute(
                select(EphemeralVaultKey)
                .where(
                    EphemeralVaultKey.tenant_id == tenant_id,
                    EphemeralVaultKey.action_id == action_id,
                    EphemeralVaultKey.attempt_number == attempt_number,
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if row is None:
            raise ProofrailError(
                message=f"No ephemeral vault record for action '{action_id}'",
                code="EPHEMERAL_PAYLOAD_NOT_FOUND",
                status_code=404,
            )
        if row.is_shredded:
            raise PayloadShreddedError(str(action_id))
        if row.expires_at <= now:
            row.erasure_stage = "EXPIRED_PENDING_DESTRUCTION"
            await db.flush()
            raise PayloadShreddedError(
                str(action_id),
                f"Ephemeral payload expired at {row.expires_at.isoformat()}.",
            )

        s3_key = self._s3_key(tenant_id, action_id, attempt_number)
        if self._s3 is not None or row.s3_uri.startswith("s3://"):
            if self._s3 is None:
                raise EphemeralStorageUnavailableError(
                    "Record references s3:// URI but no S3EphemeralStore is configured."
                )
            ciphertext, meta = self._s3.get_encrypted_object(key=s3_key)
            wrapped_dek = str(meta.get("wrapped-dek") or "")
        else:
            blob_path = self._blob_file(action_id, attempt_number)
            wdek_path = blob_path.with_suffix(".wdek")
            if not blob_path.exists() or not wdek_path.exists():
                raise PayloadShreddedError(str(action_id))
            ciphertext = blob_path.read_bytes()
            wrapped_dek = wdek_path.read_text(encoding="utf-8")

        dek = self._kms.unwrap_dek(
            key_path=row.kms_key_path,
            wrapped_dek=wrapped_dek,
            context=str(row.id),
        )
        aad = f"{tenant_id}:{action_id}:{attempt_number}".encode()
        plaintext = AESGCM(dek).decrypt(row.iv, ciphertext + row.auth_tag, aad)
        loaded: dict[str, Any] = json.loads(plaintext.decode("utf-8"))
        return loaded

    async def shred_action_keys(
        self,
        db: AsyncSession,
        *,
        tenant_id: UUID,
        action_id: UUID,
        reason: str,
    ) -> list[EphemeralVaultKey]:
        """Destroy KMS keys and S3/local ciphertext while keeping Merkle evidence intact."""
        now = datetime.now(UTC)
        rows = list(
            (
                await db.execute(
                    select(EphemeralVaultKey)
                    .where(
                        EphemeralVaultKey.tenant_id == tenant_id,
                        EphemeralVaultKey.action_id == action_id,
                    )
                    .with_for_update()
                )
            )
            .scalars()
            .all()
        )
        if not rows:
            raise ProofrailError(
                message=f"No ephemeral keys found for action '{action_id}'",
                code="EPHEMERAL_PAYLOAD_NOT_FOUND",
                status_code=404,
            )

        for row in rows:
            self._kms.destroy_key(key_path=row.kms_key_path)
            s3_key = self._s3_key(tenant_id, action_id, row.attempt_number)
            if self._s3 is not None:
                self._s3.delete_object(key=s3_key)
            elif self._blob_dir is not None:
                bfile = self._blob_file(action_id, row.attempt_number)
                bfile.with_suffix(".wdek").unlink(missing_ok=True)
                bfile.unlink(missing_ok=True)

            row.is_shredded = True
            row.erasure_stage = "SHREDDED_CRYPTOGRAPHICALLY"
            row.active_erasure_at = now
            if row.backup_retention_expires_at <= now:
                row.permanent_destruction_at = now

        db.add(
            PendingEvent(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action_id,
                event_type="STREAM_C_CRYPTO_SHREDDED",
                payload_hash="0" * 64,
                platform_signature=f"shred:{reason[:64]}",
                created_at=now,
            )
        )
        await db.flush()
        return rows

    async def enforce_retention_policy(
        self,
        db: AsyncSession,
        *,
        tenant_id: UUID,
    ) -> int:
        """Cryptographically shred expired keys and finalize permanent destruction post-backup retention."""
        now = datetime.now(UTC)
        rows = list(
            (
                await db.execute(
                    select(EphemeralVaultKey)
                    .where(
                        EphemeralVaultKey.tenant_id == tenant_id,
                        EphemeralVaultKey.expires_at <= now,
                    )
                    .with_for_update()
                )
            )
            .scalars()
            .all()
        )
        shredded_count = 0
        for row in rows:
            if not row.is_shredded:
                self._kms.destroy_key(key_path=row.kms_key_path)
                s3_key = self._s3_key(tenant_id, row.action_id, row.attempt_number)
                if self._s3 is not None:
                    self._s3.delete_object(key=s3_key)
                elif self._blob_dir is not None:
                    bfile = self._blob_file(row.action_id, row.attempt_number)
                    bfile.with_suffix(".wdek").unlink(missing_ok=True)
                    bfile.unlink(missing_ok=True)
                row.is_shredded = True
                row.erasure_stage = "SHREDDED_CRYPTOGRAPHICALLY"
                row.active_erasure_at = now
                shredded_count += 1
            if row.permanent_destruction_at is None and row.backup_retention_expires_at <= now:
                row.permanent_destruction_at = now
        if rows:
            await db.flush()
        return shredded_count
