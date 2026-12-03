"""Regression unit tests covering P0-20 through P0-24 fail-closed production controls."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import boto3
import httpx
import pytest
from botocore.stub import Stubber
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from proofrail.cli.verify import main as verify_cli_main
from proofrail.cli.verify import verify_receipt_bundle
from proofrail.core.config import Settings
from proofrail.egress.proxy import create_proxy_app
from proofrail.evidence.chain import compute_evidence_block_hash
from proofrail.evidence.merkle import MerkleTree
from proofrail.evidence.schemas import (
    EvidenceReceiptBundle,
    EvidenceRecordResponse,
    MerkleAnchorResponse,
)
from proofrail.evidence.shredding import (
    CryptoShreddingVault,
    HttpKmsKeyManager,
    LocalDevKeyManager,
    PayloadShreddedError,
)
from proofrail.evidence.signers import (
    EvidenceSignatureVerificationError,
    EvidenceSignerUnavailableError,
    ExternalHttpKmsEvidenceSigner,
    LocalEd25519EvidenceSigner,
    get_evidence_signer,
    initialize_evidence_signer_startup,
)
from proofrail.evidence.storage import (
    EphemeralStorageUnavailableError,
    LocalWormArchive,
    S3EphemeralStore,
    S3WormArchive,
    WormStorageUnavailableError,
    get_worm_archive,
)


def _prod_base_kwargs() -> dict[str, Any]:
    return {
        "environment": "production",
        "debug": False,
        "default_tenant_id": None,
        "secret_key": "prod-super-strong-jwt-secret-value-at-least-32-chars",
        "ledger_hmac_secret": "prod-super-strong-ledger-secret-32chars",
        "internal_auth_key_id": "prod-v1",
        "internal_auth_secret": "prod-internal-auth-secret-value-at-least-32",
        "database_password": "prod_db_password_strong_1",
        "migration_password": "prod_mig_password_strong_2",
        "auth_database_password": "prod_auth_password_strong_3",
        "recovery_database_password": "prod_rec_password_strong_4",
        "dispatcher_database_password": "prod_disp_password_strong_5",
        "redis_password": "prod_redis_password_strong_6",
        "cors_allowed_origins": ["https://console.proofrail.io"],
        "credential_authority_backend": "vault_http",
        "credential_authority_url": "https://vault.prod.internal:8200",
        "credential_authority_token": "hvs.prod-vault-token-123456",
        "evidence_signer_backend": "external_http_kms",
        "evidence_signer_url": "https://kms-signer.prod.internal:8200",
        "evidence_signer_token": "kms-prod-bearer-token-123456",
        "stream_c_kms_url": "https://kms.prod.internal:8200",
        "stream_c_kms_token": "kms-stream-c-token-123456",
        "stream_c_kms_key_id": "proofrail-stream-c",
        "s3_worm_bucket": "proofrail-prod-worm-bucket",
        "s3_ephemeral_bucket": "proofrail-prod-ephemeral-bucket",
        "otel_enabled": True,
        "otel_exporter_otlp_endpoint": "https://otel.prod.internal:4317",
    }


def test_p0_20_production_rejects_local_or_http_signer(monkeypatch: pytest.MonkeyPatch) -> None:
    kwargs = _prod_base_kwargs()
    with pytest.raises(ValueError, match="Local evidence signer backend"):
        Settings(**{**kwargs, "evidence_signer_backend": "local"})

    with pytest.raises(ValueError, match="EVIDENCE_SIGNER_URL must use HTTPS"):
        Settings(**{**kwargs, "evidence_signer_url": "http://kms.internal:8200"})

    with pytest.raises(ValueError, match="EVIDENCE_SIGNER_VERIFY_TLS must be True"):
        Settings(**{**kwargs, "evidence_signer_verify_tls": False})

    # Staging/prod Settings accepted only with external HTTPS config; runtime still fails closed without trusted keys
    prod_settings = Settings(**kwargs)
    with pytest.raises(EvidenceSignerUnavailableError):
        get_evidence_signer(prod_settings)

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DATABASE_PASSWORD", "prod_db_pw_123456")
    monkeypatch.setenv("MIGRATION_PASSWORD", "prod_mig_pw_123456")
    monkeypatch.setenv("AUTH_DATABASE_PASSWORD", "prod_auth_pw_123456")
    monkeypatch.setenv("RECOVERY_DATABASE_PASSWORD", "prod_rec_pw_123456")
    monkeypatch.setenv("DISPATCHER_DATABASE_PASSWORD", "prod_disp_pw_123456")
    monkeypatch.setenv("REDIS_PASSWORD", "prod_redis_pw_123456")
    monkeypatch.setenv("SECRET_KEY", "prod-secret-key-min-32-chars-value-123456")
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", '["https://app.proofrail.io"]')
    monkeypatch.delenv("DEFAULT_TENANT_ID", raising=False)
    monkeypatch.setenv("CREDENTIAL_AUTHORITY_BACKEND", "vault_http")
    monkeypatch.setenv("CREDENTIAL_AUTHORITY_URL", "https://vault.internal:8200")
    monkeypatch.setenv("CREDENTIAL_AUTHORITY_TOKEN", "hvs.prod-token-123456")
    from proofrail.core.config import get_settings

    get_settings.cache_clear()
    try:
        with pytest.raises(EvidenceSignerUnavailableError, match="prohibited"):
            LocalEd25519EvidenceSigner(seed_material="anything", allow_outside_dev=False)
    finally:
        get_settings.cache_clear()


def test_p0_20_external_http_kms_signer_lifecycle_and_fail_closed() -> None:
    dev_v1 = LocalEd25519EvidenceSigner(seed_material="kms-key-v1", key_version="kms-v1")
    dev_v2 = LocalEd25519EvidenceSigner(seed_material="kms-key-v2", key_version="kms-v2")
    attacker = LocalEd25519EvidenceSigner(seed_material="attacker", key_version="kms-v1")

    sign_kv = "kms-v1"
    active_key_source = dev_v1
    tamper_next_sig = False
    healthy = True

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("Authorization") != "Bearer kms-prod-bearer-token-123456":
            return httpx.Response(401, json={"error": "unauthorized"})
        if not healthy:
            return httpx.Response(503, json={"status": "unavailable"})
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/public-key":
            kv = request.url.params.get("key_version", "kms-v1")
            src = dev_v1 if kv == "kms-v1" else dev_v2
            return httpx.Response(
                200, json={"key_version": kv, "public_key_pem": src.public_key_pem()}
            )
        if request.url.path == "/sign":
            body = json.loads(request.content.decode())
            src = attacker if tamper_next_sig else active_key_source
            sig = src.sign_digest(body["digest"])
            return httpx.Response(200, json={"key_version": sign_kv, "signature": sig})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    cfg = Settings(
        **{
            **_prod_base_kwargs(),
            "evidence_signer_key_version": "kms-v1",
            "evidence_trusted_public_keys": {"kms-v1": dev_v1.public_key_pem()},
        }
    )

    # Startup health check succeeds only against matching KMS public key
    signer = initialize_evidence_signer_startup(cfg, external_transport=transport)
    assert isinstance(signer, ExternalHttpKmsEvidenceSigner)
    digest = "a" * 64
    sig = signer.sign_digest(digest)
    assert signer.verify_digest(digest, sig)

    # Mismatched public key fails startup health check
    bad_cfg = Settings(
        **{
            **_prod_base_kwargs(),
            "evidence_signer_key_version": "kms-v1",
            "evidence_trusted_public_keys": {"kms-v1": attacker.public_key_pem()},
        }
    )
    with pytest.raises(EvidenceSignerUnavailableError, match="does not match trusted public key"):
        initialize_evidence_signer_startup(bad_cfg, external_transport=transport)

    # Tampered remote signature fails local verification
    tamper_next_sig = True
    with pytest.raises(EvidenceSignatureVerificationError):
        signer.sign_digest(digest)
    tamper_next_sig = False

    # Key rotation + revoked key enforcement
    signer.rotate_key_version("kms-v2", dev_v2.public_key_pem())
    active_key_source = dev_v2
    sign_kv = "kms-v2"
    signer.verify_startup_health()
    sig_v2 = signer.sign_digest(digest)
    assert signer.verify_digest(digest, sig_v2)

    signer.revoked_key_versions.add("kms-v2")
    with pytest.raises(EvidenceSignerUnavailableError, match="revoked"):
        signer.sign_digest(digest)

    # KMS outage fails closed rather than silently falling back
    healthy = False
    with pytest.raises(EvidenceSignerUnavailableError):
        initialize_evidence_signer_startup(cfg, external_transport=transport)


def test_p0_21_s3_worm_object_lock_compliance_and_fail_closed() -> None:
    s3 = boto3.client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="test",
        aws_secret_access_key="test",
    )
    payload = b'{"merkle_root":"' + b"b" * 64 + b'"}'

    with Stubber(s3) as stubber:
        stubber.add_response("head_bucket", {}, {"Bucket": "proofrail-prod-worm-bucket"})
        stubber.add_response(
            "get_object_lock_configuration",
            {
                "ObjectLockConfiguration": {
                    "ObjectLockEnabled": "Enabled",
                    "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 365}},
                }
            },
            {"Bucket": "proofrail-prod-worm-bucket"},
        )
        stubber.add_response("put_object", {"ETag": '"etag123"'})
        stubber.add_response(
            "get_object_retention",
            {"Retention": {"Mode": "COMPLIANCE"}},
            {"Bucket": "proofrail-prod-worm-bucket", "Key": "anchors/root.json"},
        )
        stubber.add_response(
            "head_object",
            {"ContentLength": len(payload)},
            {"Bucket": "proofrail-prod-worm-bucket", "Key": "anchors/root.json"},
        )
        archive = S3WormArchive(bucket="proofrail-prod-worm-bucket", s3_client=s3)
        uri = archive.write_manifest(key="anchors/root.json", payload=payload)
        assert uri == "s3://proofrail-prod-worm-bucket/anchors/root.json"

    # GOVERNANCE mode (weak lock) must be rejected
    with Stubber(s3) as stubber:
        stubber.add_response("head_bucket", {}, {"Bucket": "proofrail-prod-worm-bucket"})
        stubber.add_response(
            "get_object_lock_configuration",
            {
                "ObjectLockConfiguration": {
                    "ObjectLockEnabled": "Enabled",
                    "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 365}},
                }
            },
        )
        archive = S3WormArchive(bucket="proofrail-prod-worm-bucket", s3_client=s3)
        with pytest.raises(WormStorageUnavailableError, match="COMPLIANCE"):
            archive.write_manifest(key="anchors/root.json", payload=payload)

    # S3 upload failure NEVER returns s3:// URI
    with Stubber(s3) as stubber:
        stubber.add_response("head_bucket", {}, {"Bucket": "proofrail-prod-worm-bucket"})
        stubber.add_response(
            "get_object_lock_configuration",
            {
                "ObjectLockConfiguration": {
                    "ObjectLockEnabled": "Enabled",
                    "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 365}},
                }
            },
        )
        stubber.add_client_error("put_object", service_error_code="AccessDenied")
        archive = S3WormArchive(bucket="proofrail-prod-worm-bucket", s3_client=s3)
        with pytest.raises(WormStorageUnavailableError, match="Failed writing"):
            archive.write_manifest(key="anchors/root.json", payload=payload)

    # Staging/prod prohibits LocalWormArchive and requires bucket
    prod_settings = Settings(**_prod_base_kwargs())
    with pytest.raises(WormStorageUnavailableError):
        LocalWormArchive(settings=prod_settings)
    no_bucket = Settings(**{**_prod_base_kwargs(), "s3_worm_bucket": None})
    with pytest.raises(WormStorageUnavailableError, match="S3_WORM_BUCKET is mandatory"):
        get_worm_archive(no_bucket)


@pytest.mark.asyncio
async def test_p0_22_stream_c_kms_and_s3_ephemeral_shredding_without_local_dek_files(
    tmp_path: Path,
) -> None:
    prod_settings = Settings(**_prod_base_kwargs())
    with pytest.raises(EphemeralStorageUnavailableError):
        LocalDevKeyManager(tmp_path, secret_seed="x", settings=prod_settings)

    kek = b"K" * 32
    destroyed_paths: set[str] = set()
    s3_objects: dict[str, tuple[bytes, dict[str, str]]] = {}

    def kms_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        body = json.loads(request.content.decode())
        kp = body["key_path"]
        if request.url.path == "/wrap":
            pt = base64.b64decode(body["plaintext"])
            ct = base64.b64encode(AESGCM(kek).encrypt(b"0123456789ab", pt, kp.encode())).decode()
            return httpx.Response(200, json={"ciphertext": ct})
        if request.url.path == "/unwrap":
            if kp in destroyed_paths:
                return httpx.Response(410, json={"error": "destroyed"})
            ct = base64.b64decode(body["ciphertext"])
            pt = AESGCM(kek).decrypt(b"0123456789ab", ct, kp.encode())
            return httpx.Response(200, json={"plaintext": base64.b64encode(pt).decode()})
        if request.url.path == "/destroy":
            destroyed_paths.add(kp)
            return httpx.Response(200, json={"destroyed": True})
        return httpx.Response(404)

    class _FakeS3(S3EphemeralStore):
        def __init__(self) -> None:
            self.bucket = "proofrail-prod-ephemeral-bucket"

        def health_check(self) -> None:
            return None

        def put_encrypted_object(
            self, *, key: str, ciphertext: bytes, metadata: dict[str, str]
        ) -> str:
            s3_objects[key] = (ciphertext, dict(metadata))
            return f"s3://{self.bucket}/{key}"

        def get_encrypted_object(self, *, key: str) -> tuple[bytes, dict[str, str]]:
            if key not in s3_objects:
                raise EphemeralStorageUnavailableError(f"missing {key}")
            return s3_objects[key]

        def delete_object(self, *, key: str) -> None:
            s3_objects.pop(key, None)

    kms = HttpKmsKeyManager(
        endpoint_url="https://kms.prod.internal:8200",
        auth_token="kms-stream-c-token-123456",
        key_id="proofrail-stream-c",
        transport=httpx.MockTransport(kms_handler),
    )
    fake_s3 = _FakeS3()
    vault = CryptoShreddingVault(settings=prod_settings, kms_adapter=kms, s3_store=fake_s3)
    vault.verify_startup_health()
    assert vault.storage_dir is None

    # Mock minimal async DB session tracking added EphemeralVaultKey
    stored_rows: list[Any] = []

    class _FakeResult:
        def __init__(self, row: Any) -> None:
            self._row = row

        def scalar_one_or_none(self) -> Any:
            return self._row

        def scalars(self) -> Any:
            return self

        def all(self) -> list[Any]:
            return list(stored_rows)

    class _FakeSession:
        def add(self, obj: Any) -> None:
            if hasattr(obj, "kms_key_path"):
                stored_rows.append(obj)

        async def flush(self) -> None:
            return None

        async def execute(self, _stmt: Any) -> Any:
            return _FakeResult(stored_rows[-1] if stored_rows else None)

    db: Any = _FakeSession()
    tid = uuid4()
    aid = uuid4()
    row = await vault.store_encrypted_payload(
        db,
        tenant_id=tid,
        action_id=aid,
        attempt_number=1,
        payload={"ssn": "999-00-1111"},
    )
    assert row.s3_uri.startswith("s3://proofrail-prod-ephemeral-bucket/")
    assert list(tmp_path.glob("*")) == []  # zero local DEK files written

    # Fresh vault instance simulating container restart decrypts purely via S3 + KMS
    vault2 = CryptoShreddingVault(settings=prod_settings, kms_adapter=kms, s3_store=fake_s3)
    decrypted = await vault2.decrypt_payload(db, tenant_id=tid, action_id=aid, attempt_number=1)
    assert decrypted == {"ssn": "999-00-1111"}

    # Expired TTL triggers 410 Gone
    row.expires_at = datetime.now(UTC) - timedelta(seconds=5)
    with pytest.raises(PayloadShreddedError):
        await vault2.decrypt_payload(db, tenant_id=tid, action_id=aid, attempt_number=1)

    # Retention enforcement shreds KMS + deletes S3 ciphertext + sets permanent_destruction_at post backup
    row.backup_retention_expires_at = datetime.now(UTC) - timedelta(days=1)
    count = await vault2.enforce_retention_policy(db, tenant_id=tid)
    assert count == 1
    assert row.is_shredded is True
    assert row.permanent_destruction_at is not None
    assert s3_objects == {}
    assert row.kms_key_path in destroyed_paths


def test_p0_23_offline_verifier_rejects_untrusted_embedded_and_tampered_bundles(
    tmp_path: Path,
) -> None:
    signer_v1 = LocalEd25519EvidenceSigner(seed_material="trusted-v1", key_version="kms-v1")
    signer_v2 = LocalEd25519EvidenceSigner(seed_material="trusted-v2", key_version="kms-v2")
    attacker = LocalEd25519EvidenceSigner(seed_material="attacker-key", key_version="kms-v1")

    tid = uuid4()
    aid = uuid4()
    now = datetime.now(UTC)
    r1_ph = "1" * 64
    r1_bh = compute_evidence_block_hash(
        tenant_id=tid,
        action_id=aid,
        event_type="ACTION_PROPOSED",
        sequence_number=1,
        prev_block_hash="0" * 64,
        payload_hash=r1_ph,
        created_at=now,
    )
    r2_ph = "2" * 64
    r2_bh = compute_evidence_block_hash(
        tenant_id=tid,
        action_id=aid,
        event_type="ACTION_SUCCEEDED",
        sequence_number=2,
        prev_block_hash=r1_bh,
        payload_hash=r2_ph,
        created_at=now,
    )
    r1 = EvidenceRecordResponse(
        id=uuid4(),
        tenant_id=tid,
        action_id=aid,
        event_type="ACTION_PROPOSED",
        sequence_number=1,
        prev_block_hash="0" * 64,
        payload_hash=r1_ph,
        block_hash=r1_bh,
        platform_signature=signer_v1.sign_digest(r1_bh),
        created_at=now,
    )
    r2 = EvidenceRecordResponse(
        id=uuid4(),
        tenant_id=tid,
        action_id=aid,
        event_type="ACTION_SUCCEEDED",
        sequence_number=2,
        prev_block_hash=r1_bh,
        payload_hash=r2_ph,
        block_hash=r2_bh,
        platform_signature=signer_v2.sign_digest(r2_bh),
        created_at=now,
    )
    t1 = MerkleTree([r1_bh])
    t2 = MerkleTree([r2_bh])
    a1 = MerkleAnchorResponse(
        id=uuid4(),
        tenant_id=tid,
        merkle_root=t1.root,
        key_version="kms-v1",
        start_sequence=1,
        end_sequence=1,
        total_events=1,
        signed_manifest_uri="s3://worm/1.json",
        signature=signer_v1.sign_digest(t1.root),
        anchored_at=now,
    )
    a2 = MerkleAnchorResponse(
        id=uuid4(),
        tenant_id=tid,
        merkle_root=t2.root,
        key_version="kms-v2",
        start_sequence=2,
        end_sequence=2,
        total_events=1,
        signed_manifest_uri="s3://worm/2.json",
        signature=signer_v2.sign_digest(t2.root),
        anchored_at=now,
    )
    bundle = EvidenceReceiptBundle(
        tenant_id=tid,
        action_id=aid,
        generated_at=now,
        records=[r1, r2],
        merkle_anchors=[a1, a2],
        inclusion_proofs={r1_bh: [], r2_bh: []},
        public_key_pem=signer_v2.public_key_pem(),
    )

    # 1. Refuses verifying without externally provisioned trust key
    ok, errs = verify_receipt_bundle(bundle)
    assert ok is False
    assert any("trusted public keys" in e.lower() for e in errs)

    # 2. Succeeds across rotated key versions with external manifest
    manifest = {"kms-v1": signer_v1.public_key_pem(), "kms-v2": signer_v2.public_key_pem()}
    ok, errs = verify_receipt_bundle(bundle, trusted_keys=manifest)
    assert ok is True, errs

    # 3. Rejects revoked key version
    ok, errs = verify_receipt_bundle(bundle, trusted_keys=manifest, revoked_key_versions={"kms-v1"})
    assert ok is False
    assert any("revoked" in e.lower() for e in errs)

    # 4. Rejects attacker-forged bundle even if attacker embeds own public_key_pem
    forged_anchor = a1.model_copy(update={"signature": attacker.sign_digest(t1.root)})
    forged_bundle = bundle.model_copy(
        update={
            "records": [r1.model_copy(update={"platform_signature": attacker.sign_digest(r1_bh)})],
            "merkle_anchors": [forged_anchor],
            "public_key_pem": attacker.public_key_pem(),
        }
    )
    ok, _ = verify_receipt_bundle(forged_bundle, trusted_keys=manifest)
    assert ok is False

    # 5. CLI rejects missing trust key & passes when --trusted-keys supplied
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(bundle.model_dump_json(), encoding="utf-8")
    assert verify_cli_main([str(receipt_path)]) == 1

    keys_path = tmp_path / "trusted_keys.json"
    keys_path.write_text(json.dumps({"keys": manifest}), encoding="utf-8")
    assert verify_cli_main([str(receipt_path), "--trusted-keys", str(keys_path), "--json"]) == 0


@pytest.mark.asyncio
async def test_p0_24_standalone_egress_proxy_asgi_entrypoint() -> None:
    proxy_app = create_proxy_app()
    transport = httpx.ASGITransport(app=proxy_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://proxy.local") as client:
        h = await client.get("/egress/v1/health")
        assert h.status_code == 200
        assert h.json()["service"] == "proofrail-egress-proxy"

        live_res = await client.get("/livez")
        assert live_res.status_code == 200

        # Direct unauthenticated dispatch call fails closed
        d = await client.post("/egress/v1/dispatch", json={})
        assert d.status_code in (401, 403, 422)


def test_p0_43_production_temporal_requires_authenticated_tls() -> None:
    kwargs = _prod_base_kwargs()
    with pytest.raises(ValueError, match="TEMPORAL_TLS_ENABLED"):
        Settings(**{**kwargs, "temporal_enabled": True})

    with pytest.raises(ValueError, match="Temporal production authentication"):
        Settings(
            **{
                **kwargs,
                "temporal_enabled": True,
                "temporal_tls_enabled": True,
            }
        )

    configured = Settings(
        **{
            **kwargs,
            "temporal_enabled": True,
            "temporal_tls_enabled": True,
            "temporal_tls_client_cert_path": "/etc/proofrail/temporal/tls.crt",
            "temporal_tls_client_key_path": "/etc/proofrail/temporal/tls.key",
            "temporal_tls_ca_cert_path": "/etc/proofrail/temporal/ca.crt",
        }
    )
    assert configured.temporal_enabled is True
    assert configured.temporal_tls_enabled is True


def test_p0_44_production_null_tenant_fallback_secret_sentinel() -> None:
    settings = Settings(**{**_prod_base_kwargs(), "default_tenant_id": "null"})
    assert settings.default_tenant_id is None
