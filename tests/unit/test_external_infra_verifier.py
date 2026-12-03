"""Regression & anti-false-positive tests for authenticated external infrastructure checks (P0-37..P0-42)."""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from proofrail.core.config import Settings
from proofrail.egress.authority import VaultHttpCredentialAuthorityAdapter
from proofrail.evidence.shredding import HttpKmsKeyManager
from proofrail.evidence.signers import ExternalHttpKmsEvidenceSigner
from proofrail.evidence.storage import S3EphemeralStore
from proofrail.idempotency.jcs import blake3_hash, jcs_canonicalize_bytes
from scripts.aws_benchmark_provenance import build_detached_provenance
from scripts.verify_external_infra import (
    _resolve_expected_repo,
    evaluate_external_infrastructure,
    main,
    verify_aws_benchmarks,
    verify_docker_isolation_evidence,
    verify_external_signer_lifecycle,
    verify_kubernetes_cni_evidence,
    verify_linux_netns_evidence,
    verify_s3_object_lock_compliance,
    verify_stream_c_kms_s3_lifecycle,
    verify_tls_otlp_collector,
    verify_vault_lifecycle,
)


def _ed25519_keypair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return priv, pub_pem


def _build_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, payload in entries.items():
            zf.writestr(arcname, payload)
    return buf.getvalue()


class _StatefulFakeS3:
    """In-memory S3 backend tracking versioning, Object Lock retention, put/get, and deletes."""

    def __init__(
        self, *, versioning_status: str = "Enabled", lock_mode: str = "COMPLIANCE"
    ) -> None:
        self.versioning_status = versioning_status
        self.lock_mode = lock_mode
        self.objects: dict[tuple[str, str], dict[str, Any]] = {}
        self.delete_calls: list[str] = []

    def head_bucket(self, *, Bucket: str) -> dict[str, Any]:
        return {"ResponseMetadata": {"HTTPStatusCode": 200}, "Bucket": Bucket}

    def get_bucket_versioning(self, *, Bucket: str) -> dict[str, Any]:
        assert Bucket
        return {"Status": self.versioning_status}

    def get_object_lock_configuration(self, *, Bucket: str) -> dict[str, Any]:
        assert Bucket
        return {
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": self.lock_mode, "Days": 365}},
            }
        }

    def put_object(
        self,
        *,
        Bucket: str,
        Key: str,
        Body: bytes,
        Metadata: dict[str, str] | None = None,
        ObjectLockMode: str | None = None,
        ObjectLockRetainUntilDate: datetime | None = None,
        ContentType: str | None = None,
        ContentMD5: str | None = None,
    ) -> dict[str, Any]:
        _ = (ContentType, ContentMD5)
        self.objects[(Bucket, Key)] = {
            "Body": Body,
            "Metadata": dict(Metadata or {}),
            "Mode": ObjectLockMode or self.lock_mode,
            "RetainUntilDate": ObjectLockRetainUntilDate
            or (datetime.now(UTC) + timedelta(days=365)),
        }
        return {"ETag": '"test-etag"'}

    def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        entry = self.objects[(Bucket, Key)]
        return {"ContentLength": len(entry["Body"])}

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        entry = self.objects[(Bucket, Key)]
        return {"Body": io.BytesIO(entry["Body"]), "Metadata": dict(entry["Metadata"])}

    def get_object_retention(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        entry = self.objects[(Bucket, Key)]
        return {"Retention": {"Mode": entry["Mode"], "RetainUntilDate": entry["RetainUntilDate"]}}

    def delete_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        self.delete_calls.append(Key)
        self.objects.pop((Bucket, Key), None)
        return {}


def _make_external_signer(
    *, tamper_sig: bool = False, unsigned_blake_probe: bool = False, wrong_kv: bool = False
) -> tuple[Settings, ExternalHttpKmsEvidenceSigner, Ed25519PrivateKey, str]:
    priv, pub_pem = _ed25519_keypair()
    bad_priv, _ = _ed25519_keypair()

    def _signer_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        if req.url.path == "/public-key":
            return httpx.Response(
                200,
                json={
                    "key_version": "wrong-kv" if wrong_kv else "kms-ed25519-v1",
                    "public_key_pem": pub_pem,
                },
            )
        if req.url.path == "/sign":
            body = json.loads(req.content)
            digest = str(body["digest"])
            if unsigned_blake_probe:
                sig_val = f"blake3-probe:{digest}"
            else:
                key = bad_priv if tamper_sig else priv
                sig_val = f"ed25519:{key.sign(digest.encode('utf-8')).hex()}"
            return httpx.Response(
                200,
                json={"key_version": "kms-ed25519-v1", "signature": sig_val},
            )
        return httpx.Response(404)

    cfg = Settings(
        environment="testing",
        s3_worm_bucket="proofrail-worm-test",
        s3_worm_retention_days=365,
        evidence_signer_url="https://kms-sign.test.local",
        evidence_signer_token="signer-super-secret-token-123456",
        evidence_trusted_public_keys={"kms-ed25519-v1": pub_pem},
        evidence_signer_key_version="kms-ed25519-v1",
    )
    signer = ExternalHttpKmsEvidenceSigner(
        endpoint_url=str(cfg.evidence_signer_url),
        auth_token=str(cfg.evidence_signer_token),
        trusted_public_keys=cfg.evidence_trusted_public_keys,
        key_version="kms-ed25519-v1",
        transport=httpx.MockTransport(_signer_handler),
    )
    return cfg, signer, priv, pub_pem


def test_vault_lifecycle_validates_scope_revocation_and_redacts_secrets() -> None:
    cfg = Settings(
        environment="testing",
        credential_authority_backend="vault_http",
        credential_authority_url="https://vault.test.local:8200",
        credential_authority_token="secret-vault-token-must-be-redacted-1234",
    )

    state: dict[str, Any] = {
        "leases": {},
        "keep_active_after_revoke": False,
        "wrong_scope": False,
    }

    def _vault_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sys/health":
            return httpx.Response(200, json={"initialized": True, "sealed": False})
        if req.url.path == "/v1/auth/token/lookup-self":
            return httpx.Response(200, json={"data": {"id": "tok-1"}})
        if req.url.path.startswith("/v1/proofrail/creds/"):
            body = json.loads(req.content)
            lease_id = f"vault/lease/{body['journal_id']}"
            state["leases"][lease_id] = True
            returned_scope = "wrong:scope" if state["wrong_scope"] else body["credential_scope"]
            return httpx.Response(
                200,
                json={
                    "lease_id": lease_id,
                    "action_id": body["action_id"],
                    "tenant_id": body["tenant_id"],
                    "provider_id": body["provider_id"],
                    "credential_scope": returned_scope,
                    "journal_id": body["journal_id"],
                    "lease_duration": 60,
                    "data": {"token": "real-ephemeral-vault-secret-987654321"},
                },
            )
        if req.url.path == "/v1/sys/leases/lookup":
            body = json.loads(req.content)
            active = state["leases"].get(body["lease_id"], False)
            return httpx.Response(200, json={"active": active})
        if req.url.path == "/v1/sys/leases/revoke":
            body = json.loads(req.content)
            if not state["keep_active_after_revoke"]:
                state["leases"][body["lease_id"]] = False
            return httpx.Response(
                200,
                json={
                    "revoked": True,
                    "authority_id": "credential-authority-v1",
                    "revoked_at": datetime.now(UTC).isoformat(),
                    "revocation_receipt": "cred-rev-receipt-ok",
                },
            )
        return httpx.Response(404)

    async def _run() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        client = httpx.AsyncClient(transport=httpx.MockTransport(_vault_handler))
        adapter = VaultHttpCredentialAuthorityAdapter(
            base_url="https://vault.test.local:8200",
            auth_token=cfg.credential_authority_token,
            client=client,
        )
        ok_res = await verify_vault_lifecycle(cfg, adapter=adapter)

        state["keep_active_after_revoke"] = True
        still_active_res = await verify_vault_lifecycle(cfg, adapter=adapter)

        state["keep_active_after_revoke"] = False
        state["wrong_scope"] = True
        bad_scope_res = await verify_vault_lifecycle(cfg, adapter=adapter)
        await client.aclose()
        return ok_res, still_active_res, bad_scope_res

    ok_res, still_active_res, bad_scope_res = asyncio.run(_run())
    assert ok_res["status"] == "PASSED"
    assert "real-ephemeral-vault-secret-987654321" not in json.dumps(ok_res)
    assert "secret-vault-token-must-be-redacted-1234" not in json.dumps(ok_res)
    assert still_active_res["status"] == "FAILED"
    assert bad_scope_res["status"] == "FAILED"


def test_external_signer_verifies_key_and_rejects_bad_signature() -> None:
    cfg_ok, signer_ok, _, _ = _make_external_signer()
    assert verify_external_signer_lifecycle(cfg_ok, signer=signer_ok)["status"] == "PASSED"

    cfg_bad, signer_bad, _, _ = _make_external_signer(tamper_sig=True)
    tampered = verify_external_signer_lifecycle(cfg_bad, signer=signer_bad)
    assert tampered["status"] == "FAILED"
    assert "signer-super-secret-token-123456" not in json.dumps(tampered)

    cfg_kv, signer_kv, _, _ = _make_external_signer(wrong_kv=True)
    assert verify_external_signer_lifecycle(cfg_kv, signer=signer_kv)["status"] == "FAILED"


def test_stream_c_kms_s3_lifecycle_validates_decrypt_destruction_and_cleanup() -> None:
    keys: dict[str, bytes] = {}
    destroyed_behavior = {"allow_unwrap_after_destroy": False, "corrupt_unwrap": False}

    def _kms_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        body = json.loads(req.content)
        kp = str(body["key_path"])
        if req.url.path == "/wrap":
            raw = base64.b64decode(body["plaintext"])
            keys[kp] = raw
            return httpx.Response(
                200, json={"ciphertext": f"wrapped:{base64.b64encode(raw).decode()}"}
            )
        if req.url.path == "/unwrap":
            if kp not in keys and not destroyed_behavior["allow_unwrap_after_destroy"]:
                return httpx.Response(410, json={"error": "destroyed"})
            dek = b"\x00" * 32 if destroyed_behavior["corrupt_unwrap"] else keys.get(kp, b"A" * 32)
            return httpx.Response(200, json={"plaintext": base64.b64encode(dek).decode("ascii")})
        if req.url.path == "/destroy":
            if not destroyed_behavior["allow_unwrap_after_destroy"]:
                keys.pop(kp, None)
            return httpx.Response(200, json={"destroyed": True})
        return httpx.Response(404)

    cfg = Settings(
        environment="testing",
        stream_c_kms_url="https://kms.test.local",
        stream_c_kms_token="stream-c-kms-secret-token-9999",
        stream_c_kms_key_id="proofrail-stream-c",
        s3_ephemeral_bucket="proofrail-ephemeral-test",
    )
    kms = HttpKmsKeyManager(
        endpoint_url=str(cfg.stream_c_kms_url),
        auth_token=str(cfg.stream_c_kms_token),
        key_id="proofrail-stream-c",
        transport=httpx.MockTransport(_kms_handler),
    )

    fake_s3 = _StatefulFakeS3()
    s3_store = S3EphemeralStore(bucket="proofrail-ephemeral-test", s3_client=fake_s3)
    res_ok = verify_stream_c_kms_s3_lifecycle(cfg, kms=kms, s3_store=s3_store)
    assert res_ok["status"] == "PASSED"
    assert len(fake_s3.objects) == 0
    assert len(fake_s3.delete_calls) == 1

    destroyed_behavior["allow_unwrap_after_destroy"] = True
    assert verify_stream_c_kms_s3_lifecycle(cfg, kms=kms, s3_store=s3_store)["status"] == "FAILED"

    destroyed_behavior["allow_unwrap_after_destroy"] = False
    destroyed_behavior["corrupt_unwrap"] = True
    res_bad_ct = verify_stream_c_kms_s3_lifecycle(cfg, kms=kms, s3_store=s3_store)
    assert res_bad_ct["status"] == "FAILED"
    assert "stream-c-kms-secret-token-9999" not in json.dumps(res_bad_ct)


def test_s3_object_lock_requires_trusted_signer_and_rejects_unsigned_probes() -> None:
    cfg_no_signer = Settings(environment="testing", s3_worm_bucket="proofrail-worm-test")
    good_s3 = _StatefulFakeS3(versioning_status="Enabled", lock_mode="COMPLIANCE")
    no_signer_res = verify_s3_object_lock_compliance(cfg_no_signer, s3_client=good_s3)
    assert no_signer_res["status"] == "BLOCKED_MISSING_INFRA"
    assert "blake3-probe:" not in json.dumps(no_signer_res)
    assert len(good_s3.objects) == 0

    report_missing = evaluate_external_infrastructure(cfg_no_signer)
    s3_entry = next(c for c in report_missing["checks"] if c["id"] == "s3_object_lock_compliance")
    assert s3_entry["status"] in ("BLOCKED_MISSING_INFRA", "FAILED")

    cfg_blake, signer_blake, _, _ = _make_external_signer(unsigned_blake_probe=True)
    assert (
        verify_s3_object_lock_compliance(cfg_blake, s3_client=good_s3, signer=signer_blake)[
            "status"
        ]
        == "FAILED"
    )

    cfg_ok, signer_ok, _, _ = _make_external_signer()
    ok_res = verify_s3_object_lock_compliance(cfg_ok, s3_client=good_s3, signer=signer_ok)
    assert ok_res["status"] == "PASSED"
    assert ok_res["signature_verified"] is True
    assert good_s3.delete_calls == []
    assert len(good_s3.objects) == 1

    class _TamperedReadbackS3(_StatefulFakeS3):
        def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
            res = super().get_object(Bucket=Bucket, Key=Key)
            raw = res["Body"].read()
            doc = json.loads(raw.decode("utf-8"))
            doc["signature"] = "ed25519:" + ("00" * 64)
            return {
                "Body": io.BytesIO(json.dumps(doc).encode("utf-8")),
                "Metadata": res["Metadata"],
            }

    tampered_s3 = _TamperedReadbackS3(versioning_status="Enabled", lock_mode="COMPLIANCE")
    assert (
        verify_s3_object_lock_compliance(cfg_ok, s3_client=tampered_s3, signer=signer_ok)["status"]
        == "FAILED"
    )


def test_otlp_collector_rejects_tcp_only_and_requires_trace_retrieval() -> None:
    cfg_https = Settings(
        environment="testing",
        otel_exporter_otlp_endpoint="https://otel.test.local:4317",
        otel_exporter_verify_tls=True,
    )
    assert verify_tls_otlp_collector(cfg_https, verify_collector_url=None)["status"] == "FAILED"

    mem_exporter = InMemorySpanExporter()
    empty_http = httpx.Client(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={"data": []}))
    )
    assert (
        verify_tls_otlp_collector(
            cfg_https,
            verify_collector_url="https://jaeger.test.local/api/traces",
            exporter_factory=lambda: mem_exporter,
            http_client=empty_http,
        )["status"]
        == "FAILED"
    )
    empty_http.close()

    mem_exporter_ok = InMemorySpanExporter()
    ok_http = httpx.Client(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200, json={"data": [{"traceID": req.url.params.get("trace_id", "")}]}
            )
        )
    )
    assert (
        verify_tls_otlp_collector(
            cfg_https,
            verify_collector_url="https://jaeger.test.local/api/traces",
            exporter_factory=lambda: mem_exporter_ok,
            http_client=ok_http,
        )["status"]
        == "PASSED"
    )
    ok_http.close()


def _valid_netns_log_text() -> str:
    return "\n".join(
        [
            "[PROOFRAIL M3-01 P0-14A] Linux Egress Isolation Verification (mode=netns)",
            "Kernel: Linux runnervm 6.8.0-1017-azure #20-Ubuntu SMP",
            "PASS: Controlled IPv4 & IPv6 TLS target listeners confirmed healthy on port 443.",
            "PASS: Worker -> Proxy connectivity succeeded on BOTH IPv4 and IPv6 port 8443.",
            "PASS: IPv4 worker -> 198.51.100.2:443 blocked by firewall (TimeoutError errno=None: timed out)",
            "PASS: IPv6 worker -> 2001:db8:100::2:443 blocked by firewall (TimeoutError errno=None: timed out)",
            "PASS: iptables IPv4 OUTPUT policy dropped 4 packet(s).",
            "PASS: ip6tables IPv6 OUTPUT policy dropped 3 packet(s).",
            "PASS: Proxy completed verified IPv4 TLS handshake + HTTP mutation to 198.51.100.2:443.",
            "PASS: Proxy completed verified IPv6 TLS handshake + HTTP mutation to 2001:db8:100::2:443.",
            "PASS: Existing IPv4 open TLS connection blocked under live quarantine",
            "PASS: Existing IPv6 open TLS connection blocked under live quarantine",
            "PASS: New IPv4 quarantined connection blocked at netfilter",
            "PASS: New IPv6 quarantined connection blocked at netfilter",
            "[PROOFRAIL M3-01 P0-14A] ALL LINUX KERNEL IPv4 + IPv6 ISOLATION CHECKS PASSED.",
        ]
    )


def _valid_docker_log_text() -> str:
    return "\n".join(
        [
            "[PROOFRAIL M3-01 P0-14A] Linux Egress Isolation Verification (mode=docker)",
            "Kernel: Linux runnervm 6.8.0",
            "PASS: Worker isolated on internal bridge for IPv4 (OSError: Network is unreachable)",
            "PASS: Worker isolated on internal bridge for IPv6 (OSError: Network is unreachable)",
            "PASS: Worker reaches proofrail-egress-proxy:8443 cleanly.",
        ]
    )


def _valid_k8s_log_text(
    *,
    declared_kind: str = "cilium",
    verdict_obj: dict[str, Any] | None = None,
    include_ipv6: bool = True,
) -> str:
    default_verdict: dict[str, Any] = {
        "cni": "cilium",
        "policy_denied_delta": 12,
        "worker_policy_denied_delta": 4,
        "proxy_policy_denied_delta": 8,
        "worker_verdicts": 6,
        "proxy_verdicts": 12,
    }
    payload = default_verdict if verdict_obj is None else verdict_obj
    lines = [
        "[PROOFRAIL M3-01 P0-14A] Linux Egress Isolation Verification (mode=k8s)",
        "Kernel: Linux kind-worker 6.8.0",
        f"PASS: Verified node-level CNI plugin: kind={declared_kind} version='1.16.4' evidence={{}}",
        "PASS (Positive Control 1): Unrestricted control pod reached target pod & dual-stack service.",
        "PASS (Positive Control 2): Worker -> Proxy TCP/8443 reachable (DNS, 10.244.0.9, fd00::9).",
        "PASS (Positive Control 3): Authorized proxy reached external HTTPS IPv4 and IPv6.",
        "PASS: NetworkPolicy denied worker -> Controlled Pod IPv4:8443 (TimeoutError, errno=None).",
        "PASS: NetworkPolicy denied proxy -> Excluded Private Pod IPv4:8443 (TimeoutError, errno=None).",
    ]
    if include_ipv6:
        lines.extend(
            [
                "PASS: NetworkPolicy denied worker -> Controlled Pod IPv6:8443 (TimeoutError, errno=None).",
                "PASS: NetworkPolicy denied proxy -> Excluded Cluster IPv6:8443 (TimeoutError, errno=None).",
            ]
        )
    lines.append(f"Attributable CNI verification result: {json.dumps(payload)}")
    lines.append(
        "[PROOFRAIL M3-01 P0-14A / P0-15 / P0-16] ALL KUBERNETES DUAL-STACK CNI & ATTRIBUTABLE POLICY CHECKS PASSED."
    )
    return "\n".join(lines)


def _make_ci_provenance_and_http(
    tmp_path: Path,
    *,
    name_prefix: str,
    job_name: str,
    artifact_name: str,
    member_path: str,
    member_bytes: bytes,
    priv_key: Ed25519PrivateKey | None = None,
    repo: str = "proofrail-org/proofrail",
    workflow_path: str = ".github/workflows/ci.yml",
    ci_run_id: str = "987654321",
    artifact_id: str = "55443322",
    api_repo: str | None = None,
    api_workflow_path: str | None = None,
    api_conclusion: str = "success",
    api_job_name: str | None = None,
    api_job_conclusion: str = "success",
    api_art_run_id: str | None = None,
    api_zip_override: bytes | None = None,
) -> tuple[Path, Path, Path, httpx.Client]:
    zip_bytes = _build_zip_bytes({member_path: member_bytes})
    zip_sha = hashlib.sha256(zip_bytes).hexdigest()
    member_sha = hashlib.sha256(member_bytes).hexdigest()
    ts = datetime.now(UTC).isoformat()

    log_file = tmp_path / f"{name_prefix}.log"
    log_file.write_bytes(member_bytes)
    zip_file = tmp_path / f"{name_prefix}.zip"
    zip_file.write_bytes(zip_bytes)

    prov_path = tmp_path / f"{name_prefix}_prov.json"
    artifact_url = f"https://github.com/{repo}/actions/runs/{ci_run_id}/artifacts/{artifact_id}"
    prov: dict[str, Any] = {
        "repository": repo,
        "workflow": workflow_path,
        "job_name": job_name,
        "ci_run_id": ci_run_id,
        "artifact_id": artifact_id,
        "artifact_name": artifact_name,
        "artifact_member_path": member_path,
        "artifact_url": artifact_url,
        "artifact_zip_sha256": zip_sha,
        "member_sha256": member_sha,
        "recorded_at": ts,
        "github_api_run_url": f"https://api.github.com/repos/{repo}/actions/runs/{ci_run_id}",
        "github_api_jobs_url": f"https://api.github.com/repos/{repo}/actions/runs/{ci_run_id}/jobs",
        "github_api_artifacts_url": f"https://api.github.com/repos/{repo}/actions/runs/{ci_run_id}/artifacts",
    }
    if priv_key is not None:
        core = {
            "repository": repo,
            "workflow": workflow_path,
            "job_name": job_name,
            "ci_run_id": ci_run_id,
            "artifact_id": artifact_id,
            "artifact_name": artifact_name,
            "artifact_member_path": member_path,
            "artifact_url": artifact_url,
            "artifact_zip_sha256": zip_sha,
            "member_sha256": member_sha,
            "recorded_at": ts,
        }
        digest = blake3_hash(jcs_canonicalize_bytes(core))
        prov["key_version"] = "ci-ed25519-v1"
        prov["signature"] = f"ed25519:{priv_key.sign(digest.encode('utf-8')).hex()}"

    prov_path.write_text(json.dumps(prov), encoding="utf-8")

    served_zip = zip_bytes if api_zip_override is None else api_zip_override

    def _gh_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith(f"/actions/runs/{ci_run_id}"):
            return httpx.Response(
                200,
                json={
                    "id": int(ci_run_id),
                    "repository": {"full_name": api_repo or repo},
                    "path": api_workflow_path or workflow_path,
                    "name": "PROOFRAIL CI",
                    "event": "push",
                    "status": "completed",
                    "conclusion": api_conclusion,
                },
            )
        if req.url.path.endswith("/jobs"):
            return httpx.Response(
                200,
                json={
                    "jobs": [
                        {
                            "name": api_job_name or job_name,
                            "status": "completed",
                            "conclusion": api_job_conclusion,
                        }
                    ]
                },
            )
        if req.url.path.endswith("/artifacts"):
            return httpx.Response(
                200,
                json={
                    "artifacts": [
                        {
                            "id": int(artifact_id),
                            "name": artifact_name,
                            "expired": False,
                            "digest": f"sha256:{zip_sha}",
                            "workflow_run": {"id": int(api_art_run_id or ci_run_id)},
                            "archive_download_url": f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}/zip",
                        }
                    ]
                },
            )
        if req.url.path.endswith("/zip"):
            return httpx.Response(200, content=served_zip)
        return httpx.Response(404)

    return log_file, prov_path, zip_file, httpx.Client(transport=httpx.MockTransport(_gh_handler))


def test_p0_41_linux_docker_k8s_reject_unauthenticated_forged_wrong_workflow_and_standalone_verified_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub_pem = _ed25519_keypair()
    trusted_keys = {"ci-ed25519-v1": pub_pem}

    # 1. Raw unauthenticated local logs WITHOUT provenance must ALWAYS FAIL (even with valid PASS text!)
    raw_netns = tmp_path / "raw_netns.log"
    raw_netns.write_text(_valid_netns_log_text(), encoding="utf-8")
    raw_docker = tmp_path / "raw_docker.log"
    raw_docker.write_text(_valid_docker_log_text(), encoding="utf-8")
    raw_k8s = tmp_path / "raw_k8s.log"
    raw_k8s.write_text(_valid_k8s_log_text(), encoding="utf-8")

    for fn, env_name, bad_log in (
        (verify_linux_netns_evidence, "PROOFRAIL_NETNS_VERIFIED_LOG", raw_netns),
        (verify_docker_isolation_evidence, "PROOFRAIL_DOCKER_VERIFIED_LOG", raw_docker),
        (verify_kubernetes_cni_evidence, "PROOFRAIL_K8S_VERIFIED_LOG", raw_k8s),
    ):
        monkeypatch.setenv(env_name, str(bad_log))
        res = fn()
        assert res["status"] == "FAILED"
        assert "Unauthenticated evidence rejected" in res["detail"]
        monkeypatch.delenv(env_name, raising=False)

    # 2. Mismatched repo, unrelated workflow, failed conclusion, wrong run artifact, and altered ZIP bytes FAIL
    for kwargs in (
        {"api_repo": "attacker-fork/proofrail"},
        {"api_workflow_path": ".github/workflows/release.yml"},
        {"api_conclusion": "failure"},
        {"api_job_name": "unrelated-job"},
        {"api_art_run_id": "111111111"},
        {"api_zip_override": b"corrupted-zip-bytes"},
    ):
        log_f, prov_f, _, client = _make_ci_provenance_and_http(
            tmp_path,
            name_prefix="netns_bad",
            job_name="linux-netns-and-docker-isolation",
            artifact_name="linux-netns-docker-isolation-evidence",
            member_path="netns/netns-verification.log",
            member_bytes=_valid_netns_log_text().encode("utf-8"),
            priv_key=priv,
            **kwargs,  # type: ignore[arg-type]
        )
        res = verify_linux_netns_evidence(
            log_f, prov_f, trusted_public_keys=trusted_keys, http_client=client
        )
        client.close()
        assert res["status"] == "FAILED", f"Expected FAILED for {kwargs}"

    # 3. Altered local log differing from authenticated CI artifact member FAIL
    log_d, prov_d, _, client_d = _make_ci_provenance_and_http(
        tmp_path,
        name_prefix="docker_tampered",
        job_name="linux-netns-and-docker-isolation",
        artifact_name="linux-netns-docker-isolation-evidence",
        member_path="docker/docker-verification.log",
        member_bytes=_valid_docker_log_text().encode("utf-8"),
        priv_key=priv,
    )
    log_d.write_text(_valid_docker_log_text() + "\n# tampered", encoding="utf-8")
    assert (
        verify_docker_isolation_evidence(
            log_d, prov_d, trusted_public_keys=trusted_keys, http_client=client_d
        )["status"]
        == "FAILED"
    )
    client_d.close()

    # 4. Kubernetes MUST reject standalone {"verified": true}, mismatched CNI identity, and bool/zero deltas
    for bad_verdict in (
        {"verified": True},
        {"cni": "calico", "worker_verdicts": 4, "proxy_verdicts": 4},
        {
            "cni": "cilium",
            "policy_denied_delta": True,
            "worker_policy_denied_delta": 1,
            "proxy_policy_denied_delta": 1,
            "worker_verdicts": 1,
            "proxy_verdicts": 1,
        },
        {
            "cni": "cilium",
            "policy_denied_delta": 0,
            "worker_policy_denied_delta": 0,
            "proxy_policy_denied_delta": 0,
            "worker_verdicts": 0,
            "proxy_verdicts": 0,
        },
    ):
        k8s_bytes = _valid_k8s_log_text(declared_kind="cilium", verdict_obj=bad_verdict).encode(
            "utf-8"
        )
        log_k, prov_k, _, client_k = _make_ci_provenance_and_http(
            tmp_path,
            name_prefix="k8s_bad_schema",
            job_name="k8s-dual-stack-cilium-isolation",
            artifact_name="k8s-dual-stack-cilium-evidence",
            member_path="k8s/k8s-cni-verification.log",
            member_bytes=k8s_bytes,
            priv_key=priv,
        )
        res_k = verify_kubernetes_cni_evidence(
            log_k, prov_k, trusted_public_keys=trusted_keys, http_client=client_k
        )
        client_k.close()
        assert res_k["status"] == "FAILED", f"Standalone/invalid schema passed: {bad_verdict}"

    # 5. Authenticated & complete netns, Docker, and Kubernetes evidence PASSES with full provenance & schema
    for prefix, fn, job, art, mpath, content in (
        (
            "netns_ok",
            verify_linux_netns_evidence,
            "linux-netns-and-docker-isolation",
            "linux-netns-docker-isolation-evidence",
            "netns/netns-verification.log",
            _valid_netns_log_text().encode("utf-8"),
        ),
        (
            "docker_ok",
            verify_docker_isolation_evidence,
            "linux-netns-and-docker-isolation",
            "linux-netns-docker-isolation-evidence",
            "docker/docker-verification.log",
            _valid_docker_log_text().encode("utf-8"),
        ),
        (
            "k8s_ok",
            verify_kubernetes_cni_evidence,
            "k8s-dual-stack-cilium-isolation",
            "k8s-dual-stack-cilium-evidence",
            "k8s/k8s-cni-verification.log",
            _valid_k8s_log_text().encode("utf-8"),
        ),
    ):
        log_ok, prov_ok, _, client_ok = _make_ci_provenance_and_http(
            tmp_path,
            name_prefix=prefix,
            job_name=job,
            artifact_name=art,
            member_path=mpath,
            member_bytes=content,
            priv_key=priv,
        )
        res_ok = fn(log_ok, prov_ok, trusted_public_keys=trusted_keys, http_client=client_ok)
        client_ok.close()
        assert res_ok["status"] == "PASSED"
        assert res_ok["provenance"]["ci_run_id"] == "987654321"
        assert res_ok["artifact_sha256"] == hashlib.sha256(content).hexdigest()


def _write_aws_bundle_with_zip(
    base_dir: Path,
    *,
    ts: datetime | None = None,
    priv_key: Ed25519PrivateKey | None = None,
    repo: str = "proofrail-org/proofrail",
    ci_run_id: str = "12098765432",
    artifact_id: str = "88442211",
    include_h3: bool = True,
    tamper_zip_csv: bool = False,
) -> tuple[Path, Path, Path, bytes, dict[str, Any]]:
    now_dt = ts or datetime.now(UTC)
    ts_val = now_dt.isoformat()
    csv_path = base_dir / "aws_c6i_run_stats.csv"
    meta_path = base_dir / "aws_c6i_metadata.json"
    aws_ev_path = base_dir / "aws_resource_verification.json"
    prov_path = base_dir / "aws_c6i_detached_provenance.json"
    sig_path = base_dir / "aws_c6i_detached_provenance.sig"

    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Name", "Request Count", "Failure Count", "95%", "Requests/s"]
        )
        writer.writeheader()
        writer.writerow(
            {
                "Name": "H-1 CEL eval",
                "Request Count": 1200,
                "Failure Count": 0,
                "95%": 1.4,
                "Requests/s": 400.0,
            }
        )
        writer.writerow(
            {
                "Name": "H-2 propose ingress",
                "Request Count": 2400,
                "Failure Count": 0,
                "95%": 18.2,
                "Requests/s": 120.0,
            }
        )
        if include_h3:
            writer.writerow(
                {
                    "Name": "H-3 PgBouncer cluster",
                    "Request Count": 5000,
                    "Failure Count": 0,
                    "95%": 29.5,
                    "Requests/s": 250.0,
                }
            )

    run_id = f"gha-{ci_run_id}"
    aws_ev = {
        "verification_status": "VERIFIED",
        "aws_region": "us-east-1",
        "verified_at": ts_val,
        "execution_started_at": (now_dt - timedelta(minutes=2)).isoformat(),
        "execution_finished_at": ts_val,
        "sts_caller": {
            "account_sha256": "0123456789abcdef",
            "arn": "arn:aws:sts::[REDACTED_ACCOUNT]:assumed-role/proofrail-bench/gha",
        },
        "target_host": "https://bench.proofrail.example.com",
        "target_binding": {
            "mode": "ec2_direct_endpoint",
            "matched_ips": ["198.51.100.44"],
            "ec2_dns_names": ["ec2-198-51-100-44.compute-1.amazonaws.com"],
        },
        "ec2": {
            "instance_id": "i-0a1b2c3d4e5f67890",
            "instance_type": "c6i.xlarge",
            "state": "running",
            "availability_zone": "us-east-1a",
            "architecture": "x86_64",
            "ami_id": "ami-0abc1234567890def",
            "target_os": "Amazon Linux 2023",
            "target_os_status": "VERIFIED",
            "target_os_source": "ssm_instance_information",
            "target_os_inventory_timestamp": ts_val,
            "ssm_ping_status": "Online",
            "ssm_last_ping_at": ts_val,
            "public_ip": "198.51.100.44",
            "private_ip": "10.0.1.44",
            "public_dns_name": "ec2-198-51-100-44.compute-1.amazonaws.com",
            "private_dns_name": "ip-10-0-1-44.ec2.internal",
        },
        "rds": {
            "cluster_identifier": "proofrail-staging-aurora",
            "cluster_arn": "arn:aws:rds:us-east-1:[REDACTED_ACCOUNT]:cluster:proofrail-staging-aurora",
            "engine": "aurora-postgresql",
            "engine_version": "16.4",
            "status": "available",
            "database_configuration": "Aurora PostgreSQL 16.4 Serverless v2 (2.0-16.0 ACU)",
            "deployment_mode": "serverless_v2",
            "min_acu": 2.0,
            "max_acu": 16.0,
        },
    }
    meta = {
        "ec2_instance_id": "i-0a1b2c3d4e5f67890",
        "instance_type": "c6i.xlarge",
        "rds_cluster_id": "proofrail-staging-aurora",
        "database_configuration": "Aurora PostgreSQL 16.4 Serverless v2 (2.0-16.0 ACU)",
        "aws_region": "us-east-1",
        "target_host": "https://bench.proofrail.example.com",
        "ami_id": "ami-0abc1234567890def",
        "target_os": "Amazon Linux 2023",
        "target_os_status": "VERIFIED",
        "target_os_source": "ssm_instance_information",
        "target_os_inventory_timestamp": ts_val,
        "ssm_ping_status": "Online",
        "ssm_last_ping_at": ts_val,
        "runner_os": "Linux (Ubuntu-24.04-x86_64)",
        "run_id": run_id,
        "execution_started_at": aws_ev["execution_started_at"],
        "execution_finished_at": ts_val,
        "timestamp": ts_val,
    }
    aws_ev_bytes = json.dumps(aws_ev).encode("utf-8")
    meta_bytes = json.dumps(meta).encode("utf-8")
    aws_ev_path.write_bytes(aws_ev_bytes)
    meta_path.write_bytes(meta_bytes)
    csv_bytes = csv_path.read_bytes()

    zip_csv_bytes = b"altered\n" if tamper_zip_csv else csv_bytes
    zip_bytes = _build_zip_bytes(
        {
            "aws_c6i_run_stats.csv": zip_csv_bytes,
            "aws_c6i_metadata.json": meta_bytes,
            "aws_resource_verification.json": aws_ev_bytes,
        }
    )
    zip_sha = hashlib.sha256(zip_bytes).hexdigest()
    artifact_url = f"https://github.com/{repo}/actions/runs/{ci_run_id}/artifacts/{artifact_id}"

    if priv_key is not None:
        manifest, sig = build_detached_provenance(
            repository=repo,
            workflow=".github/workflows/aws-benchmarks.yml",
            event="workflow_dispatch",
            job_name="aws-c6i-aurora-benchmarks",
            ci_run_id=ci_run_id,
            artifact_id=artifact_id,
            artifact_name="aws-c6i-benchmark-results",
            artifact_url=artifact_url,
            artifact_zip_sha256=zip_sha,
            csv_path=csv_path,
            metadata_path=meta_path,
            aws_evidence_path=aws_ev_path,
            key_version="aws-ed25519-v1",
            sign_digest_fn=lambda d: f"ed25519:{priv_key.sign(d.encode('utf-8')).hex()}",
            recorded_at=now_dt,
        )
        manifest["github_api_run_url"] = (
            f"https://api.github.com/repos/{repo}/actions/runs/{ci_run_id}"
        )
        manifest["github_api_jobs_url"] = (
            f"https://api.github.com/repos/{repo}/actions/runs/{ci_run_id}/jobs"
        )
        manifest["github_api_artifacts_url"] = (
            f"https://api.github.com/repos/{repo}/actions/runs/{ci_run_id}/artifacts"
        )
        prov_path.write_text(json.dumps(manifest), encoding="utf-8")
        sig_path.write_text(sig + "\n", encoding="utf-8")
    else:
        manifest = {
            "schema_version": "proofrail.aws_benchmark_detached_provenance/v1",
            "repository": repo,
            "workflow": ".github/workflows/aws-benchmarks.yml",
            "event": "workflow_dispatch",
            "job_name": "aws-c6i-aurora-benchmarks",
            "run_id": run_id,
            "ci_run_id": ci_run_id,
            "artifact_id": artifact_id,
            "artifact_name": "aws-c6i-benchmark-results",
            "artifact_url": artifact_url,
            "provenance_artifact_name": "aws-c6i-benchmark-provenance",
            "artifact_member_path": "aws_c6i_run_stats.csv",
            "artifact_metadata_path": "aws_c6i_metadata.json",
            "artifact_aws_evidence_path": "aws_resource_verification.json",
            "artifact_zip_sha256": zip_sha,
            "csv_sha256": hashlib.sha256(csv_bytes).hexdigest(),
            "metadata_sha256": hashlib.sha256(meta_bytes).hexdigest(),
            "aws_evidence_sha256": hashlib.sha256(aws_ev_bytes).hexdigest(),
            "ec2_instance_id": "i-0a1b2c3d4e5f67890",
            "instance_type": "c6i.xlarge",
            "target_os": meta["target_os"],
            "target_os_status": meta["target_os_status"],
            "runner_os": meta["runner_os"],
            "rds_cluster_id": "proofrail-staging-aurora",
            "database_configuration": meta["database_configuration"],
            "target_host": meta["target_host"],
            "execution_started_at": aws_ev["execution_started_at"],
            "execution_finished_at": ts_val,
            "recorded_at": ts_val,
        }
        prov_path.write_text(json.dumps(manifest), encoding="utf-8")
        if sig_path.exists():
            sig_path.unlink()

    return csv_path, meta_path, prov_path, zip_bytes, manifest


def test_p0_42_aws_benchmarks_authenticate_repo_workflow_run_and_downloaded_artifact(
    tmp_path: Path,
) -> None:
    priv, pub_pem = _ed25519_keypair()
    rogue_priv, _ = _ed25519_keypair()
    trusted_keys = {"aws-ed25519-v1": pub_pem}

    c, m, p, zip_bytes, prov = _write_aws_bundle_with_zip(tmp_path, priv_key=priv)
    zip_sha = hashlib.sha256(zip_bytes).hexdigest()

    def _make_gh_client(
        *,
        wf_path: str = ".github/workflows/aws-benchmarks.yml",
        repo_full: str = "proofrail-org/proofrail",
        conclusion: str = "success",
        event: str = "workflow_dispatch",
        art_run_id: int = 12098765432,
        served_zip: bytes = zip_bytes,
    ) -> httpx.Client:
        def _handler(req: httpx.Request) -> httpx.Response:
            if req.url.path.endswith("/actions/runs/12098765432"):
                return httpx.Response(
                    200,
                    json={
                        "id": 12098765432,
                        "repository": {"full_name": repo_full},
                        "path": wf_path,
                        "name": "PROOFRAIL AWS Cloud Benchmarks",
                        "event": event,
                        "status": "completed",
                        "conclusion": conclusion,
                    },
                )
            if req.url.path.endswith("/jobs"):
                return httpx.Response(
                    200,
                    json={
                        "jobs": [
                            {
                                "name": "aws-c6i-aurora-benchmarks",
                                "status": "completed",
                                "conclusion": "success",
                            }
                        ]
                    },
                )
            if req.url.path.endswith("/artifacts"):
                return httpx.Response(
                    200,
                    json={
                        "artifacts": [
                            {
                                "id": 88442211,
                                "name": "aws-c6i-benchmark-results",
                                "expired": False,
                                "digest": f"sha256:{zip_sha}",
                                "workflow_run": {"id": art_run_id},
                                "archive_download_url": "https://api.github.com/repos/proofrail-org/proofrail/actions/artifacts/88442211/zip",
                            }
                        ]
                    },
                )
            if req.url.path.endswith("/zip"):
                return httpx.Response(200, content=served_zip)
            return httpx.Response(404)

        return httpx.Client(transport=httpx.MockTransport(_handler))

    # 1. Unsigned detached provenance fails closed
    c0, m0, p0, _, _ = _write_aws_bundle_with_zip(tmp_path, priv_key=None)
    assert verify_aws_benchmarks(c0, m0, p0, trusted_public_keys=trusted_keys)["status"] == "FAILED"

    # 2. Rogue Ed25519 signature -> FAILED
    c, m, p, _, _ = _write_aws_bundle_with_zip(tmp_path, priv_key=rogue_priv)
    assert verify_aws_benchmarks(c, m, p, trusted_public_keys=trusted_keys)["status"] == "FAILED"

    # 3. Unrelated successful run (e.g. ci.yml, wrong repo, wrong run artifact) -> FAILED
    c, m, p, zip_bytes, _ = _write_aws_bundle_with_zip(tmp_path, priv_key=priv)
    for bad_api_kwargs in (
        {"wf_path": ".github/workflows/ci.yml"},
        {"repo_full": "unrelated-org/other"},
        {"conclusion": "failure"},
        {"event": "pull_request"},
        {"art_run_id": 999999999},
    ):
        gh = _make_gh_client(**bad_api_kwargs)  # type: ignore[arg-type]
        res = verify_aws_benchmarks(c, m, p, trusted_public_keys=trusted_keys, http_client=gh)
        gh.close()
        assert res["status"] == "FAILED", f"Expected failure for {bad_api_kwargs}"

    # 4. Downloaded artifact differs from local CSV -> FAILED
    c, m, p, zip_tampered, _ = _write_aws_bundle_with_zip(
        tmp_path, priv_key=priv, tamper_zip_csv=True
    )
    gh_mismatch = _make_gh_client(served_zip=zip_tampered)
    assert (
        verify_aws_benchmarks(c, m, p, trusted_public_keys=trusted_keys, http_client=gh_mismatch)[
            "status"
        ]
        == "FAILED"
    )
    gh_mismatch.close()

    # 5. Incomplete results (missing H-3) -> FAILED even when ZIP + GitHub API + AWS evidence are valid
    c, m, p, zip_no_h3, _ = _write_aws_bundle_with_zip(tmp_path, priv_key=priv, include_h3=False)
    zip_sha_no_h3 = hashlib.sha256(zip_no_h3).hexdigest()

    def _h3_missing_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/artifacts"):
            return httpx.Response(
                200,
                json={
                    "artifacts": [
                        {
                            "id": 88442211,
                            "name": "aws-c6i-benchmark-results",
                            "expired": False,
                            "digest": f"sha256:{zip_sha_no_h3}",
                            "workflow_run": {"id": 12098765432},
                            "archive_download_url": "https://api.github.com/repos/proofrail-org/proofrail/actions/artifacts/88442211/zip",
                        }
                    ]
                },
            )
        if req.url.path.endswith("/zip"):
            return httpx.Response(200, content=zip_no_h3)
        return _make_gh_client()._transport.handle_request(req)  # type: ignore[union-attr]

    gh_no_h3 = httpx.Client(transport=httpx.MockTransport(_h3_missing_handler))
    assert (
        verify_aws_benchmarks(c, m, p, trusted_public_keys=trusted_keys, http_client=gh_no_h3)[
            "status"
        ]
        == "FAILED"
    )
    gh_no_h3.close()

    # 6. Authentic dedicated AWS benchmark run + ZIP comparison + Ed25519 detached signature -> PASSED
    c, m, p, zip_ok, _ = _write_aws_bundle_with_zip(tmp_path, priv_key=priv, include_h3=True)
    zip_sha = hashlib.sha256(zip_ok).hexdigest()
    gh_ok = _make_gh_client(served_zip=zip_ok)
    res_ok = verify_aws_benchmarks(c, m, p, trusted_public_keys=trusted_keys, http_client=gh_ok)
    gh_ok.close()
    assert res_ok["status"] == "PASSED"
    assert res_ok["provenance"]["workflow"] == ".github/workflows/aws-benchmarks.yml"
    assert res_ok["provenance"]["ci_run_id"] == "12098765432"
    assert set(res_ok["provenance"]["verification_methods"]) == {
        "trusted_ed25519_provenance",
        "github_actions_api",
    }


def test_cli_strict_exits_nonzero_on_blocked_or_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # This test models absent external evidence infrastructure, even on CI runners
    # that happen to have Docker, kubectl, or Linux networking tools installed.
    monkeypatch.setattr("scripts.verify_external_infra.shutil.which", lambda _name: None)
    out_file = tmp_path / "infra.json"
    for key in (
        "CREDENTIAL_AUTHORITY_URL",
        "EVIDENCE_SIGNER_URL",
        "S3_WORM_BUCKET",
        "STREAM_C_KMS_URL",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "PROOFRAIL_NETNS_VERIFIED_LOG",
        "PROOFRAIL_NETNS_PROVENANCE",
        "PROOFRAIL_DOCKER_VERIFIED_LOG",
        "PROOFRAIL_DOCKER_PROVENANCE",
        "PROOFRAIL_K8S_VERIFIED_LOG",
        "PROOFRAIL_K8S_PROVENANCE",
    ):
        monkeypatch.delenv(key, raising=False)

    report = evaluate_external_infrastructure(
        Settings(environment="testing"),
        aws_csv_path=tmp_path / "missing.csv",
        aws_meta_path=tmp_path / "missing.json",
        aws_provenance_path=tmp_path / "missing.json",
    )
    assert report["all_external_verified"] is False
    assert report["summary"]["failed"] == []
    assert len(report["summary"]["blocked_missing_infra"]) == 9

    assert main(["--output", str(out_file)]) == 0
    assert main(["--strict", "--output", str(out_file)]) == 1

    # Raw log without provenance fails both normal & strict CLI
    bad_log = tmp_path / "bad_docker.log"
    bad_log.write_text(_valid_docker_log_text(), encoding="utf-8")
    monkeypatch.setenv("PROOFRAIL_DOCKER_VERIFIED_LOG", str(bad_log))
    assert main(["--output", str(out_file)]) == 1
    assert main(["--strict", "--output", str(out_file)]) == 1

def test_external_infra_provenance_defaults_to_this_repository(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROOFRAIL_GITHUB_REPOSITORY", raising=False)
    assert _resolve_expected_repo(None) == "romncihere-svg/PROOFRAIL"
