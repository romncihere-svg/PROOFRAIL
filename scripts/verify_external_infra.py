"""Genuine end-to-end external infrastructure verification suite (P0-37, P0-40, P0-41, P0-42).

Enforces cryptographic Ed25519 or independently verified GitHub CI run/job/artifact provenance
across Linux netns, Docker, Kubernetes CNI, and AWS benchmark checks; rejects unsigned S3 WORM
probes, existence-only checks, standalone `verified=true` JSON, and self-declared metadata.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import io
import json
import os
import platform
import re
import secrets
import shutil
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import boto3
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from proofrail.core.config import Settings, get_settings
from proofrail.egress.authority import VaultHttpCredentialAuthorityAdapter
from proofrail.evidence.shredding import HttpKmsKeyManager, PayloadShreddedError
from proofrail.evidence.signers import ExternalHttpKmsEvidenceSigner, verify_ed25519_signature
from proofrail.evidence.storage import (
    EphemeralStorageUnavailableError,
    S3EphemeralStore,
    S3WormArchive,
)
from proofrail.idempotency.jcs import blake3_hash, jcs_canonicalize_bytes

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.aws_benchmark_provenance import (  # noqa: E402
    AWS_C6I_INSTANCE_RE,
    AWS_INSTANCE_ID_RE,
    RUNNER_MARKERS,
    SSM_INVENTORY_FUTURE_SKEW_SECONDS,
    SSM_INVENTORY_MAX_AGE_SECONDS,
    resolve_actual_zip_member_map,
    verify_aws_target_resources,
    verify_detached_provenance_signature,
)

DEFAULT_GITHUB_REPOSITORY = "romncihere-svg/PROOFRAIL"
CI_WORKFLOW_PATH = ".github/workflows/ci.yml"
CI_WORKFLOW_NAME = "PROOFRAIL CI"
AWS_WORKFLOW_PATH = ".github/workflows/aws-benchmarks.yml"
AWS_WORKFLOW_NAME = "PROOFRAIL AWS Cloud Benchmarks"

_FORBIDDEN_META_TOKENS = (
    *RUNNER_MARKERS,
    "fake",
    "placeholder",
    "sample",
    "mock",
    "127.0.0.1",
    "localhost",
    "azure",
    "ubuntu-24.04",
)
_FAILURE_LOG_PATTERN = re.compile(
    r"(?m)(?:^(?:ERROR|FAILURE)\b|^\s*Traceback \(most recent call last\):|\bAssertionError:|\bFAILURE\s*\()",
)
_EC2_TYPE_TOKEN_RE = re.compile(
    r"\b([a-z][0-9][a-z0-9]*\.(?:nano|micro|small|medium|large|[0-9]*xlarge|metal))\b",
    re.IGNORECASE,
)
_AWS_C6I_INSTANCE_RE = AWS_C6I_INSTANCE_RE


def _result(check_id: str, status: str, detail: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"id": check_id, "status": status, "detail": detail}
    out.update(extra)
    return out


def _redact_secrets(text: str, *secrets_to_mask: str | None) -> str:
    redacted = text
    for secret in secrets_to_mask:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_strict_pos_int(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, int) and val > 0


def _is_strict_nonneg_int(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, int) and val >= 0


def _resolve_expected_repo(expected_repository: str | None) -> str:
    return (
        expected_repository
        or os.environ.get("PROOFRAIL_GITHUB_REPOSITORY", "").strip()
        or DEFAULT_GITHUB_REPOSITORY
    )


def _resolve_trusted_keys(
    cfg: Settings,
    trusted_public_keys: dict[str, str] | None,
) -> dict[str, str]:
    keys: dict[str, str] = {}
    if cfg.evidence_trusted_public_keys:
        keys.update(cfg.evidence_trusted_public_keys)
    raw_env_json = os.environ.get("PROOFRAIL_PROVENANCE_TRUSTED_KEYS", "").strip()
    if raw_env_json:
        loaded = json.loads(raw_env_json)
        if isinstance(loaded, dict):
            keys.update({str(k): str(v) for k, v in loaded.items()})
    if trusted_public_keys:
        keys.update(trusted_public_keys)
    return keys


def _safe_zip_read_member(
    zip_bytes: bytes, target_member: str, *, exact_only: bool = False
) -> bytes:
    clean_target = target_member.replace("\\", "/").lstrip("/")
    if not clean_target or ".." in Path(clean_target).parts:
        raise ValueError(f"Unsafe zip member path '{target_member}'.")
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = [n.replace("\\", "/").lstrip("/") for n in zf.namelist()]
        if len(names) != len(set(names)):
            raise ValueError("Duplicate ZIP member paths detected in artifact.")
        exact_matches = [
            raw_name
            for raw_name, norm in zip(zf.namelist(), names, strict=True)
            if norm == clean_target
        ]
        if len(exact_matches) == 1:
            return zf.read(exact_matches[0])
        if not exact_only:
            matches = [
                raw_name
                for raw_name, norm in zip(zf.namelist(), names, strict=True)
                if norm.endswith(f"/{clean_target}")
            ]
            if len(matches) == 1:
                return zf.read(matches[0])
    raise KeyError(f"Expected artifact member '{target_member}' not found in downloaded ZIP.")


def _validate_github_api_urls(urls: list[str], expected_repo: str) -> None:
    allowed_hosts = {"api.github.com"}
    extra_host = os.environ.get("PROOFRAIL_GITHUB_API_HOST", "").strip().lower()
    if extra_host:
        allowed_hosts.add(extra_host)
    for url in urls:
        parsed = urlparse(url)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() not in allowed_hosts:
            raise ValueError(f"GitHub API URL '{url}' must use HTTPS on {sorted(allowed_hosts)}.")
        if f"/repos/{expected_repo}/" not in parsed.path:
            raise ValueError(
                f"GitHub API URL '{url}' does not target expected repository '{expected_repo}'."
            )


def _verify_ci_run_and_download_zip(
    *,
    prov: dict[str, Any],
    expected_repo: str,
    expected_workflow_paths: tuple[str, ...],
    expected_workflow_names: tuple[str, ...],
    expected_job_name: str,
    expected_artifact_name: str,
    allowed_events: tuple[str, ...] | None,
    http_client: httpx.Client | None,
) -> tuple[bytes, dict[str, Any]]:
    ci_run_id = str(prov.get("ci_run_id") or "").strip()
    artifact_id = str(prov.get("artifact_id") or "").strip()
    api_base = str(prov.get("github_api_base") or "https://api.github.com").rstrip("/")

    run_url = str(
        prov.get("github_api_run_url")
        or f"{api_base}/repos/{expected_repo}/actions/runs/{ci_run_id}"
    ).strip()
    jobs_url = str(
        prov.get("github_api_jobs_url")
        or f"{api_base}/repos/{expected_repo}/actions/runs/{ci_run_id}/jobs"
    ).strip()
    artifacts_url = str(
        prov.get("github_api_artifacts_url")
        or f"{api_base}/repos/{expected_repo}/actions/runs/{ci_run_id}/artifacts"
    ).strip()

    _validate_github_api_urls([run_url, jobs_url, artifacts_url], expected_repo)

    headers = {"Accept": "application/vnd.github+json"}
    gh_tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_tok:
        headers["Authorization"] = f"Bearer {gh_tok}"

    def _get_client() -> httpx.Client:
        if http_client is not None:
            return http_client
        return httpx.Client(verify=True, timeout=15.0, follow_redirects=True)

    client = _get_client()
    owns_client = http_client is None
    try:
        r_run = client.get(run_url, headers=headers)
        r_run.raise_for_status()
        run_data = r_run.json()

        if str(run_data.get("id") or "") != ci_run_id:
            raise ValueError(
                f"GitHub run ID mismatch (API={run_data.get('id')!r} vs expected={ci_run_id!r})."
            )
        api_repo = str((run_data.get("repository") or {}).get("full_name") or "").strip()
        if api_repo != expected_repo:
            raise ValueError(
                f"GitHub run belongs to repository {api_repo!r} instead of '{expected_repo}'."
            )
        wf_path = str(run_data.get("path") or "").strip()
        wf_name = str(run_data.get("name") or "").strip()
        if wf_path not in expected_workflow_paths:
            raise ValueError(
                f"GitHub run workflow path={wf_path!r} does not match expected {expected_workflow_paths}."
            )
        if wf_name and expected_workflow_names and wf_name not in expected_workflow_names:
            raise ValueError(
                f"GitHub run workflow name={wf_name!r} does not match expected {expected_workflow_names}."
            )
        if run_data.get("status") != "completed" or run_data.get("conclusion") != "success":
            raise ValueError(
                f"GitHub workflow run {ci_run_id} did not succeed "
                f"(status={run_data.get('status')!r}, conclusion={run_data.get('conclusion')!r})."
            )
        run_event = str(run_data.get("event") or "").strip()
        if allowed_events is not None and run_event not in allowed_events:
            raise ValueError(
                f"GitHub workflow run event {run_event!r} not in allowed {allowed_events}."
            )
        if prov.get("event") and str(prov["event"]).strip() != run_event:
            raise ValueError(
                f"Provenance event {prov['event']!r} disagrees with GitHub run event {run_event!r}."
            )

        r_jobs = client.get(jobs_url, headers=headers)
        r_jobs.raise_for_status()
        jobs_list = (r_jobs.json() or {}).get("jobs") or []
        matching_job = next(
            (j for j in jobs_list if isinstance(j, dict) and j.get("name") == expected_job_name),
            None,
        )
        if matching_job is None:
            raise ValueError(
                f"Expected job '{expected_job_name}' not found in GitHub run {ci_run_id}."
            )
        if matching_job.get("status") != "completed" or matching_job.get("conclusion") != "success":
            raise ValueError(
                f"GitHub job '{expected_job_name}' in run {ci_run_id} did not succeed "
                f"(status={matching_job.get('status')!r}, conclusion={matching_job.get('conclusion')!r})."
            )

        r_arts = client.get(artifacts_url, headers=headers)
        r_arts.raise_for_status()
        arts_list = (r_arts.json() or {}).get("artifacts") or []
        art_entry = next(
            (
                a
                for a in arts_list
                if isinstance(a, dict)
                and str(a.get("id") or "") == artifact_id
                and str(a.get("name") or "") == expected_artifact_name
            ),
            None,
        )
        if art_entry is None:
            raise ValueError(
                f"Artifact id={artifact_id} name='{expected_artifact_name}' does not belong to run {ci_run_id}."
            )
        wf_run_ref = art_entry.get("workflow_run") or {}
        if str(wf_run_ref.get("id") or "") != ci_run_id:
            raise ValueError(
                f"Artifact {artifact_id} workflow_run.id={wf_run_ref.get('id')!r} != {ci_run_id!r}."
            )
        if art_entry.get("expired") is True:
            raise ValueError(f"GitHub artifact {artifact_id} is expired.")

        auth_digest = str(art_entry.get("digest") or "").removeprefix("sha256:").lower()
        if not re.match(r"^[0-9a-f]{64}$", auth_digest):
            raise ValueError(f"GitHub artifact {artifact_id} missing valid sha256 digest metadata.")

        dl_url = str(
            art_entry.get("archive_download_url")
            or f"{api_base}/repos/{expected_repo}/actions/artifacts/{artifact_id}/zip"
        ).strip()
        _validate_github_api_urls([dl_url], expected_repo)

        r_zip = client.get(dl_url, headers=headers)
        r_zip.raise_for_status()
        zip_bytes = r_zip.content
        actual_zip_sha = _sha256_bytes(zip_bytes)
        if actual_zip_sha != auth_digest:
            raise ValueError(
                f"Downloaded artifact ZIP SHA-256 '{actual_zip_sha}' does not match "
                f"authenticated GitHub artifact digest '{auth_digest}'."
            )
        return zip_bytes, {
            "repository": api_repo,
            "workflow_path": wf_path or wf_name,
            "event": run_event,
            "run_id": ci_run_id,
            "job_name": expected_job_name,
            "artifact_id": artifact_id,
            "artifact_name": expected_artifact_name,
            "artifact_zip_sha256": actual_zip_sha,
            "archive_download_url": dl_url,
        }
    except Exception as exc:
        raise ValueError(_redact_secrets(str(exc), gh_tok)) from exc
    finally:
        if owns_client:
            client.close()


def _verify_authenticated_provenance_bundle(
    *,
    prov: dict[str, Any],
    expected_repo: str,
    expected_workflow_paths: tuple[str, ...],
    expected_workflow_names: tuple[str, ...],
    expected_job_name: str,
    expected_artifact_name: str,
    expected_member_sha256_field: str,
    expected_member_bytes: bytes | None = None,
    allowed_events: tuple[str, ...] | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    http_client: httpx.Client | None = None,
    zip_path: Path | None = None,
    signature_preverified: bool = False,
    max_age_days: int = 30,
    now: datetime | None = None,
) -> tuple[dict[str, Any], bytes | None]:
    """Authenticate CI provenance via GitHub API artifact download and/or trusted Ed25519 signature."""
    required = (
        "repository",
        "workflow",
        "job_name",
        "ci_run_id",
        "artifact_id",
        "artifact_name",
        "artifact_url",
        "artifact_zip_sha256",
        "recorded_at",
        expected_member_sha256_field,
    )
    missing = [k for k in required if not str(prov.get(k) or "").strip()]
    if missing:
        raise ValueError(f"Provenance missing required binding fields: {missing}.")

    repo = str(prov["repository"]).strip()
    workflow = str(prov["workflow"]).strip()
    job_name = str(prov["job_name"]).strip()
    ci_run_id = str(prov["ci_run_id"]).strip()
    artifact_id = str(prov["artifact_id"]).strip()
    artifact_name = str(prov["artifact_name"]).strip()
    artifact_url = str(prov["artifact_url"]).strip()
    prov_zip_sha = str(prov["artifact_zip_sha256"]).strip().lower()
    prov_member_sha = str(prov[expected_member_sha256_field]).strip().lower()

    if repo != expected_repo:
        raise ValueError(f"Repository mismatch: provenance={repo!r} != expected={expected_repo!r}.")
    if workflow not in expected_workflow_paths:
        raise ValueError(
            f"Workflow mismatch: provenance={workflow!r} != expected={expected_workflow_paths!r}."
        )
    if job_name != expected_job_name:
        raise ValueError(
            f"Job mismatch: provenance={job_name!r} != expected={expected_job_name!r}."
        )
    if artifact_name != expected_artifact_name:
        raise ValueError(
            f"Artifact name mismatch: provenance={artifact_name!r} != expected={expected_artifact_name!r}."
        )
    if not re.match(r"^[0-9]{6,20}$", ci_run_id):
        raise ValueError(f"Invalid GitHub numeric run ID '{ci_run_id}'.")
    if not re.match(r"^[0-9]{4,20}$", artifact_id):
        raise ValueError(f"Invalid GitHub artifact ID '{artifact_id}'.")

    parsed_art_url = urlparse(artifact_url)
    if (
        parsed_art_url.scheme != "https"
        or (parsed_art_url.hostname or "").lower() not in {"github.com", "api.github.com"}
        or expected_repo not in parsed_art_url.path
        or ci_run_id not in artifact_url
        or artifact_id not in artifact_url
    ):
        raise ValueError(
            f"Downloadable artifact_url '{artifact_url}' must bind HTTPS GitHub repo '{expected_repo}', "
            f"run '{ci_run_id}', and artifact '{artifact_id}'."
        )

    ref_now = now or datetime.now(UTC)
    recorded_at = datetime.fromisoformat(str(prov["recorded_at"]).replace("Z", "+00:00"))
    if recorded_at.tzinfo is None:
        recorded_at = recorded_at.replace(tzinfo=UTC)
    if recorded_at > ref_now + timedelta(minutes=5):
        raise ValueError(f"Provenance timestamp '{recorded_at.isoformat()}' is in the future.")
    if (ref_now - recorded_at) > timedelta(days=max_age_days):
        raise ValueError(
            f"Provenance timestamp '{recorded_at.isoformat()}' is stale (> {max_age_days}d)."
        )

    methods: list[str] = ["trusted_ed25519_provenance"] if signature_preverified else []
    downloaded_zip: bytes | None = None
    api_details: dict[str, Any] = {}

    cfg = get_settings()
    sig = str(prov.get("signature") or "").strip()
    key_version = str(prov.get("key_version") or "").strip()
    if not signature_preverified and (sig or key_version):
        trusted = _resolve_trusted_keys(cfg, trusted_public_keys)
        if not key_version or key_version not in trusted:
            raise ValueError(
                f"Provenance key_version '{key_version}' is missing from independently provisioned trusted public keys."
            )
        core = {
            "repository": repo,
            "workflow": workflow,
            "job_name": job_name,
            "ci_run_id": ci_run_id,
            "artifact_id": artifact_id,
            "artifact_name": artifact_name,
            "artifact_url": artifact_url,
            "artifact_zip_sha256": prov_zip_sha,
            expected_member_sha256_field: prov_member_sha,
            "recorded_at": prov["recorded_at"],
        }
        for optional_key in (
            "event",
            "artifact_member_path",
            "metadata_sha256",
            "instance_type",
            "database_configuration",
            "evidence_kind",
        ):
            if optional_key in prov and prov[optional_key] is not None:
                core[optional_key] = prov[optional_key]
        digest = blake3_hash(jcs_canonicalize_bytes(core))
        if not verify_ed25519_signature(trusted[key_version], digest, sig):
            raise ValueError("Ed25519 provenance signature failed trusted public-key verification.")
        methods.append("trusted_ed25519_provenance")

    has_api_urls = any(
        prov.get(k)
        for k in ("github_api_run_url", "github_api_jobs_url", "github_api_artifacts_url")
    )
    if has_api_urls or http_client is not None:
        downloaded_zip, api_details = _verify_ci_run_and_download_zip(
            prov=prov,
            expected_repo=expected_repo,
            expected_workflow_paths=expected_workflow_paths,
            expected_workflow_names=expected_workflow_names,
            expected_job_name=expected_job_name,
            expected_artifact_name=expected_artifact_name,
            allowed_events=allowed_events,
            http_client=http_client,
        )
        if api_details["artifact_zip_sha256"] != prov_zip_sha:
            raise ValueError(
                f"Provenance artifact_zip_sha256 '{prov_zip_sha}' disagrees with authentic GitHub API digest "
                f"'{api_details['artifact_zip_sha256']}'."
            )
        methods.append("github_actions_api")

    if not methods:
        raise ValueError(
            "Unauthenticated provenance rejected: requires verified GitHub CI API run/artifact check or trusted Ed25519 attestation."
        )

    if zip_path is not None:
        local_zip_bytes = zip_path.read_bytes()
        if _sha256_bytes(local_zip_bytes) != prov_zip_sha:
            raise ValueError(
                "Supplied artifact ZIP SHA-256 does not match authenticated provenance digest."
            )
        if downloaded_zip is None:
            downloaded_zip = local_zip_bytes

    if downloaded_zip is not None and prov.get("artifact_member_path"):
        member_bytes = _safe_zip_read_member(downloaded_zip, str(prov["artifact_member_path"]))
        actual_member_sha = _sha256_bytes(member_bytes)
        if actual_member_sha != prov_member_sha:
            raise ValueError(
                f"Artifact member '{prov['artifact_member_path']}' SHA-256 mismatch "
                f"(actual={actual_member_sha} vs provenance={prov_member_sha})."
            )
        if expected_member_bytes is not None and member_bytes != expected_member_bytes:
            raise ValueError(
                "Local evidence file bytes differ from authentic downloaded CI artifact member."
            )
    elif expected_member_bytes is not None:
        if _sha256_bytes(expected_member_bytes) != prov_member_sha:
            raise ValueError(
                "Evidence file SHA-256 does not match authenticated provenance member digest."
            )

    info = {
        "repository": repo,
        "workflow": api_details.get("workflow_path", workflow),
        "job_name": job_name,
        "ci_run_id": ci_run_id,
        "artifact_id": artifact_id,
        "artifact_name": artifact_name,
        "artifact_url": artifact_url,
        "artifact_zip_sha256": prov_zip_sha,
        "verification_methods": methods,
    }
    return info, downloaded_zip


async def verify_vault_lifecycle(
    cfg: Settings,
    *,
    adapter: VaultHttpCredentialAuthorityAdapter | None = None,
) -> dict[str, Any]:
    """Authenticate, issue disposable provider-scoped credential, verify scope, revoke, verify revoked."""
    if (
        cfg.credential_authority_backend not in ("vault_http", "composite")
        or not cfg.credential_authority_url
    ):
        return _result(
            "hashicorp_vault_credential_authority",
            "BLOCKED_MISSING_INFRA",
            "CREDENTIAL_AUTHORITY_BACKEND=vault_http / CREDENTIAL_AUTHORITY_URL not configured.",
        )

    probe_tid = uuid4()
    probe_aid = uuid4()
    probe_jid = uuid4()
    probe_provider = os.environ.get("PROOFRAIL_VAULT_PROBE_PROVIDER", "proofrail_probe")
    probe_scope = os.environ.get("PROOFRAIL_VAULT_PROBE_SCOPE", "egress:infra-probe:read")
    issued_token: str | None = None

    try:
        vault = adapter or VaultHttpCredentialAuthorityAdapter(
            base_url=cfg.credential_authority_url,
            auth_token=cfg.credential_authority_token,
            ca_cert_path=cfg.credential_authority_ca_cert_path,
            verify_tls=cfg.credential_authority_verify_tls,
            enforce_https=True,
        )
        healthy = await vault.health_check()
        if not healthy:
            return _result(
                "hashicorp_vault_credential_authority",
                "FAILED",
                "Vault /v1/sys/health or /v1/auth/token/lookup-self check returned False.",
            )

        lease = await vault.issue_lease(
            tenant_id=probe_tid,
            action_id=probe_aid,
            provider_id=probe_provider,
            credential_scope=probe_scope,
            journal_id=probe_jid,
            ttl_seconds=60,
        )
        issued_token = lease.token
        if not issued_token or issued_token.startswith("pr-egress-"):
            return _result(
                "hashicorp_vault_credential_authority",
                "FAILED",
                "Vault issued missing or synthetic local credential token.",
            )
        if not await vault.is_lease_active(journal_id=probe_jid, lease_id=lease.lease_id):
            return _result(
                "hashicorp_vault_credential_authority",
                "FAILED",
                "Issued Vault lease reported inactive immediately after issuance.",
            )

        conf = await vault.revoke_lease(
            tenant_id=probe_tid,
            action_id=probe_aid,
            journal_id=probe_jid,
            lease_id=lease.lease_id,
            reason="PROOFRAIL P0-37 disposable verification cleanup",
        )
        if not conf.revocation_receipt:
            return _result(
                "hashicorp_vault_credential_authority",
                "FAILED",
                "Vault revocation returned empty revocation confirmation receipt.",
            )

        if await vault.is_lease_active(journal_id=probe_jid, lease_id=lease.lease_id):
            return _result(
                "hashicorp_vault_credential_authority",
                "FAILED",
                "Vault lease remained active after revocation request.",
            )

        return _result(
            "hashicorp_vault_credential_authority",
            "PASSED",
            f"Vault authenticated, issued scoped lease for provider={probe_provider}, revoked & confirmed inactive (secrets redacted).",
        )
    except Exception as exc:
        safe_msg = _redact_secrets(str(exc), cfg.credential_authority_token, issued_token)
        return _result(
            "hashicorp_vault_credential_authority",
            "FAILED",
            f"{type(exc).__name__}: {safe_msg}",
        )


def _build_external_signer(
    cfg: Settings,
    *,
    signer: ExternalHttpKmsEvidenceSigner | None = None,
) -> ExternalHttpKmsEvidenceSigner | None:
    if signer is not None:
        return signer
    if (
        not cfg.evidence_signer_url
        or not cfg.evidence_signer_token
        or not cfg.evidence_trusted_public_keys
    ):
        return None
    return ExternalHttpKmsEvidenceSigner(
        endpoint_url=str(cfg.evidence_signer_url),
        auth_token=str(cfg.evidence_signer_token),
        trusted_public_keys=cfg.evidence_trusted_public_keys,
        key_version=cfg.evidence_signer_key_version,
        revoked_key_versions=cfg.evidence_revoked_key_versions,
        ca_cert_path=cfg.evidence_signer_ca_cert_path,
        verify_tls=cfg.evidence_signer_verify_tls,
    )


def verify_external_signer_lifecycle(
    cfg: Settings,
    *,
    signer: ExternalHttpKmsEvidenceSigner | None = None,
) -> dict[str, Any]:
    """Verify public key, sign disposable digest, verify signature locally, confirm key identity."""
    try:
        active_signer = _build_external_signer(cfg, signer=signer)
    except Exception as exc:
        safe_msg = _redact_secrets(str(exc), cfg.evidence_signer_token)
        return _result("external_evidence_signer", "FAILED", f"{type(exc).__name__}: {safe_msg}")

    if active_signer is None:
        return _result(
            "external_evidence_signer",
            "BLOCKED_MISSING_INFRA",
            "EVIDENCE_SIGNER_URL / token / EVIDENCE_TRUSTED_PUBLIC_KEYS not configured.",
        )

    try:
        active_signer.verify_startup_health()
        test_digest = blake3_hash(f"proofrail-p037-signer-probe-{uuid4()}")
        signature = active_signer.sign_digest(test_digest)
        if not verify_ed25519_signature(active_signer.public_key_pem(), test_digest, signature):
            return _result(
                "external_evidence_signer",
                "FAILED",
                "Returned Ed25519 signature failed local verification against trusted public key.",
            )
        return _result(
            "external_evidence_signer",
            "PASSED",
            f"Signer kind={active_signer.signer_kind} key_version={active_signer.key_version} verified & signed disposable digest.",
            key_version=active_signer.key_version,
        )
    except Exception as exc:
        safe_msg = _redact_secrets(str(exc), cfg.evidence_signer_token)
        return _result("external_evidence_signer", "FAILED", f"{type(exc).__name__}: {safe_msg}")


def verify_stream_c_kms_s3_lifecycle(
    cfg: Settings,
    *,
    kms: HttpKmsKeyManager | None = None,
    s3_store: S3EphemeralStore | None = None,
) -> dict[str, Any]:
    """Wrap DEK, upload ciphertext, retrieve+unwrap+decrypt, verify plaintext, destroy key, confirm failure, cleanup S3."""
    if (kms is None or s3_store is None) and (
        not cfg.stream_c_kms_url or not cfg.stream_c_kms_token or not cfg.s3_ephemeral_bucket
    ):
        return _result(
            "stream_c_kms_and_ephemeral_s3",
            "BLOCKED_MISSING_INFRA",
            "STREAM_C_KMS_URL / token / S3_EPHEMERAL_BUCKET not configured.",
        )

    probe_id = str(uuid4())
    key_path = f"kms/proofrail/infra-probe/{probe_id}"
    obj_key = f"infra-probe/{probe_id}.enc"
    cleaned_s3 = False

    try:
        active_kms = kms or HttpKmsKeyManager(
            endpoint_url=str(cfg.stream_c_kms_url),
            auth_token=str(cfg.stream_c_kms_token),
            key_id=cfg.stream_c_kms_key_id or "proofrail-stream-c",
            ca_cert_path=cfg.stream_c_kms_ca_cert_path,
            verify_tls=cfg.stream_c_kms_verify_tls,
        )
        active_s3 = s3_store or S3EphemeralStore(
            bucket=str(cfg.s3_ephemeral_bucket),
            endpoint_url=cfg.s3_endpoint_url,
        )
        active_kms.health_check()
        active_s3.health_check()

        dek = secrets.token_bytes(32)
        iv = secrets.token_bytes(12)
        aad = f"infra-probe:{probe_id}".encode()
        original_payload = jcs_canonicalize_bytes({"probe_id": probe_id, "kind": "stream_c_check"})
        ciphertext = AESGCM(dek).encrypt(iv, original_payload, aad)

        wrapped_dek = active_kms.wrap_dek(key_path=key_path, plaintext_dek=dek, context=probe_id)
        active_s3.put_encrypted_object(
            key=obj_key,
            ciphertext=ciphertext,
            metadata={"wrapped-dek": wrapped_dek, "kms-key-path": key_path},
        )

        fetched_ct, fetched_meta = active_s3.get_encrypted_object(key=obj_key)
        unwrapped_dek = active_kms.unwrap_dek(
            key_path=key_path,
            wrapped_dek=str(fetched_meta.get("wrapped-dek") or wrapped_dek),
            context=probe_id,
        )
        recovered = AESGCM(unwrapped_dek).decrypt(iv, fetched_ct, aad)
        if recovered != original_payload:
            return _result(
                "stream_c_kms_and_ephemeral_s3",
                "FAILED",
                "Recovered Stream C plaintext mismatch.",
            )

        active_kms.destroy_key(key_path=key_path)
        unwrap_still_worked = False
        try:
            _ = active_kms.unwrap_dek(key_path=key_path, wrapped_dek=wrapped_dek, context=probe_id)
            unwrap_still_worked = True
        except (PayloadShreddedError, EphemeralStorageUnavailableError):
            unwrap_still_worked = False

        if unwrap_still_worked:
            return _result(
                "stream_c_kms_and_ephemeral_s3",
                "FAILED",
                "KMS unwrap_dek still succeeded after destroy_key; key destruction unverified.",
            )

        active_s3.delete_object(key=obj_key)
        cleaned_s3 = True
        return _result(
            "stream_c_kms_and_ephemeral_s3",
            "PASSED",
            "Verified KMS DEK wrap, S3 ciphertext roundtrip, decryption match, key destruction rejection, and safe S3 probe cleanup.",
        )
    except Exception as exc:
        if not cleaned_s3 and s3_store is not None:
            try:
                s3_store.delete_object(key=obj_key)
            except Exception:
                pass
        safe_msg = _redact_secrets(str(exc), cfg.stream_c_kms_token)
        return _result(
            "stream_c_kms_and_ephemeral_s3",
            "FAILED",
            f"{type(exc).__name__}: {safe_msg}",
        )


def verify_s3_object_lock_compliance(
    cfg: Settings,
    *,
    s3_client: Any = None,
    signer: ExternalHttpKmsEvidenceSigner | None = None,
) -> dict[str, Any]:
    """Verify bucket versioning & Object Lock COMPLIANCE with mandatory cryptographic signature verification (never deletes)."""
    if s3_client is None and not cfg.s3_worm_bucket:
        return _result(
            "s3_object_lock_compliance",
            "BLOCKED_MISSING_INFRA",
            "S3_WORM_BUCKET not configured.",
        )

    try:
        active_signer = _build_external_signer(cfg, signer=signer)
    except Exception as exc:
        safe_msg = _redact_secrets(str(exc), cfg.evidence_signer_token)
        return _result(
            "s3_object_lock_compliance",
            "FAILED",
            f"External signer configuration invalid for S3 Object Lock verification: {safe_msg}",
        )

    if active_signer is None:
        return _result(
            "s3_object_lock_compliance",
            "BLOCKED_MISSING_INFRA",
            "External evidence signer unavailable; refusing unsigned S3 Object Lock probe.",
        )

    bucket = cfg.s3_worm_bucket or "proofrail-worm-probe"
    client = s3_client or boto3.client(
        "s3",
        endpoint_url=cfg.s3_endpoint_url,
        verify=cfg.s3_worm_ca_cert_path or cfg.s3_worm_verify_tls,
    )
    try:
        active_signer.verify_startup_health()
        versioning = client.get_bucket_versioning(Bucket=bucket)
        if versioning.get("Status") != "Enabled":
            return _result(
                "s3_object_lock_compliance",
                "FAILED",
                f"Bucket '{bucket}' versioning Status is {versioning.get('Status')!r} (expected 'Enabled').",
            )

        archive = S3WormArchive(
            bucket=bucket,
            retention_days=cfg.s3_worm_retention_days,
            endpoint_url=cfg.s3_endpoint_url,
            verify_tls=cfg.s3_worm_ca_cert_path or cfg.s3_worm_verify_tls,
            s3_client=client,
        )
        archive.verify_compliance_ready()

        probe_id = str(uuid4())
        digest = blake3_hash(f"worm-probe:{probe_id}")
        sig = active_signer.sign_digest(digest)
        if not sig.startswith("ed25519:") or not verify_ed25519_signature(
            active_signer.public_key_pem(), digest, sig
        ):
            return _result(
                "s3_object_lock_compliance",
                "FAILED",
                "External signer failed Ed25519 signature verification before S3 upload.",
            )

        manifest_bytes = jcs_canonicalize_bytes(
            {
                "schema_version": "proofrail.worm.infra-probe/v1",
                "probe_id": probe_id,
                "digest": digest,
                "signature": sig,
                "signer_key_version": active_signer.key_version,
                "signer_kind": active_signer.signer_kind,
                "created_at": datetime.now(UTC).isoformat(),
            }
        )
        key = f"infra-probes/{datetime.now(UTC):%Y/%m/%d}/worm-probe-{probe_id}.json"
        uri = archive.write_manifest(key=key, payload=manifest_bytes)

        obj = client.get_object(Bucket=bucket, Key=key)
        stored_bytes = obj["Body"].read()
        if stored_bytes != manifest_bytes:
            return _result(
                "s3_object_lock_compliance",
                "FAILED",
                f"Stored S3 manifest content mismatch for {uri}.",
            )

        stored_doc = json.loads(stored_bytes.decode("utf-8"))
        stored_digest = str(stored_doc.get("digest") or "")
        stored_sig = str(stored_doc.get("signature") or "")
        if not stored_sig.startswith("ed25519:") or not verify_ed25519_signature(
            active_signer.public_key_pem(), stored_digest, stored_sig
        ):
            return _result(
                "s3_object_lock_compliance",
                "FAILED",
                f"Stored S3 manifest signature failed verification against trusted public key '{active_signer.key_version}'.",
            )

        ret = client.get_object_retention(Bucket=bucket, Key=key).get("Retention") or {}
        if ret.get("Mode") != "COMPLIANCE":
            return _result(
                "s3_object_lock_compliance",
                "FAILED",
                f"Stored S3 object retention Mode={ret.get('Mode')!r} != 'COMPLIANCE'.",
            )
        retain_until = ret.get("RetainUntilDate")
        if retain_until is None or retain_until <= datetime.now(UTC):
            return _result(
                "s3_object_lock_compliance",
                "FAILED",
                f"Stored S3 RetainUntilDate invalid or expired: {retain_until!r}.",
            )
        return _result(
            "s3_object_lock_compliance",
            "PASSED",
            f"Verified versioning Enabled, Ed25519 signature against trusted key '{active_signer.key_version}', and Compliance retention on {uri} (never deleted).",
            manifest_uri=uri,
            signature_verified=True,
            key_version=active_signer.key_version,
        )
    except Exception as exc:
        safe_msg = _redact_secrets(str(exc), cfg.evidence_signer_token)
        return _result("s3_object_lock_compliance", "FAILED", f"{type(exc).__name__}: {safe_msg}")


def verify_tls_otlp_collector(
    cfg: Settings,
    *,
    verify_collector_url: str | None = None,
    exporter_factory: Any = None,
    http_client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Export an actual test span over verified TLS OTLP and confirm collector ingestion/retrieval."""
    endpoint = (cfg.otel_exporter_otlp_endpoint or "").strip()
    if not endpoint:
        return _result(
            "tls_otlp_collector",
            "BLOCKED_MISSING_INFRA",
            "HTTPS OTEL_EXPORTER_OTLP_ENDPOINT not configured.",
        )
    if not endpoint.startswith("https://") or not cfg.otel_exporter_verify_tls:
        return _result(
            "tls_otlp_collector",
            "FAILED",
            f"OTLP endpoint requires HTTPS and verify_tls=True (got '{endpoint}').",
        )

    collector_verify = (
        verify_collector_url
        or os.environ.get("OTEL_COLLECTOR_VERIFY_URL")
        or os.environ.get("JAEGER_QUERY_URL")
    )
    if not collector_verify:
        return _result(
            "tls_otlp_collector",
            "FAILED",
            "Collector verification URL (OTEL_COLLECTOR_VERIFY_URL or JAEGER_QUERY_URL) missing; TLS connect alone is insufficient.",
        )

    try:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import SimpleSpanProcessor

        if exporter_factory is not None:
            exporter = exporter_factory()
        else:
            import grpc  # type: ignore[import-untyped]
            from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter

            root_certs = (
                Path(cfg.otel_exporter_ca_cert_path).read_bytes()
                if cfg.otel_exporter_ca_cert_path
                else None
            )
            exporter = OTLPSpanExporter(
                endpoint=endpoint,
                credentials=grpc.ssl_channel_credentials(root_certificates=root_certs),
                insecure=False,
            )

        probe_id = str(uuid4())
        svc_name = cfg.otel_service_name or "proofrail-infra-probe"
        provider = TracerProvider(resource=Resource.create({"service.name": svc_name}))
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        tracer = provider.get_tracer("proofrail.infra.probe")

        with tracer.start_as_current_span("proofrail.external_infra.probe") as span:
            span.set_attribute("proofrail.probe_id", probe_id)
            trace_id_hex = format(span.get_span_context().trace_id, "032x")

        flushed = provider.force_flush(timeout_millis=5000)
        provider.shutdown()
        if not flushed:
            return _result(
                "tls_otlp_collector",
                "FAILED",
                "OTLP TracerProvider.force_flush() returned False.",
            )

        verify_tls: bool | str = cfg.otel_exporter_ca_cert_path or True
        if http_client is not None:
            resp = http_client.get(
                collector_verify,
                params={"trace_id": trace_id_hex, "probe_id": probe_id, "service": svc_name},
            )
        else:
            with httpx.Client(verify=verify_tls, timeout=5.0) as c:
                resp = c.get(
                    collector_verify,
                    params={"trace_id": trace_id_hex, "probe_id": probe_id, "service": svc_name},
                )
        resp.raise_for_status()
        body_text = resp.text
        if trace_id_hex not in body_text and probe_id not in body_text:
            return _result(
                "tls_otlp_collector",
                "FAILED",
                f"Collector verification response from '{collector_verify}' did not confirm exported trace_id/probe_id.",
            )
        return _result(
            "tls_otlp_collector",
            "PASSED",
            f"Exported TLS OTLP span and confirmed collector trace retrieval for trace_id={trace_id_hex}.",
            trace_id=trace_id_hex,
        )
    except Exception as exc:
        return _result("tls_otlp_collector", "FAILED", f"{type(exc).__name__}: {exc}")


def _validate_cni_verdict_schema(cni_verdict: Any, declared_kind: str) -> dict[str, Any]:
    """Validate CNI JSON payload against actual scripts/cni_evidence_verifier.py schema (never accepts standalone verified=true)."""
    if not isinstance(cni_verdict, dict):
        raise ValueError("CNI verification verdict JSON must be an object.")
    cni_field = str(cni_verdict.get("cni") or "").strip().lower()
    if cni_field != declared_kind:
        raise ValueError(
            f"CNI JSON field 'cni'={cni_field!r} does not match declared CNI kind '{declared_kind}'."
        )

    if cni_field == "cilium":
        for key in (
            "policy_denied_delta",
            "worker_policy_denied_delta",
            "proxy_policy_denied_delta",
            "worker_verdicts",
            "proxy_verdicts",
        ):
            if not _is_strict_pos_int(cni_verdict.get(key)):
                raise ValueError(
                    f"Cilium CNI JSON missing positive integer field '{key}' (got {cni_verdict.get(key)!r})."
                )
        return {
            "cni": "cilium",
            "policy_denied_delta": cni_verdict["policy_denied_delta"],
            "worker_policy_denied_delta": cni_verdict["worker_policy_denied_delta"],
            "proxy_policy_denied_delta": cni_verdict["proxy_policy_denied_delta"],
            "worker_verdicts": cni_verdict["worker_verdicts"],
            "proxy_verdicts": cni_verdict["proxy_verdicts"],
        }

    if cni_field in ("calico", "kube-router"):
        for key in (
            "worker_v4_drop_delta",
            "worker_v6_drop_delta",
            "proxy_v4_drop_delta",
            "proxy_v6_drop_delta",
            "worker_v4_flow_hits",
            "worker_v6_flow_hits",
            "proxy_v4_flow_hits",
            "proxy_v6_flow_hits",
        ):
            if not _is_strict_pos_int(cni_verdict.get(key)):
                raise ValueError(
                    f"{cni_field} CNI JSON missing positive integer '{key}' (got {cni_verdict.get(key)!r})."
                )
        return dict(cni_verdict)

    if cni_field in ("antrea", "ovn-kubernetes"):
        for key in (
            "worker_v4_flow_drop_delta",
            "worker_v6_flow_drop_delta",
            "worker_acl_verdicts",
            "proxy_v4_flow_drop_delta",
            "proxy_v6_flow_drop_delta",
            "proxy_acl_verdicts",
        ):
            if not _is_strict_nonneg_int(cni_verdict.get(key)):
                raise ValueError(f"{cni_field} CNI JSON missing non-negative integer '{key}'.")
        if (
            cni_verdict["worker_v4_flow_drop_delta"] + cni_verdict["worker_acl_verdicts"] <= 0
            or cni_verdict["worker_v6_flow_drop_delta"] + cni_verdict["worker_acl_verdicts"] <= 0
            or cni_verdict["proxy_v4_flow_drop_delta"] + cni_verdict["proxy_acl_verdicts"] <= 0
            or cni_verdict["proxy_v6_flow_drop_delta"] + cni_verdict["proxy_acl_verdicts"] <= 0
        ):
            raise ValueError(f"{cni_field} CNI JSON lacks dual-stack drop deltas or ACL verdicts.")
        return dict(cni_verdict)

    if cni_field == "weave":
        for key in ("worker_verdicts", "proxy_verdicts"):
            if not _is_strict_pos_int(cni_verdict.get(key)):
                raise ValueError(f"Weave CNI JSON missing positive integer '{key}'.")
        return dict(cni_verdict)

    raise ValueError(f"Unsupported CNI kind in verdict JSON: '{cni_field}'.")


def _validate_isolation_bytes(
    check_id: str,
    raw_bytes: bytes,
    *,
    source_label: str,
    required_patterns: list[tuple[str, str]],
) -> dict[str, Any]:
    if len(raw_bytes) == 0:
        return _result(
            check_id,
            "FAILED",
            f"Evidence artifact '{source_label}' is empty (0 bytes).",
            artifact_sha256=_sha256_bytes(raw_bytes),
            artifact_bytes=0,
        )

    text = raw_bytes.decode("utf-8", errors="replace")
    if not text.strip():
        return _result(
            check_id,
            "FAILED",
            f"Evidence artifact '{source_label}' contains only whitespace.",
            artifact_sha256=_sha256_bytes(raw_bytes),
            artifact_bytes=len(raw_bytes),
        )

    sha256_hex = _sha256_bytes(raw_bytes)
    fail_hit = _FAILURE_LOG_PATTERN.search(text)
    if fail_hit is not None:
        return _result(
            check_id,
            "FAILED",
            f"Evidence artifact '{source_label}' contains failure/error marker: '{fail_hit.group(0)}'.",
            artifact_sha256=sha256_hex,
            artifact_bytes=len(raw_bytes),
        )

    missing_markers: list[str] = []
    for label, pattern in required_patterns:
        if re.search(pattern, text, re.MULTILINE) is None:
            missing_markers.append(label)

    if missing_markers:
        return _result(
            check_id,
            "FAILED",
            f"Evidence artifact '{source_label}' incomplete; missing required checks: {missing_markers}.",
            artifact_sha256=sha256_hex,
            artifact_bytes=len(raw_bytes),
        )

    return _result(
        check_id,
        "PASSED",
        f"Authenticated & validated dual-stack artifact '{source_label}' ({len(required_patterns)} checks verified).",
        artifact_sha256=sha256_hex,
        artifact_bytes=len(raw_bytes),
        verification_details={
            "validated_checks": [label for label, _ in required_patterns],
            "line_count": len(text.splitlines()),
        },
    )


def _evaluate_ci_isolated_evidence(
    *,
    check_id: str,
    log_env: str,
    prov_env: str,
    log_path: Path | None,
    provenance_path: Path | None,
    expected_job_name: str,
    expected_artifact_name: str,
    default_member_path: str,
    required_patterns: list[tuple[str, str]],
    runtime_ready: bool,
    missing_runtime_msg: str,
    expected_repository: str | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    http_client: httpx.Client | None = None,
    zip_path: Path | None = None,
    post_validator: Any = None,
) -> dict[str, Any]:
    raw_log_env = os.environ.get(log_env, "").strip()
    raw_prov_env = os.environ.get(prov_env, "").strip()
    target_log = log_path or (Path(raw_log_env) if raw_log_env else None)
    target_prov = provenance_path or (Path(raw_prov_env) if raw_prov_env else None)

    # No evidence inputs at all
    if target_log is None and target_prov is None:
        return _result(
            check_id,
            "BLOCKED_MISSING_INFRA" if not runtime_ready else "FAILED",
            missing_runtime_msg
            if not runtime_ready
            else f"Runtime ready locally but authenticated provenance ({prov_env}) was not supplied.",
        )

    # Unauthenticated raw log without provenance JSON MUST ALWAYS FAIL (P0-41)
    if target_prov is None:
        return _result(
            check_id,
            "FAILED",
            f"Unauthenticated evidence rejected: '{target_log}' lacks CI artifact provenance ({prov_env}) or Ed25519 attestation.",
        )

    if not target_prov.exists() or not target_prov.is_file() or target_prov.stat().st_size == 0:
        return _result(
            check_id,
            "FAILED",
            f"Provenance manifest '{target_prov}' is missing or empty.",
        )

    local_bytes: bytes | None = None
    if target_log is not None:
        if not target_log.exists() or not target_log.is_file():
            return _result(
                check_id,
                "FAILED",
                f"Specified evidence log '{target_log}' does not exist.",
            )
        local_bytes = target_log.read_bytes()

    try:
        prov = json.loads(target_prov.read_text(encoding="utf-8"))
        if not isinstance(prov, dict):
            raise ValueError("Provenance manifest must be a JSON object.")
        if not prov.get("artifact_member_path"):
            prov["artifact_member_path"] = default_member_path
        expected_repo = _resolve_expected_repo(expected_repository)
        prov_info, downloaded_zip = _verify_authenticated_provenance_bundle(
            prov=prov,
            expected_repo=expected_repo,
            expected_workflow_paths=(CI_WORKFLOW_PATH,),
            expected_workflow_names=(CI_WORKFLOW_NAME,),
            expected_job_name=expected_job_name,
            expected_artifact_name=expected_artifact_name,
            expected_member_sha256_field="member_sha256",
            expected_member_bytes=local_bytes,
            allowed_events=("push", "pull_request", "workflow_dispatch"),
            trusted_public_keys=trusted_public_keys,
            http_client=http_client,
            zip_path=zip_path,
        )
    except Exception as exc:
        return _result(check_id, "FAILED", f"CI evidence provenance authentication failed: {exc}")

    # Extract authentic bytes from downloaded/verified ZIP if present; else validated local_bytes matching member_sha256
    if downloaded_zip is not None:
        evidence_bytes = _safe_zip_read_member(downloaded_zip, str(prov["artifact_member_path"]))
        source_label = f"{prov_info['artifact_name']}:{prov['artifact_member_path']}"
    elif local_bytes is not None:
        evidence_bytes = local_bytes
        source_label = target_log.name  # type: ignore[union-attr]
    else:
        return _result(
            check_id,
            "FAILED",
            "Neither downloadable CI artifact ZIP nor local evidence file matching member_sha256 was available.",
        )

    res = _validate_isolation_bytes(
        check_id,
        evidence_bytes,
        source_label=source_label,
        required_patterns=required_patterns,
    )
    if res["status"] != "PASSED":
        res["provenance"] = prov_info
        return res

    if post_validator is not None:
        try:
            extra_details = post_validator(evidence_bytes.decode("utf-8", errors="replace"))
            if extra_details:
                res["verification_details"].update(extra_details)
        except Exception as exc:
            return _result(
                check_id,
                "FAILED",
                str(exc),
                artifact_sha256=res["artifact_sha256"],
                artifact_bytes=res["artifact_bytes"],
                provenance=prov_info,
            )

    res["provenance"] = prov_info
    if target_log is not None:
        res["artifact_path"] = str(target_log)
    return res


def verify_linux_netns_evidence(
    log_path: Path | None = None,
    provenance_path: Path | None = None,
    *,
    expected_repository: str | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    http_client: httpx.Client | None = None,
    zip_path: Path | None = None,
    is_linux: bool | None = None,
    has_ip: bool | None = None,
) -> dict[str, Any]:
    """Validate cryptographically authenticated or CI-verified Linux network namespace output."""
    linux_flag = platform.system().lower() == "linux" if is_linux is None else is_linux
    ip_tools = (
        bool(shutil.which("ip") and shutil.which("iptables") and shutil.which("ip6tables"))
        if has_ip is None
        else has_ip
    )
    patterns = [
        ("mode=netns banner", r"Linux Egress Isolation Verification \(mode=netns\)"),
        ("Linux kernel header", r"^Kernel:\s+Linux\b"),
        (
            "IPv4 & IPv6 positive proxy control",
            r"PASS: Worker -> Proxy connectivity succeeded on BOTH IPv4 and IPv6 port 8443\.",
        ),
        ("IPv4 worker firewall denial", r"PASS: IPv4 worker -> .*blocked by firewall"),
        ("IPv6 worker firewall denial", r"PASS: IPv6 worker -> .*blocked by firewall"),
        (
            "IPv4 iptables non-zero DROP count",
            r"PASS: iptables IPv4 OUTPUT policy dropped [1-9]\d* packet\(s\)\.",
        ),
        (
            "IPv6 ip6tables non-zero DROP count",
            r"PASS: ip6tables IPv6 OUTPUT policy dropped [1-9]\d* packet\(s\)\.",
        ),
        ("IPv4 proxy TLS handshake", r"PASS: Proxy completed verified IPv4 TLS handshake"),
        ("IPv6 proxy TLS handshake", r"PASS: Proxy completed verified IPv6 TLS handshake"),
        ("IPv4 live quarantine existing block", r"PASS: Existing IPv4 open TLS connection blocked"),
        ("IPv6 live quarantine existing block", r"PASS: Existing IPv6 open TLS connection blocked"),
        ("IPv4 live quarantine new block", r"PASS: New IPv4 quarantined connection blocked"),
        ("IPv6 live quarantine new block", r"PASS: New IPv6 quarantined connection blocked"),
        ("Final pass summary", r"ALL LINUX KERNEL IPv4 \+ IPv6 ISOLATION CHECKS PASSED"),
    ]

    def _extract_counts(text: str) -> dict[str, Any]:
        m4 = re.search(r"PASS: iptables IPv4 OUTPUT policy dropped (\d+) packet\(s\)\.", text)
        m6 = re.search(r"PASS: ip6tables IPv6 OUTPUT policy dropped (\d+) packet\(s\)\.", text)
        assert m4 and m6
        return {
            "iptables_v4_dropped_packets": int(m4.group(1)),
            "ip6tables_v6_dropped_packets": int(m6.group(1)),
        }

    return _evaluate_ci_isolated_evidence(
        check_id="linux_network_namespaces",
        log_env="PROOFRAIL_NETNS_VERIFIED_LOG",
        prov_env="PROOFRAIL_NETNS_PROVENANCE",
        log_path=log_path,
        provenance_path=provenance_path,
        expected_job_name="linux-netns-and-docker-isolation",
        expected_artifact_name="linux-netns-docker-isolation-evidence",
        default_member_path="netns/netns-verification.log",
        required_patterns=patterns,
        runtime_ready=linux_flag and ip_tools,
        missing_runtime_msg="Host lacks Linux iproute2/iptables/ip6tables runtime.",
        expected_repository=expected_repository,
        trusted_public_keys=trusted_public_keys,
        http_client=http_client,
        zip_path=zip_path,
        post_validator=_extract_counts,
    )


def verify_docker_isolation_evidence(
    log_path: Path | None = None,
    provenance_path: Path | None = None,
    *,
    expected_repository: str | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    http_client: httpx.Client | None = None,
    zip_path: Path | None = None,
    has_docker: bool | None = None,
) -> dict[str, Any]:
    """Validate cryptographically authenticated or CI-verified Docker internal bridge isolation log."""
    docker_present = bool(shutil.which("docker")) if has_docker is None else has_docker
    patterns = [
        ("mode=docker banner", r"Linux Egress Isolation Verification \(mode=docker\)"),
        ("IPv4 internal bridge drop", r"PASS: Worker isolated on internal bridge for IPv4"),
        ("IPv6 internal bridge drop", r"PASS: Worker isolated on internal bridge for IPv6"),
        (
            "Worker to proxy control check",
            r"PASS: Worker reaches proofrail-egress-proxy:8443 cleanly\.",
        ),
    ]
    return _evaluate_ci_isolated_evidence(
        check_id="docker_isolation",
        log_env="PROOFRAIL_DOCKER_VERIFIED_LOG",
        prov_env="PROOFRAIL_DOCKER_PROVENANCE",
        log_path=log_path,
        provenance_path=provenance_path,
        expected_job_name="linux-netns-and-docker-isolation",
        expected_artifact_name="linux-netns-docker-isolation-evidence",
        default_member_path="docker/docker-verification.log",
        required_patterns=patterns,
        runtime_ready=docker_present,
        missing_runtime_msg="Docker engine / CLI not installed.",
        expected_repository=expected_repository,
        trusted_public_keys=trusted_public_keys,
        http_client=http_client,
        zip_path=zip_path,
    )


def verify_kubernetes_cni_evidence(
    log_path: Path | None = None,
    provenance_path: Path | None = None,
    *,
    expected_repository: str | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    http_client: httpx.Client | None = None,
    zip_path: Path | None = None,
    is_linux: bool | None = None,
    has_k8s: bool | None = None,
) -> dict[str, Any]:
    """Validate authenticated Kubernetes dual-stack CNI log & strict CNI evidence schema."""
    linux_flag = platform.system().lower() == "linux" if is_linux is None else is_linux
    k8s_present = (
        bool(shutil.which("kubectl") and shutil.which("kind")) if has_k8s is None else has_k8s
    )
    patterns = [
        ("mode=k8s banner", r"Linux Egress Isolation Verification \(mode=k8s\)"),
        (
            "Node-level CNI identification",
            r"PASS: Verified node-level CNI plugin:\s+kind=(cilium|calico|antrea|ovn-kubernetes|kube-router|weave)",
        ),
        ("Positive Control 1 (unrestricted)", r"PASS \(Positive Control 1\):"),
        (
            "Positive Control 2 (worker->proxy)",
            r"PASS \(Positive Control 2\): Worker -> Proxy TCP/8443 reachable",
        ),
        (
            "Positive Control 3 (proxy->external)",
            r"PASS \(Positive Control 3\): Authorized proxy reached external",
        ),
        ("Worker IPv4 denial", r"PASS: NetworkPolicy denied worker -> Controlled Pod IPv4:8443"),
        ("Worker IPv6 denial", r"PASS: NetworkPolicy denied worker -> Controlled Pod IPv6:8443"),
        ("Proxy IPv4 denial", r"PASS: NetworkPolicy denied proxy -> .*IPv4"),
        ("Proxy IPv6 denial", r"PASS: NetworkPolicy denied proxy -> .*IPv6"),
        ("Attributable CNI verifier JSON", r"Attributable CNI verification result:\s+\{.+\}"),
        (
            "Final K8s pass banner",
            r"ALL KUBERNETES DUAL-STACK CNI & ATTRIBUTABLE POLICY CHECKS PASSED",
        ),
    ]

    def _validate_k8s_payload(text: str) -> dict[str, Any]:
        m_kind = re.search(
            r"PASS: Verified node-level CNI plugin:\s+kind=(cilium|calico|antrea|ovn-kubernetes|kube-router|weave)\b",
            text,
        )
        assert m_kind is not None
        declared_kind = m_kind.group(1).lower()
        m_json = re.search(r"Attributable CNI verification result:\s*(\{[^\r\n]+\})", text)
        if m_json is None:
            raise ValueError(
                "Missing structured JSON output after 'Attributable CNI verification result:'."
            )
        cni_verdict = json.loads(m_json.group(1))
        validated_schema = _validate_cni_verdict_schema(cni_verdict, declared_kind)
        return {"cni_kind": declared_kind, "cni_policy_verdict": validated_schema}

    return _evaluate_ci_isolated_evidence(
        check_id="kubernetes_dual_stack_cilium",
        log_env="PROOFRAIL_K8S_VERIFIED_LOG",
        prov_env="PROOFRAIL_K8S_PROVENANCE",
        log_path=log_path,
        provenance_path=provenance_path,
        expected_job_name="k8s-dual-stack-cilium-isolation",
        expected_artifact_name="k8s-dual-stack-cilium-evidence",
        default_member_path="k8s/k8s-cni-verification.log",
        required_patterns=patterns,
        runtime_ready=linux_flag and k8s_present,
        missing_runtime_msg="Kubernetes / Kind not available on this host.",
        expected_repository=expected_repository,
        trusted_public_keys=trusted_public_keys,
        http_client=http_client,
        zip_path=zip_path,
        post_validator=_validate_k8s_payload,
    )


def verify_aws_benchmarks(
    csv_path: Path | None = None,
    metadata_path: Path | None = None,
    provenance_path: Path | None = None,
    signature_path: Path | None = None,
    aws_evidence_path: Path | None = None,
    *,
    expected_repository: str | None = None,
    trusted_public_keys: dict[str, str] | None = None,
    http_client: httpx.Client | None = None,
    zip_path: Path | None = None,
    ec2_client: Any = None,
    rds_client: Any = None,
    sts_client: Any = None,
    elbv2_client: Any = None,
    ssm_client: Any = None,
    dns_resolver: Any = None,
    max_age_days: int = 30,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate AWS cloud benchmark CSV, EC2/Aurora target evidence, and signed detached provenance."""
    raw_prov_env = os.environ.get("PROOFRAIL_AWS_PROVENANCE_PATH", "").strip()
    if provenance_path is not None:
        target_prov = provenance_path
    elif csv_path is not None or metadata_path is not None:
        base_dir = (csv_path or metadata_path).parent  # type: ignore[union-attr]
        detached = base_dir / "aws_c6i_detached_provenance.json"
        target_prov = detached if detached.exists() else base_dir / "aws_c6i_provenance.json"
    elif raw_prov_env:
        target_prov = Path(raw_prov_env)
    else:
        detached_default = Path("benchmarks/results/aws_c6i_detached_provenance.json")
        legacy_default = Path("benchmarks/results/aws_c6i_provenance.json")
        target_prov = detached_default if detached_default.exists() else legacy_default

    base_lookup = target_prov.parent if provenance_path is not None else Path("benchmarks/results")
    target_csv = csv_path or (base_lookup / "aws_c6i_run_stats.csv")
    target_meta = metadata_path or (base_lookup / "aws_c6i_metadata.json")
    target_aws_ev = aws_evidence_path or (base_lookup / "aws_resource_verification.json")
    target_sig = signature_path or target_prov.with_suffix(".sig")

    if (
        not target_prov.exists()
        and not target_csv.exists()
        and not target_meta.exists()
        and not target_aws_ev.exists()
        and zip_path is None
    ):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "BLOCKED_MISSING_INFRA",
            "AWS EC2 & Aurora benchmark artifacts and detached provenance not present.",
        )

    if not target_prov.exists() or not target_prov.is_file() or target_prov.stat().st_size == 0:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Detached AWS benchmark provenance manifest '{target_prov}' is missing or empty.",
        )

    ref_now = now or datetime.now(UTC)
    try:
        prov = json.loads(target_prov.read_text(encoding="utf-8"))
        if not isinstance(prov, dict):
            raise ValueError("Detached provenance manifest must be a JSON object.")
    except Exception as exc:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Invalid detached AWS benchmark provenance JSON: {exc}",
        )

    # Require non-circular signed detached provenance schema (P0-43 #3)
    if prov.get("schema_version") != "proofrail.aws_benchmark_detached_provenance/v1":
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Rejected non-detached/legacy provenance schema_version={prov.get('schema_version')!r}.",
        )
    if prov.get("provenance_artifact_name") != "aws-c6i-benchmark-provenance":
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            "Detached provenance must specify provenance_artifact_name='aws-c6i-benchmark-provenance'.",
        )

    for req_p in (
        "artifact_id",
        "artifact_zip_sha256",
        "artifact_member_path",
        "artifact_metadata_path",
        "artifact_aws_evidence_path",
        "csv_sha256",
        "metadata_sha256",
        "aws_evidence_sha256",
        "ec2_instance_id",
        "rds_cluster_id",
        "target_host",
        "target_os",
        "target_os_status",
        "runner_os",
        "execution_started_at",
        "execution_finished_at",
    ):
        if not str(prov.get(req_p) or "").strip():
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"Detached provenance missing required field '{req_p}'.",
            )

    sig_override: str | None = None
    if signature_path is not None:
        if not signature_path.exists() or not signature_path.is_file():
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"Detached provenance signature file '{signature_path}' not found.",
            )
        sig_override = signature_path.read_text(encoding="utf-8").strip()
        if not sig_override or (prov.get("signature") and sig_override != prov["signature"]):
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                "Detached .sig file disagrees with provenance signature.",
            )
    elif target_sig.exists() and target_sig.is_file():
        sig_override = target_sig.read_text(encoding="utf-8").strip()
        if prov.get("signature") and sig_override != prov["signature"]:
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                "Sibling detached .sig file disagrees with provenance signature.",
            )

    cfg = get_settings()
    trusted = _resolve_trusted_keys(cfg, trusted_public_keys)
    try:
        verify_detached_provenance_signature(
            prov, trusted_public_keys=trusted, signature_override=sig_override
        )
    except Exception as exc:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Detached AWS benchmark provenance signature invalid: {exc}",
        )

    expected_repo = _resolve_expected_repo(expected_repository)
    local_csv_bytes = target_csv.read_bytes() if target_csv.exists() else None
    try:
        prov_info, downloaded_zip = _verify_authenticated_provenance_bundle(
            prov=prov,
            expected_repo=expected_repo,
            expected_workflow_paths=(AWS_WORKFLOW_PATH,),
            expected_workflow_names=(AWS_WORKFLOW_NAME,),
            expected_job_name="aws-c6i-aurora-benchmarks",
            expected_artifact_name="aws-c6i-benchmark-results",
            expected_member_sha256_field="csv_sha256",
            expected_member_bytes=local_csv_bytes,
            allowed_events=("workflow_dispatch", "schedule", "release"),
            trusted_public_keys=trusted,
            http_client=http_client,
            zip_path=zip_path,
            signature_preverified=True,
            max_age_days=max_age_days,
            now=ref_now,
        )
    except Exception as exc:
        return _result(
            "aws_c6i_aurora_benchmarks", "FAILED", f"AWS benchmark provenance invalid: {exc}"
        )

    # Extract CSV, metadata, and AWS API resource evidence from authenticated ZIP (strictly enforcing exact member names & rejecting missing/duplicate/renamed/unexpected/circular entries)
    if downloaded_zip is not None:
        try:
            actual_member_map = resolve_actual_zip_member_map(downloaded_zip)
            dl_csv_member = str(prov.get("artifact_member_path") or "").strip()
            dl_meta_member = str(prov.get("artifact_metadata_path") or "").strip()
            dl_aws_member = str(prov.get("artifact_aws_evidence_path") or "").strip()
            if (
                dl_csv_member != actual_member_map["csv"]
                or dl_meta_member != actual_member_map["metadata"]
                or dl_aws_member != actual_member_map["aws_evidence"]
            ):
                return _result(
                    "aws_c6i_aurora_benchmarks",
                    "FAILED",
                    (
                        "Provenance artifact member paths do not match actual ZIP archive members: "
                        f"expected={actual_member_map!r}, "
                        f"got=({dl_csv_member!r}, {dl_meta_member!r}, {dl_aws_member!r})."
                    ),
                )
            csv_bytes = _safe_zip_read_member(
                downloaded_zip, actual_member_map["csv"], exact_only=True
            )
            meta_bytes = _safe_zip_read_member(
                downloaded_zip, actual_member_map["metadata"], exact_only=True
            )
            aws_ev_bytes = _safe_zip_read_member(
                downloaded_zip, actual_member_map["aws_evidence"], exact_only=True
            )
        except Exception as exc:
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"Failed extracting authenticated AWS benchmark artifact contents: {exc}",
            )
        if local_csv_bytes is not None and local_csv_bytes != csv_bytes:
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                "Local aws_c6i_run_stats.csv differs from authenticated downloaded CI artifact.",
            )
        if target_meta.exists() and target_meta.read_bytes() != meta_bytes:
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                "Local aws_c6i_metadata.json differs from authenticated downloaded CI artifact.",
            )
        if target_aws_ev.exists() and target_aws_ev.read_bytes() != aws_ev_bytes:
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                "Local aws_resource_verification.json differs from authenticated downloaded CI artifact.",
            )
    else:
        for label, path in (
            ("CSV", target_csv),
            ("metadata", target_meta),
            ("AWS resource evidence", target_aws_ev),
        ):
            if not path.exists() or not path.is_file() or path.stat().st_size == 0:
                return _result(
                    "aws_c6i_aurora_benchmarks",
                    "FAILED",
                    f"AWS benchmark {label} artifact '{path}' missing or empty without downloadable ZIP.",
                )
        csv_bytes = target_csv.read_bytes()
        meta_bytes = target_meta.read_bytes()
        aws_ev_bytes = target_aws_ev.read_bytes()

    csv_sha256 = _sha256_bytes(csv_bytes)
    meta_sha256 = _sha256_bytes(meta_bytes)
    aws_ev_sha256 = _sha256_bytes(aws_ev_bytes)
    if csv_sha256 != str(prov.get("csv_sha256") or "").lower():
        return _result(
            "aws_c6i_aurora_benchmarks", "FAILED", "CSV SHA-256 disagrees with detached provenance."
        )
    if meta_sha256 != str(prov.get("metadata_sha256") or "").lower():
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            "Metadata SHA-256 disagrees with detached provenance.",
        )
    if aws_ev_sha256 != str(prov.get("aws_evidence_sha256") or "").lower():
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            "AWS resource evidence SHA-256 disagrees with detached provenance.",
        )

    try:
        meta = json.loads(meta_bytes.decode("utf-8"))
        aws_ev = json.loads(aws_ev_bytes.decode("utf-8"))
        if not isinstance(meta, dict) or not isinstance(aws_ev, dict):
            raise ValueError("Metadata and AWS resource evidence must be JSON objects.")
    except Exception as exc:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Invalid benchmark metadata or AWS resource evidence JSON: {exc}",
        )

    # Validate authentic AWS resource evidence (never accept GitHub runner claims or defaults)
    if aws_ev.get("verification_status") != "VERIFIED":
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"AWS resource verification missing/unverified (status={aws_ev.get('verification_status')!r}).",
        )

    ec2_ev = aws_ev.get("ec2") or {}
    rds_ev = aws_ev.get("rds") or {}
    sts_ev = aws_ev.get("sts_caller") or {}
    binding_ev = aws_ev.get("target_binding") or {}
    if not all(isinstance(x, dict) and x for x in (ec2_ev, rds_ev, sts_ev, binding_ev)):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            "AWS resource evidence incomplete (requires sts_caller, ec2, rds, and target_binding).",
        )

    if not sts_ev.get("account_sha256") or not re.match(
        r"^arn:aws:sts::\[REDACTED_ACCOUNT\]:", str(sts_ev.get("arn") or "")
    ):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            "AWS STS caller identity missing or unredacted in resource evidence.",
        )

    ec2_id = str(ec2_ev.get("instance_id") or "").strip()
    ec2_type = str(ec2_ev.get("instance_type") or "").strip()
    ec2_state = str(ec2_ev.get("state") or "").strip().lower()
    ec2_az = str(ec2_ev.get("availability_zone") or "").strip()
    ec2_target_os = str(ec2_ev.get("target_os") or "").strip()
    ec2_os_status = str(ec2_ev.get("target_os_status") or "").strip()
    ec2_os_source = str(ec2_ev.get("target_os_source") or "").strip()
    aws_region = str(aws_ev.get("aws_region") or "").strip()
    if (
        not AWS_INSTANCE_ID_RE.match(ec2_id)
        or ec2_state != "running"
        or not _AWS_C6I_INSTANCE_RE.match(ec2_type)
        or not ec2_az.startswith(aws_region)
    ):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Invalid or non-c6i EC2 evidence (instance_id={ec2_id!r}, state={ec2_state!r}, type={ec2_type!r}, az={ec2_az!r}).",
        )

    if (
        ec2_os_status not in {"VERIFIED", "VERIFIED_AMI_PLATFORM", "UNVERIFIED"}
        or not ec2_target_os
    ):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Invalid EC2 target_os evidence (target_os={ec2_target_os!r}, status={ec2_os_status!r}, source={ec2_os_source!r}).",
        )
    if ec2_os_status == "UNVERIFIED" or ec2_os_source in {
        "unverified",
        "unavailable",
        "ec2_ami_generic_unverified",
    }:
        if ec2_target_os.lower() != "unknown" or ec2_os_status != "UNVERIFIED":
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"Rejected unverified/guessed target_os '{ec2_target_os}' (must be 'unknown' with status='UNVERIFIED').",
            )
    elif ec2_target_os.lower() == "unknown" or not (
        ec2_os_source in {"ssm_instance_information", "ec2_describe_images"}
        or ec2_os_source.startswith(("ssm:", "ec2:"))
    ):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Verified EC2 target_os requires SSM/EC2 source and concrete OS string (got target_os={ec2_target_os!r}, source={ec2_os_source!r}).",
        )
    elif ec2_os_source == "ssm_instance_information":
        ping_status = str(ec2_ev.get("ssm_ping_status") or "").strip()
        raw_inv_ts = str(
            ec2_ev.get("target_os_inventory_timestamp") or ec2_ev.get("ssm_last_ping_at") or ""
        ).strip()
        if ping_status != "Online" or not raw_inv_ts:
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"SSM target_os evidence requires PingStatus='Online' and valid inventory timestamp (ping_status={ping_status!r}, timestamp={raw_inv_ts!r}).",
            )
        try:
            inv_dt = datetime.fromisoformat(raw_inv_ts.replace("Z", "+00:00"))
            verified_dt = datetime.fromisoformat(
                str(aws_ev.get("verified_at") or "").replace("Z", "+00:00")
            )
            if inv_dt.tzinfo is None or verified_dt.tzinfo is None:
                raise ValueError("SSM and verification timestamps must be timezone-aware.")
        except Exception as exc:
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"Invalid SSM inventory timestamp: {exc}",
            )
        ssm_age = (verified_dt - inv_dt).total_seconds()
        if ssm_age < -SSM_INVENTORY_FUTURE_SKEW_SECONDS or ssm_age > SSM_INVENTORY_MAX_AGE_SECONDS:
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"SSM inventory timestamp out of freshness window (age={ssm_age:.1f}s, allowed=[-{SSM_INVENTORY_FUTURE_SKEW_SECONDS}s, {SSM_INVENTORY_MAX_AGE_SECONDS}s]).",
            )

    rds_id = str(rds_ev.get("cluster_identifier") or "").strip()
    rds_arn = str(rds_ev.get("cluster_arn") or "").strip()
    rds_engine = str(rds_ev.get("engine") or "").strip().lower()
    rds_ver = str(rds_ev.get("engine_version") or "").strip()
    rds_status = str(rds_ev.get("status") or "").strip().lower()
    rds_db_cfg = str(rds_ev.get("database_configuration") or "").strip()
    if (
        rds_engine != "aurora-postgresql"
        or not rds_ver
        or rds_status != "available"
        or not rds_db_cfg
        or f":cluster:{rds_id}" not in rds_arn
    ):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Invalid RDS Aurora PostgreSQL evidence (cluster={rds_id!r}, engine={rds_engine!r}, status={rds_status!r}).",
        )

    # Validate endpoint binding to EC2 or healthy ELBv2 target
    ev_target_host = str(aws_ev.get("target_host") or "").strip()
    if not ev_target_host.startswith("https://"):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Benchmark target_host must use HTTPS (got {ev_target_host!r}).",
        )
    b_mode = str(binding_ev.get("mode") or "")
    if b_mode == "ec2_direct_endpoint":
        ev_ips = {ip for ip in (ec2_ev.get("public_ip"), ec2_ev.get("private_ip")) if ip}
        ev_dns = {d for d in (ec2_ev.get("public_dns_name"), ec2_ev.get("private_dns_name")) if d}
        matched_ips = set(binding_ev.get("matched_ips") or [])
        target_hostname = (urlparse(ev_target_host).hostname or "").lower()
        if not (matched_ips.intersection(ev_ips) or target_hostname in ev_dns):
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"Benchmark endpoint '{ev_target_host}' does not bind to EC2 instance '{ec2_id}'.",
            )
    elif b_mode == "elbv2_target_health":
        healthy_targets = set(binding_ev.get("healthy_targets") or [])
        ev_candidates = {
            x for x in (ec2_id, ec2_ev.get("private_ip"), ec2_ev.get("public_ip")) if x
        }
        if not healthy_targets.intersection(ev_candidates):
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"EC2 instance '{ec2_id}' missing from healthy ELBv2 targets {sorted(healthy_targets)}.",
            )
    else:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Unsupported or missing AWS endpoint target_binding mode '{b_mode}'.",
        )

    # Optional live AWS API re-verification if AWS clients are supplied (or staging AWS check requested)
    if (
        ec2_client is not None
        or rds_client is not None
        or sts_client is not None
        or ssm_client is not None
    ):
        try:
            live_ev = verify_aws_target_resources(
                target_host=ev_target_host,
                ec2_instance_id=ec2_id,
                rds_cluster_id=rds_id,
                aws_region=str(aws_ev.get("aws_region") or ""),
                require_c6i=True,
                sts_client=sts_client,
                ec2_client=ec2_client,
                rds_client=rds_client,
                elbv2_client=elbv2_client,
                ssm_client=ssm_client,
                dns_resolver=dns_resolver,
            )
        except Exception as exc:
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"Live AWS API resource verification failed: {exc}",
            )
        if (
            live_ev["ec2"]["instance_type"] != ec2_type
            or live_ev["ec2"].get("target_os") != ec2_target_os
            or live_ev["ec2"].get("target_os_status") != ec2_os_status
            or live_ev["rds"]["cluster_identifier"] != rds_id
            or live_ev["rds"]["database_configuration"] != rds_db_cfg
        ):
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                "Live AWS API resource attributes disagree with benchmark artifact evidence.",
            )

    if "host_os" in meta:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            "Legacy inferred 'host_os' metadata field rejected; require separated 'target_os' and 'runner_os'.",
        )

    required_meta_keys = (
        "ec2_instance_id",
        "instance_type",
        "rds_cluster_id",
        "database_configuration",
        "target_host",
        "timestamp",
        "run_id",
        "target_os",
        "target_os_status",
        "target_os_source",
        "runner_os",
    )
    missing_meta = [k for k in required_meta_keys if not str(meta.get(k) or "").strip()]
    if missing_meta:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Benchmark metadata missing required fields: {missing_meta}.",
        )

    instance_type = str(meta["instance_type"]).strip()
    db_cfg = str(meta["database_configuration"]).strip()
    target_os = str(meta["target_os"]).strip()
    target_os_status = str(meta["target_os_status"]).strip()
    target_os_source = str(meta["target_os_source"]).strip()
    runner_os = str(meta["runner_os"]).strip()
    run_id = str(meta["run_id"]).strip()

    if not _AWS_C6I_INSTANCE_RE.match(instance_type):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Metadata instance_type '{instance_type}' is not an AWS EC2 c6i.* family instance.",
        )

    for label, val in (
        ("instance_type", instance_type),
        ("database_configuration", db_cfg),
        ("target_os", target_os),
        ("target_os_source", target_os_source),
        ("run_id", run_id),
        ("target_host", str(meta["target_host"])),
    ):
        low = val.lower()
        unverified_ubuntu = (
            label == "target_os"
            and "ubuntu" in low
            and target_os_source not in {"ssm_instance_information", "ec2_describe_images"}
        )
        if (
            any(tok in low for tok in _FORBIDDEN_META_TOKENS)
            or unverified_ubuntu
            or (label in {"target_os", "target_os_source"} and "architecture" in low)
        ):
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"Rejected GitHub-runner, architecture-inferred, or non-cloud metadata field {label}='{val}'.",
            )

    if target_os.lower() == runner_os.lower():
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Rejected target_os matching GitHub runner_os ('{target_os}' == '{runner_os}').",
        )

    # Cross-check metadata against BOTH detached provenance AND authenticated AWS API evidence
    if (
        str(meta["ec2_instance_id"]).strip() != ec2_id
        or str(prov["ec2_instance_id"]).strip() != ec2_id
        or instance_type != ec2_type
        or str(prov["instance_type"]).strip() != ec2_type
        or target_os != ec2_target_os
        or str(prov["target_os"]).strip() != ec2_target_os
        or target_os_status != ec2_os_status
        or str(prov["target_os_status"]).strip() != ec2_os_status
        or target_os_source != ec2_os_source
        or str(prov["runner_os"]).strip() != runner_os
        or str(meta["rds_cluster_id"]).strip() != rds_id
        or str(prov["rds_cluster_id"]).strip() != rds_id
        or db_cfg != rds_db_cfg
        or str(prov["database_configuration"]).strip() != rds_db_cfg
        or str(meta["target_host"]).strip() != ev_target_host
        or str(prov["target_host"]).strip() != ev_target_host
    ):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            "Mismatch across detached provenance, benchmark metadata, and authenticated AWS resource evidence.",
        )

    if str(prov.get("run_id") or "").strip() != run_id or prov_info["ci_run_id"] not in run_id:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"Benchmark run_id '{run_id}' does not match verified ci_run_id '{prov_info['ci_run_id']}'.",
        )

    try:
        meta_ts = datetime.fromisoformat(str(meta["timestamp"]).replace("Z", "+00:00"))
        recorded_at = datetime.fromisoformat(str(prov["recorded_at"]).replace("Z", "+00:00"))
        exec_start = datetime.fromisoformat(
            str(prov["execution_started_at"]).replace("Z", "+00:00")
        )
        exec_end = datetime.fromisoformat(str(prov["execution_finished_at"]).replace("Z", "+00:00"))
        verified_at = datetime.fromisoformat(str(aws_ev["verified_at"]).replace("Z", "+00:00"))
        for ts_obj in (meta_ts, recorded_at, exec_start, exec_end, verified_at):
            if ts_obj.tzinfo is None:
                raise ValueError("Timestamps must be timezone-aware ISO-8601 UTC strings.")
    except Exception as exc:
        return _result(
            "aws_c6i_aurora_benchmarks", "FAILED", f"Invalid benchmark timestamps: {exc}"
        )

    if meta_ts > ref_now + timedelta(minutes=5) or (ref_now - meta_ts) > timedelta(
        days=max_age_days
    ):
        return _result(
            "aws_c6i_aurora_benchmarks", "FAILED", "Benchmark timestamp outside valid window."
        )
    if (
        exec_end < exec_start
        or verified_at < exec_start - timedelta(minutes=10)
        or verified_at > exec_end + timedelta(minutes=10)
    ):
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            "AWS target verification time disagrees with benchmark execution window.",
        )
    if abs((recorded_at - meta_ts).total_seconds()) > 3600:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            "Provenance recorded_at disagrees with benchmark metadata timestamp.",
        )

    # Validate CSV schema, reject local markers, and verify H-1..H-3 results
    try:
        reader = csv.DictReader(io.StringIO(csv_bytes.decode("utf-8")))
        fieldnames = set(reader.fieldnames or [])
        required_cols = {"Name", "Request Count", "Failure Count", "95%", "Requests/s"}
        if not required_cols.issubset(fieldnames):
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"AWS benchmark CSV missing required columns {sorted(required_cols - fieldnames)}.",
            )
        rows = list(reader)
    except Exception as exc:
        return _result("aws_c6i_aurora_benchmarks", "FAILED", f"Failed parsing CSV: {exc}")

    if not rows:
        return _result(
            "aws_c6i_aurora_benchmarks", "FAILED", "AWS benchmark CSV has zero data rows."
        )

    hypotheses_seen = {"H-1": False, "H-2": False, "H-3": False}
    for row in rows:
        raw_name = str(row.get("Name") or "")
        low_name = raw_name.lower()
        if any(tok in low_name for tok in _FORBIDDEN_META_TOKENS):
            return _result(
                "aws_c6i_aurora_benchmarks",
                "FAILED",
                f"Rejected local/sample CSV benchmark row '{raw_name}'.",
            )
        for tok in _EC2_TYPE_TOKEN_RE.findall(raw_name):
            low_tok = tok.lower()
            if not _AWS_C6I_INSTANCE_RE.match(low_tok):
                return _result(
                    "aws_c6i_aurora_benchmarks",
                    "FAILED",
                    f"Rejected non-c6i instance family label '{tok}' in CSV benchmark row '{raw_name}'.",
                )
            if low_tok != ec2_type.lower():
                return _result(
                    "aws_c6i_aurora_benchmarks",
                    "FAILED",
                    f"CSV benchmark row '{raw_name}' instance label '{tok}' disagrees with EC2 instance '{ec2_type}'.",
                )
        name = raw_name.upper()
        req_count = int(float(row.get("Request Count") or 0))
        fail_count = int(float(row.get("Failure Count") or 0))
        if req_count <= 0 or fail_count > req_count:
            continue
        if "H-1" in name or "H1" in name or "CEL" in name:
            hypotheses_seen["H-1"] = True
        if "H-2" in name or "H2" in name or "PROPOSE" in name or "INGRESS" in name:
            hypotheses_seen["H-2"] = True
        if "H-3" in name or "H3" in name or "PGBOUNCER" in name or "CLUSTER" in name:
            hypotheses_seen["H-3"] = True

    missing_hyps = [h for h, ok in hypotheses_seen.items() if not ok]
    if missing_hyps:
        return _result(
            "aws_c6i_aurora_benchmarks",
            "FAILED",
            f"AWS benchmark CSV missing live H-1..H-3 results with Request Count > 0: {missing_hyps}.",
        )

    prov_info["csv_sha256"] = csv_sha256
    prov_info["metadata_sha256"] = meta_sha256
    prov_info["aws_evidence_sha256"] = aws_ev_sha256
    prov_info["run_id"] = run_id
    prov_info["provenance_artifact_name"] = "aws-c6i-benchmark-provenance"
    return _result(
        "aws_c6i_aurora_benchmarks",
        "PASSED",
        f"Verified AWS benchmark run_id={run_id} (ci_run_id={prov_info['ci_run_id']}) on {ec2_id} ({instance_type}) / {rds_id} ({db_cfg}) via {prov_info['verification_methods']}.",
        provenance=prov_info,
        aws_resources={
            "ec2_instance_id": ec2_id,
            "instance_type": ec2_type,
            "target_os": ec2_target_os,
            "target_os_status": ec2_os_status,
            "target_os_source": ec2_os_source,
            "runner_os": runner_os,
            "rds_cluster_id": rds_id,
            "database_configuration": rds_db_cfg,
            "target_host": ev_target_host,
            "target_binding_mode": b_mode,
            "sts_caller": sts_ev,
        },
    )


def evaluate_external_infrastructure(
    settings: Settings | None = None,
    *,
    aws_csv_path: Path | None = None,
    aws_meta_path: Path | None = None,
    aws_provenance_path: Path | None = None,
    netns_log_path: Path | None = None,
    netns_provenance_path: Path | None = None,
    docker_log_path: Path | None = None,
    docker_provenance_path: Path | None = None,
    k8s_log_path: Path | None = None,
    k8s_provenance_path: Path | None = None,
) -> dict[str, Any]:
    cfg = settings or get_settings()

    checks: list[dict[str, Any]] = [
        asyncio.run(verify_vault_lifecycle(cfg)),
        verify_external_signer_lifecycle(cfg),
        verify_s3_object_lock_compliance(cfg),
        verify_stream_c_kms_s3_lifecycle(cfg),
        verify_tls_otlp_collector(cfg),
        verify_linux_netns_evidence(netns_log_path, netns_provenance_path),
        verify_docker_isolation_evidence(docker_log_path, docker_provenance_path),
        verify_kubernetes_cni_evidence(k8s_log_path, k8s_provenance_path),
        verify_aws_benchmarks(
            csv_path=aws_csv_path,
            metadata_path=aws_meta_path,
            provenance_path=aws_provenance_path,
        ),
    ]

    passed = [c["id"] for c in checks if c["status"] == "PASSED"]
    failed = [c["id"] for c in checks if c["status"] == "FAILED"]
    blocked = [c["id"] for c in checks if c["status"] == "BLOCKED_MISSING_INFRA"]

    return {
        "evaluated_at": datetime.now(UTC).isoformat(),
        "host_os": platform.platform(),
        "all_external_verified": len(checks) == 9
        and len(passed) == 9
        and len(failed) == 0
        and len(blocked) == 0,
        "summary": {
            "passed": passed,
            "failed": failed,
            "blocked_missing_infra": blocked,
        },
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify genuine PROOFRAIL external infrastructure."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("docs/external_infra_validation_result.json"),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero unless every external integration check is PASSED.",
    )
    args = parser.parse_args(argv)
    os.environ.setdefault("ENVIRONMENT", "testing")
    report = evaluate_external_infrastructure()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    if report["summary"]["failed"]:
        return 1
    if args.strict and report["summary"]["blocked_missing_infra"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
