"""Tests for GitHub Actions evidence provenance manifest generation."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from scripts.create_ci_evidence_provenance import build_ci_evidence_provenance


def test_ci_evidence_provenance_binds_artifact_and_member(tmp_path: Path) -> None:
    member = tmp_path / "netns-verification.log"
    member.write_bytes(b"verified linux network namespace evidence")
    digest = "a" * 64

    provenance = build_ci_evidence_provenance(
        repository="romncihere-svg/PROOFRAIL",
        workflow=".github/workflows/ci.yml",
        job_name="linux-netns-and-docker-isolation",
        run_id="47150000000",
        artifact_id="15709079668",
        artifact_name="linux-netns-docker-isolation-evidence",
        artifact_digest=f"sha256:{digest}",
        artifact_member_path="netns/netns-verification.log",
        member_file=member,
        event="push",
    )

    assert provenance["repository"] == "romncihere-svg/PROOFRAIL"
    assert provenance["workflow"] == ".github/workflows/ci.yml"
    assert provenance["job_name"] == "linux-netns-and-docker-isolation"
    assert provenance["ci_run_id"] == "47150000000"
    assert provenance["artifact_id"] == "15709079668"
    assert provenance["artifact_zip_sha256"] == digest
    assert provenance["member_sha256"] == hashlib.sha256(member.read_bytes()).hexdigest()
    assert provenance["artifact_member_path"] == "netns/netns-verification.log"
    assert "47150000000" in provenance["artifact_url"]
    assert "15709079668" in provenance["artifact_url"]
    assert provenance["github_api_artifacts_url"].endswith("/actions/runs/47150000000/artifacts")


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("artifact_digest", "not-a-digest", "SHA-256"),
        ("artifact_member_path", "../outside.log", "safe relative"),
        ("event", "schedule", "Unsupported CI event"),
    ],
)
def test_ci_evidence_provenance_rejects_invalid_bindings(
    tmp_path: Path,
    field: str,
    value: str,
    message: str,
) -> None:
    member = tmp_path / "evidence.log"
    member.write_text("evidence", encoding="utf-8")
    kwargs = {
        "repository": "romncihere-svg/PROOFRAIL",
        "workflow": ".github/workflows/ci.yml",
        "job_name": "linux-netns-and-docker-isolation",
        "run_id": "47150000000",
        "artifact_id": "15709079668",
        "artifact_name": "linux-netns-docker-isolation-evidence",
        "artifact_digest": "a" * 64,
        "artifact_member_path": "netns/netns-verification.log",
        "member_file": member,
        "event": "push",
    }
    kwargs[field] = value

    with pytest.raises(ValueError, match=message):
        build_ci_evidence_provenance(**kwargs)
