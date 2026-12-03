"""Create GitHub API-verifiable provenance manifests for CI evidence artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path


def build_ci_evidence_provenance(
    *,
    repository: str,
    workflow: str,
    job_name: str,
    run_id: str,
    artifact_id: str,
    artifact_name: str,
    artifact_digest: str,
    artifact_member_path: str,
    member_file: Path,
    event: str,
) -> dict[str, str]:
    """Bind one evidence file to its uploaded artifact, exact run, job and repository."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("repository must use owner/name form.")
    if not re.fullmatch(r"[0-9]{6,20}", run_id):
        raise ValueError("run_id must be a GitHub numeric workflow run ID.")
    if not re.fullmatch(r"[0-9]{4,20}", artifact_id):
        raise ValueError("artifact_id must be a GitHub numeric artifact ID.")
    if event not in {"push", "pull_request", "workflow_dispatch"}:
        raise ValueError(f"Unsupported CI event: {event!r}.")
    member_path = artifact_member_path.replace("\\", "/").lstrip("/")
    if not member_path or ".." in Path(member_path).parts:
        raise ValueError("artifact_member_path must be a safe relative ZIP member path.")
    if not member_file.is_file() or member_file.stat().st_size == 0:
        raise ValueError(f"Evidence member file is missing or empty: {member_file}.")

    digest = artifact_digest.removeprefix("sha256:").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("artifact_digest must be a SHA-256 digest from actions/upload-artifact.")
    member_digest = hashlib.sha256(member_file.read_bytes()).hexdigest()
    api_root = f"https://api.github.com/repos/{repository}"
    return {
        "repository": repository,
        "workflow": workflow,
        "job_name": job_name,
        "ci_run_id": run_id,
        "artifact_id": artifact_id,
        "artifact_name": artifact_name,
        "artifact_url": f"https://github.com/{repository}/actions/runs/{run_id}/artifacts/{artifact_id}",
        "artifact_zip_sha256": digest,
        "artifact_member_path": member_path,
        "member_sha256": member_digest,
        "recorded_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "event": event,
        "github_api_run_url": f"{api_root}/actions/runs/{run_id}",
        "github_api_jobs_url": f"{api_root}/actions/runs/{run_id}/jobs",
        "github_api_artifacts_url": f"{api_root}/actions/runs/{run_id}/artifacts",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--job-name", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--artifact-id", required=True)
    parser.add_argument("--artifact-name", required=True)
    parser.add_argument("--artifact-digest", required=True)
    parser.add_argument("--artifact-member-path", required=True)
    parser.add_argument("--member-file", required=True, type=Path)
    parser.add_argument("--event", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        provenance = build_ci_evidence_provenance(
            repository=args.repository,
            workflow=args.workflow,
            job_name=args.job_name,
            run_id=args.run_id,
            artifact_id=args.artifact_id,
            artifact_name=args.artifact_name,
            artifact_digest=args.artifact_digest,
            artifact_member_path=args.artifact_member_path,
            member_file=args.member_file,
            event=args.event,
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    print(f"Created authenticated CI evidence provenance: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
