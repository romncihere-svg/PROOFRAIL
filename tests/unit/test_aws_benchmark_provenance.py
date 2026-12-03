"""Regression tests for P0-43 authentic AWS resource verification & detached provenance."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.aws_benchmark_provenance import (
    SSM_INVENTORY_MAX_AGE_SECONDS,
    build_detached_provenance,
    validate_workflow_inputs,
    verify_aws_target_resources,
)
from scripts.verify_external_infra import verify_aws_benchmarks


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


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for arc, data in entries.items():
            zf.writestr(arc, data)
    return buf.getvalue()


class _FakeSTS:
    def get_caller_identity(self) -> dict[str, Any]:
        return {
            "Account": "123456789012",
            "Arn": "arn:aws:sts::123456789012:assumed-role/proofrail-bench-oidc/gha",
        }


class _FakeEC2:
    def __init__(
        self,
        *,
        instance_type: str = "c6i.xlarge",
        state: str = "running",
        image_id: str = "ami-0abc1234567890def",
        ami_name: str = "al2023-ami-2023.6.20241121.0-kernel-6.1-x86_64",
        ami_description: str = "Amazon Linux 2023 AMI",
        platform_details: str = "Linux/UNIX",
        platform: str | None = None,
    ) -> None:
        self.instance_type = instance_type
        self.state = state
        self.image_id = image_id
        self.ami_name = ami_name
        self.ami_description = ami_description
        self.platform_details = platform_details
        self.platform = platform

    def describe_instances(self, *, InstanceIds: list[str]) -> dict[str, Any]:
        if InstanceIds[0] != "i-0123456789abcdef0":
            return {"Reservations": []}
        inst: dict[str, Any] = {
            "InstanceId": "i-0123456789abcdef0",
            "InstanceType": self.instance_type,
            "ImageId": self.image_id,
            "State": {"Name": self.state},
            "Placement": {"AvailabilityZone": "us-east-1a"},
            "Architecture": "x86_64",
            "PublicIpAddress": "198.51.100.77",
            "PrivateIpAddress": "10.0.2.77",
            "PublicDnsName": "ec2-198-51-100-77.compute-1.amazonaws.com",
            "PrivateDnsName": "ip-10-0-2-77.ec2.internal",
        }
        if self.platform is not None:
            inst["Platform"] = self.platform
        return {"Reservations": [{"Instances": [inst]}]}

    def describe_images(self, *, ImageIds: list[str]) -> dict[str, Any]:
        if ImageIds[0] != self.image_id:
            return {"Images": []}
        return {
            "Images": [
                {
                    "ImageId": self.image_id,
                    "Name": self.ami_name,
                    "Description": self.ami_description,
                    "PlatformDetails": self.platform_details,
                }
            ]
        }


class _FakeSSM:
    def __init__(
        self,
        *,
        platform_type: str = "Linux",
        platform_name: str = "Amazon Linux",
        platform_version: str = "2023",
        ping_status: str | None = "Online",
        last_ping_date_time: Any = "__FRESH__",
        registered: bool = True,
    ) -> None:
        self.platform_type = platform_type
        self.platform_name = platform_name
        self.platform_version = platform_version
        self.ping_status = ping_status
        self.last_ping_date_time = last_ping_date_time
        self.registered = registered

    def describe_instance_information(self, *, Filters: list[dict[str, Any]]) -> dict[str, Any]:
        _ = Filters
        if not self.registered:
            return {"InstanceInformationList": []}
        rec: dict[str, Any] = {
            "InstanceId": "i-0123456789abcdef0",
            "PlatformType": self.platform_type,
            "PlatformName": self.platform_name,
            "PlatformVersion": self.platform_version,
        }
        if self.ping_status is not None:
            rec["PingStatus"] = self.ping_status
        if self.last_ping_date_time == "__FRESH__":
            rec["LastPingDateTime"] = datetime.now(UTC) - timedelta(seconds=30)
        elif self.last_ping_date_time is not None:
            rec["LastPingDateTime"] = self.last_ping_date_time
        return {"InstanceInformationList": [rec]}


class _FakeRDS:
    def __init__(self, *, engine: str = "aurora-postgresql", status: str = "available") -> None:
        self.engine = engine
        self.status = status

    def describe_db_clusters(self, *, DBClusterIdentifier: str) -> dict[str, Any]:
        if DBClusterIdentifier != "proofrail-aurora-staging":
            return {"DBClusters": []}
        return {
            "DBClusters": [
                {
                    "DBClusterIdentifier": "proofrail-aurora-staging",
                    "DBClusterArn": "arn:aws:rds:us-east-1:123456789012:cluster:proofrail-aurora-staging",
                    "Engine": self.engine,
                    "EngineVersion": "16.4",
                    "Status": self.status,
                    "ServerlessV2ScalingConfiguration": {"MinCapacity": 2.0, "MaxCapacity": 16.0},
                    "DBClusterMembers": [{"DBInstanceIdentifier": "proofrail-aurora-staging-1"}],
                }
            ]
        }

    def describe_db_instances(self, *, Filters: list[dict[str, Any]]) -> dict[str, Any]:
        _ = Filters
        return {"DBInstances": [{"DBInstanceClass": "db.serverless"}]}


def test_aws_workflow_has_no_hardcoded_defaults_and_publishes_detached_provenance() -> None:
    root = Path(__file__).resolve().parent.parent.parent
    wf_raw = (root / ".github" / "workflows" / "aws-benchmarks.yml").read_text(encoding="utf-8")
    wf = yaml.safe_load(wf_raw)

    assert 'default="c6i.xlarge"' not in wf_raw
    assert '"c6i.xlarge"' not in wf_raw
    assert "Amazon Linux / AWS EC2" not in wf_raw
    assert '"host_os"' not in wf_raw
    assert "Serverless v2 (2.0-16.0 ACU)" not in wf_raw

    assert wf["permissions"]["id-token"] == "write"
    on_block = wf.get("on") if "on" in wf else wf[True]
    inputs = on_block["workflow_dispatch"]["inputs"]
    for req_input in ("target_host", "aws_region", "ec2_instance_id", "rds_cluster_id"):
        assert inputs[req_input]["required"] is True

    job1 = wf["jobs"]["aws-c6i-aurora-benchmarks"]
    job1_uses = " ".join(str(s.get("uses", "")) for s in job1["steps"])
    job1_runs = "\n".join(str(s.get("run", "")) for s in job1["steps"])
    assert "configure-aws-credentials" in job1_uses
    assert "aws_benchmark_provenance.py verify-target" in job1_runs
    assert "target_os" in job1_runs
    assert "runner_os" in job1_runs
    assert "aws_c6i_provenance" not in wf_raw

    job2 = wf["jobs"]["publish-detached-provenance"]
    assert job2["needs"] == "aws-c6i-aurora-benchmarks"
    job2_runs = "\n".join(str(s.get("run", "")) for s in job2["steps"])
    assert "build-detached-provenance" in job2_runs
    assert "--artifact-zip-path" in job2_runs
    assert "aws-c6i-benchmark-provenance" in str(job2["steps"][-1])


def test_verify_aws_target_resources_authenticates_ec2_rds_endpoint_and_redacts_account() -> None:
    ev = verify_aws_target_resources(
        target_host="https://api.staging.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="c6i.2xlarge"),
        rds_client=_FakeRDS(),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    assert ev["verification_status"] == "VERIFIED"
    assert ev["ec2"]["instance_type"] == "c6i.2xlarge"
    assert ev["rds"]["engine"] == "aurora-postgresql"
    assert "123456789012" not in json.dumps(ev)

    # Reject mismatched endpoint DNS resolving to an unrelated IP
    with pytest.raises(ValueError, match="does not match authenticated EC2"):
        verify_aws_target_resources(
            target_host="https://wrong-host.example.com",
            ec2_instance_id="i-0123456789abcdef0",
            rds_cluster_id="proofrail-aurora-staging",
            aws_region="us-east-1",
            sts_client=_FakeSTS(),
            ec2_client=_FakeEC2(),
            rds_client=_FakeRDS(),
            dns_resolver=lambda _h: {"203.0.113.99"},
        )

    # Reject stopped EC2 or non-aurora RDS
    with pytest.raises(ValueError, match="state is 'stopped'"):
        verify_aws_target_resources(
            target_host="https://api.staging.proofrail.example.com",
            ec2_instance_id="i-0123456789abcdef0",
            rds_cluster_id="proofrail-aurora-staging",
            aws_region="us-east-1",
            sts_client=_FakeSTS(),
            ec2_client=_FakeEC2(state="stopped"),
            rds_client=_FakeRDS(),
            dns_resolver=lambda _h: {"198.51.100.77"},
        )
    with pytest.raises(ValueError, match="aurora-postgresql"):
        verify_aws_target_resources(
            target_host="https://api.staging.proofrail.example.com",
            ec2_instance_id="i-0123456789abcdef0",
            rds_cluster_id="proofrail-aurora-staging",
            aws_region="us-east-1",
            sts_client=_FakeSTS(),
            ec2_client=_FakeEC2(),
            rds_client=_FakeRDS(engine="mysql"),
            dns_resolver=lambda _h: {"198.51.100.77"},
        )


def test_p0_43_verifier_rejects_runner_metadata_hardcoded_claims_mismatches_and_circular_artifacts(
    tmp_path: Path,
) -> None:
    priv, pub_pem = _ed25519_keypair()
    trusted = {"aws-kms-v1": pub_pem}
    repo = "romncihere-svg/PROOFRAIL"
    ci_run_id = "2233445566"
    artifact_id = "77889900"
    start_dt = datetime.now(UTC) - timedelta(minutes=3)
    end_dt = datetime.now(UTC)

    aws_ev = verify_aws_target_resources(
        target_host="https://bench.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        execution_started_at=start_dt,
        execution_finished_at=end_dt,
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="c6i.xlarge"),
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    meta = {
        "ec2_instance_id": "i-0123456789abcdef0",
        "instance_type": "c6i.xlarge",
        "rds_cluster_id": "proofrail-aurora-staging",
        "database_configuration": aws_ev["rds"]["database_configuration"],
        "aws_region": "us-east-1",
        "target_host": "https://bench.proofrail.example.com",
        "target_os": aws_ev["ec2"]["target_os"],
        "target_os_status": aws_ev["ec2"]["target_os_status"],
        "target_os_source": aws_ev["ec2"]["target_os_source"],
        "ami_id": aws_ev["ec2"]["ami_id"],
        "runner_os": "Linux (Linux-6.8.0-1017-azure-x86_64-with-glibc2.39)",
        "run_id": f"gha-{ci_run_id}",
        "execution_started_at": start_dt.isoformat(),
        "execution_finished_at": end_dt.isoformat(),
        "timestamp": end_dt.isoformat(),
    }

    csv_path = tmp_path / "src_stats.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(
            f, fieldnames=["Name", "Request Count", "Failure Count", "95%", "Requests/s"]
        )
        w.writeheader()
        w.writerow(
            {
                "Name": "H-1 CEL eval",
                "Request Count": 1000,
                "Failure Count": 0,
                "95%": 1.2,
                "Requests/s": 350,
            }
        )
        w.writerow(
            {
                "Name": "H-2 propose ingress",
                "Request Count": 1500,
                "Failure Count": 0,
                "95%": 14.0,
                "Requests/s": 140,
            }
        )
        w.writerow(
            {
                "Name": "H-3 PgBouncer cluster",
                "Request Count": 3000,
                "Failure Count": 0,
                "95%": 24.0,
                "Requests/s": 280,
            }
        )
    csv_bytes = csv_path.read_bytes()

    def _build_signed_case(
        case_dir: Path,
        *,
        meta_override: dict[str, Any] | None = None,
        aws_ev_override: dict[str, Any] | None = None,
        omit_aws_ev_in_zip: bool = False,
        circular_prov_in_zip: bool = False,
        mutate_manifest: Any = None,
        mutate_sig: str | None = None,
    ) -> tuple[Path, Path, httpx.Client]:
        case_dir.mkdir(parents=True, exist_ok=True)
        c_file = case_dir / "aws_c6i_run_stats.csv"
        m_file = case_dir / "aws_c6i_metadata.json"
        e_file = case_dir / "aws_resource_verification.json"
        c_file.write_bytes(csv_bytes)
        m_data = meta if meta_override is None else meta_override
        e_data = aws_ev if aws_ev_override is None else aws_ev_override
        m_bytes = json.dumps(m_data).encode("utf-8")
        e_bytes = json.dumps(e_data).encode("utf-8")
        m_file.write_bytes(m_bytes)
        e_file.write_bytes(e_bytes)

        zip_entries = {
            "aws_c6i_run_stats.csv": csv_bytes,
            "aws_c6i_metadata.json": m_bytes,
        }
        if not omit_aws_ev_in_zip:
            zip_entries["aws_resource_verification.json"] = e_bytes
        if circular_prov_in_zip:
            zip_entries["aws_c6i_provenance.json"] = b'{"circular":true}'

        z_bytes = _zip_bytes(zip_entries)
        z_sha = hashlib.sha256(z_bytes).hexdigest()

        manifest, sig = build_detached_provenance(
            repository=repo,
            workflow=".github/workflows/aws-benchmarks.yml",
            event="workflow_dispatch",
            job_name="aws-c6i-aurora-benchmarks",
            ci_run_id=ci_run_id,
            artifact_id=artifact_id,
            artifact_name="aws-c6i-benchmark-results",
            artifact_url=f"https://github.com/{repo}/actions/runs/{ci_run_id}/artifacts/{artifact_id}",
            artifact_zip_sha256=z_sha,
            csv_path=c_file,
            metadata_path=m_file,
            aws_evidence_path=e_file,
            key_version="aws-kms-v1",
            sign_digest_fn=lambda d: f"ed25519:{priv.sign(d.encode('utf-8')).hex()}",
            recorded_at=end_dt,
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
        if mutate_manifest is not None:
            mutate_manifest(manifest)

        # Keep detached provenance directory separate from raw ZIP to avoid local file shadowing
        det_dir = case_dir / "detached"
        det_dir.mkdir(exist_ok=True)
        prov_p = det_dir / "aws_c6i_detached_provenance.json"
        sig_p = det_dir / "aws_c6i_detached_provenance.sig"
        prov_p.write_text(json.dumps(manifest), encoding="utf-8")
        sig_p.write_text((mutate_sig or sig) + "\n", encoding="utf-8")

        def _gh_handler(req: httpx.Request) -> httpx.Response:
            if req.url.path.endswith(f"/actions/runs/{ci_run_id}"):
                return httpx.Response(
                    200,
                    json={
                        "id": int(ci_run_id),
                        "repository": {"full_name": repo},
                        "path": ".github/workflows/aws-benchmarks.yml",
                        "name": "PROOFRAIL AWS Cloud Benchmarks",
                        "event": "workflow_dispatch",
                        "status": "completed",
                        "conclusion": "success",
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
                                "id": int(artifact_id),
                                "name": "aws-c6i-benchmark-results",
                                "expired": False,
                                "digest": f"sha256:{z_sha}",
                                "workflow_run": {"id": int(ci_run_id)},
                                "archive_download_url": f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}/zip",
                            }
                        ]
                    },
                )
            if req.url.path.endswith("/zip"):
                return httpx.Response(200, content=z_bytes)
            return httpx.Response(404)

        return prov_p, sig_p, httpx.Client(transport=httpx.MockTransport(_gh_handler))

    # 1. Reject GitHub-hosted runner metadata presented as EC2 target_os
    runner_meta = {**meta, "target_os": "Linux-6.8.0-1017-azure-x86_64-with-glibc2.39"}
    p_run, s_run, gh_run = _build_signed_case(tmp_path / "runner", meta_override=runner_meta)
    assert (
        verify_aws_benchmarks(
            provenance_path=p_run,
            signature_path=s_run,
            trusted_public_keys=trusted,
            http_client=gh_run,
        )["status"]
        == "FAILED"
    )
    gh_run.close()

    # 2. Reject successful GitHub workflow with NO AWS resource verification inside raw artifact
    p_noaws, s_noaws, gh_noaws = _build_signed_case(tmp_path / "noaws", omit_aws_ev_in_zip=True)
    assert (
        verify_aws_benchmarks(
            provenance_path=p_noaws,
            signature_path=s_noaws,
            trusted_public_keys=trusted,
            http_client=gh_noaws,
        )["status"]
        == "FAILED"
    )
    gh_noaws.close()

    # 3. Reject circular provenance baked inside aws-c6i-benchmark-results ZIP
    p_circ, s_circ, gh_circ = _build_signed_case(tmp_path / "circular", circular_prov_in_zip=True)
    assert (
        verify_aws_benchmarks(
            provenance_path=p_circ,
            signature_path=s_circ,
            trusted_public_keys=trusted,
            http_client=gh_circ,
        )["status"]
        == "FAILED"
    )
    gh_circ.close()

    # 4. Reject missing final artifact_id or artifact_zip_sha256 in provenance
    for missing_field in ("artifact_id", "artifact_zip_sha256"):
        p_miss, s_miss, gh_miss = _build_signed_case(
            tmp_path / f"miss_{missing_field}",
            mutate_manifest=lambda m, k=missing_field: m.__setitem__(k, ""),
        )
        assert (
            verify_aws_benchmarks(
                provenance_path=p_miss,
                signature_path=s_miss,
                trusted_public_keys=trusted,
                http_client=gh_miss,
            )["status"]
            == "FAILED"
        )
        gh_miss.close()

    # 5. Reject detached manifest with invalid signature OR modified EC2/RDS identity
    p_badsig, s_badsig, gh_badsig = _build_signed_case(
        tmp_path / "badsig", mutate_sig="ed25519:" + ("ab" * 64)
    )
    assert (
        verify_aws_benchmarks(
            provenance_path=p_badsig,
            signature_path=s_badsig,
            trusted_public_keys=trusted,
            http_client=gh_badsig,
        )["status"]
        == "FAILED"
    )
    gh_badsig.close()

    # 6. Reject live AWS EC2/RDS API disagreement (hardcoded c6i.xlarge when live EC2 says c6i.2xlarge or non-c6i t3.small!)
    p_ok, s_ok, gh_ok = _build_signed_case(tmp_path / "live_mismatch")
    mismatch_res = verify_aws_benchmarks(
        provenance_path=p_ok,
        signature_path=s_ok,
        trusted_public_keys=trusted,
        http_client=gh_ok,
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="t3.small"),
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    assert mismatch_res["status"] == "FAILED"

    # 7. Reject mismatched EC2 IP / endpoint binding inside aws_resource_verification.json
    bad_bind_ev = json.loads(json.dumps(aws_ev))
    bad_bind_ev["target_binding"]["matched_ips"] = ["203.0.113.250"]
    p_bind, s_bind, gh_bind = _build_signed_case(tmp_path / "bad_bind", aws_ev_override=bad_bind_ev)
    assert (
        verify_aws_benchmarks(
            provenance_path=p_bind,
            signature_path=s_bind,
            trusted_public_keys=trusted,
            http_client=gh_bind,
        )["status"]
        == "FAILED"
    )
    gh_bind.close()

    # 8. Reject hardcoded c6i.xlarge claim in metadata when AWS EC2 evidence reports non-c6i t3.medium
    hardcoded_ev = json.loads(json.dumps(aws_ev))
    hardcoded_ev["ec2"]["instance_type"] = "t3.medium"
    p_hc, s_hc, gh_hc = _build_signed_case(
        tmp_path / "hardcoded_type",
        meta_override={**meta, "instance_type": "c6i.xlarge"},
        aws_ev_override=hardcoded_ev,
    )
    assert (
        verify_aws_benchmarks(
            provenance_path=p_hc,
            signature_path=s_hc,
            trusted_public_keys=trusted,
            http_client=gh_hc,
        )["status"]
        == "FAILED"
    )
    gh_hc.close()

    # 9. Genuine remote artifact download + detached Ed25519 verify + AWS live verification (zero local CSV/meta needed!) -> PASSED
    ok_res = verify_aws_benchmarks(
        provenance_path=p_ok,
        signature_path=s_ok,
        trusted_public_keys=trusted,
        http_client=gh_ok,
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="c6i.xlarge"),
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    gh_ok.close()
    assert ok_res["status"] == "PASSED"
    assert ok_res["aws_resources"]["ec2_instance_id"] == "i-0123456789abcdef0"
    assert ok_res["aws_resources"]["instance_type"] == "c6i.xlarge"
    assert ok_res["aws_resources"]["target_os"] == "Amazon Linux 2023"
    assert "123456789012" not in json.dumps(ok_res)


def test_p0_44_workflow_layout_upload_artifact_roundtrip_and_member_rejections(
    tmp_path: Path,
) -> None:
    """Simulate exact actions/upload-artifact@v4 common-ancestor stripping + build_detached_provenance + verifier checks."""
    priv, pub_pem = _ed25519_keypair()
    trusted = {"aws-kms-v1": pub_pem}
    repo = "romncihere-svg/PROOFRAIL"
    ci_run_id = "9988776655"
    artifact_id = "44556677"
    start_dt = datetime.now(UTC) - timedelta(minutes=3)
    end_dt = datetime.now(UTC)

    aws_ev = verify_aws_target_resources(
        target_host="https://bench.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        execution_started_at=start_dt,
        execution_finished_at=end_dt,
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="c6i.xlarge"),
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    meta = {
        "ec2_instance_id": "i-0123456789abcdef0",
        "instance_type": "c6i.xlarge",
        "rds_cluster_id": "proofrail-aurora-staging",
        "database_configuration": aws_ev["rds"]["database_configuration"],
        "aws_region": "us-east-1",
        "target_host": "https://bench.proofrail.example.com",
        "ami_id": aws_ev["ec2"]["ami_id"],
        "target_os": aws_ev["ec2"]["target_os"],
        "target_os_status": aws_ev["ec2"]["target_os_status"],
        "target_os_source": aws_ev["ec2"]["target_os_source"],
        "runner_os": "Linux (Linux-6.8.0-1017-azure-x86_64-with-glibc2.39)",
        "run_id": f"gha-{ci_run_id}",
        "execution_started_at": start_dt.isoformat(),
        "execution_finished_at": end_dt.isoformat(),
        "timestamp": end_dt.isoformat(),
    }

    # 1. Workflow generates files inside benchmarks/results/
    results_dir = tmp_path / "workspace" / "benchmarks" / "results"
    results_dir.mkdir(parents=True)
    wf_csv = results_dir / "aws_c6i_run_stats.csv"
    wf_meta = results_dir / "aws_c6i_metadata.json"
    wf_ev = results_dir / "aws_resource_verification.json"

    with wf_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(
            f, fieldnames=["Name", "Request Count", "Failure Count", "95%", "Requests/s"]
        )
        w.writeheader()
        w.writerow(
            {
                "Name": "H-1 CEL c6i.xlarge",
                "Request Count": 1000,
                "Failure Count": 0,
                "95%": 1.2,
                "Requests/s": 350,
            }
        )
        w.writerow(
            {
                "Name": "H-2 propose ingress",
                "Request Count": 1500,
                "Failure Count": 0,
                "95%": 14.0,
                "Requests/s": 140,
            }
        )
        w.writerow(
            {
                "Name": "H-3 PgBouncer cluster",
                "Request Count": 3000,
                "Failure Count": 0,
                "95%": 24.0,
                "Requests/s": 280,
            }
        )
    wf_meta.write_text(json.dumps(meta), encoding="utf-8")
    wf_ev.write_text(json.dumps(aws_ev), encoding="utf-8")

    # 2. Package using actions/upload-artifact@v4 lowest common ancestor stripping (benchmarks/results -> ZIP root)
    uploaded_files = [wf_csv, wf_meta, wf_ev]
    common_root = results_dir
    raw_zip_path = tmp_path / "downloaded_raw" / "aws-c6i-benchmark-results.zip"
    raw_zip_path.parent.mkdir(parents=True)
    with zipfile.ZipFile(raw_zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for file_path in uploaded_files:
            zf.write(file_path, arcname=file_path.relative_to(common_root).as_posix())

    # 3. Extract uploaded ZIP into Job 2 directory
    extracted_dir = tmp_path / "extracted_raw"
    with zipfile.ZipFile(raw_zip_path, "r") as zf:
        assert sorted(zf.namelist()) == [
            "aws_c6i_metadata.json",
            "aws_c6i_run_stats.csv",
            "aws_resource_verification.json",
        ]
        zf.extractall(extracted_dir)

    raw_zip_bytes = raw_zip_path.read_bytes()
    raw_zip_sha = hashlib.sha256(raw_zip_bytes).hexdigest()

    manifest, sig = build_detached_provenance(
        repository=repo,
        workflow=".github/workflows/aws-benchmarks.yml",
        event="workflow_dispatch",
        job_name="aws-c6i-aurora-benchmarks",
        ci_run_id=ci_run_id,
        artifact_id=artifact_id,
        artifact_name="aws-c6i-benchmark-results",
        artifact_url=f"https://github.com/{repo}/actions/runs/{ci_run_id}/artifacts/{artifact_id}",
        artifact_zip_sha256=raw_zip_sha,
        csv_path=extracted_dir / "aws_c6i_run_stats.csv",
        metadata_path=extracted_dir / "aws_c6i_metadata.json",
        aws_evidence_path=extracted_dir / "aws_resource_verification.json",
        artifact_zip_path=raw_zip_path,
        key_version="aws-kms-v1",
        sign_digest_fn=lambda d: f"ed25519:{priv.sign(d.encode('utf-8')).hex()}",
        recorded_at=end_dt,
    )
    assert manifest["artifact_member_path"] == "aws_c6i_run_stats.csv"
    assert manifest["artifact_metadata_path"] == "aws_c6i_metadata.json"
    assert manifest["artifact_aws_evidence_path"] == "aws_resource_verification.json"

    det_dir = tmp_path / "detached_roundtrip"
    det_dir.mkdir()
    prov_p = det_dir / "aws_c6i_detached_provenance.json"
    sig_p = det_dir / "aws_c6i_detached_provenance.sig"
    prov_p.write_text(json.dumps(manifest), encoding="utf-8")
    sig_p.write_text(sig + "\n", encoding="utf-8")

    def _serve(zip_payload: bytes) -> httpx.Client:
        zip_hash = hashlib.sha256(zip_payload).hexdigest()

        def _handler(req: httpx.Request) -> httpx.Response:
            if req.url.path.endswith(f"/actions/runs/{ci_run_id}"):
                return httpx.Response(
                    200,
                    json={
                        "id": int(ci_run_id),
                        "repository": {"full_name": repo},
                        "path": ".github/workflows/aws-benchmarks.yml",
                        "name": "PROOFRAIL AWS Cloud Benchmarks",
                        "event": "workflow_dispatch",
                        "status": "completed",
                        "conclusion": "success",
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
                                "id": int(artifact_id),
                                "name": "aws-c6i-benchmark-results",
                                "expired": False,
                                "digest": f"sha256:{zip_hash}",
                                "workflow_run": {"id": int(ci_run_id)},
                                "archive_download_url": f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact_id}/zip",
                            }
                        ]
                    },
                )
            if req.url.path.endswith("/zip"):
                return httpx.Response(200, content=zip_payload)
            return httpx.Response(404)

        return httpx.Client(transport=httpx.MockTransport(_handler))

    gh = _serve(raw_zip_bytes)
    res_ok = verify_aws_benchmarks(
        provenance_path=prov_p,
        signature_path=sig_p,
        trusted_public_keys=trusted,
        http_client=gh,
    )
    gh.close()
    assert res_ok["status"] == "PASSED"
    assert res_ok["provenance"]["csv_sha256"] == hashlib.sha256(wf_csv.read_bytes()).hexdigest()
    assert (
        res_ok["provenance"]["metadata_sha256"] == hashlib.sha256(wf_meta.read_bytes()).hexdigest()
    )
    assert (
        res_ok["provenance"]["aws_evidence_sha256"]
        == hashlib.sha256(wf_ev.read_bytes()).hexdigest()
    )

    # Negative check A: provenance claiming non-existent benchmarks/results/* paths when ZIP has flat root members
    bad_rel_manifest = dict(manifest)
    bad_rel_manifest["artifact_member_path"] = "benchmarks/results/aws_c6i_run_stats.csv"
    bad_rel_prov = det_dir / "bad_rel.json"
    bad_rel_prov.write_text(json.dumps(bad_rel_manifest), encoding="utf-8")
    gh = _serve(raw_zip_bytes)
    assert (
        verify_aws_benchmarks(
            provenance_path=bad_rel_prov,
            signature_path=sig_p,
            trusted_public_keys=trusted,
            http_client=gh,
        )["status"]
        == "FAILED"
    )
    gh.close()

    # Negative checks B: duplicate, missing, renamed, unexpected ZIP members
    dup_buf = io.BytesIO()
    with zipfile.ZipFile(dup_buf, "w") as zf:
        zf.writestr("aws_c6i_run_stats.csv", wf_csv.read_bytes())
        with pytest.warns(UserWarning, match="Duplicate name"):
            zf.writestr("aws_c6i_run_stats.csv", wf_csv.read_bytes())
        zf.writestr("aws_c6i_metadata.json", wf_meta.read_bytes())
        zf.writestr("aws_resource_verification.json", wf_ev.read_bytes())

    bad_zips = [
        (
            "missing_member",
            _zip_bytes(
                {
                    "aws_c6i_run_stats.csv": wf_csv.read_bytes(),
                    "aws_c6i_metadata.json": wf_meta.read_bytes(),
                }
            ),
        ),
        (
            "renamed_member",
            _zip_bytes(
                {
                    "renamed.csv": wf_csv.read_bytes(),
                    "aws_c6i_metadata.json": wf_meta.read_bytes(),
                    "aws_resource_verification.json": wf_ev.read_bytes(),
                }
            ),
        ),
        (
            "unexpected_extra",
            _zip_bytes(
                {
                    "aws_c6i_run_stats.csv": wf_csv.read_bytes(),
                    "aws_c6i_metadata.json": wf_meta.read_bytes(),
                    "aws_resource_verification.json": wf_ev.read_bytes(),
                    "surprise.txt": b"hi",
                }
            ),
        ),
        ("duplicate_member", dup_buf.getvalue()),
    ]
    for label, z_payload in bad_zips:
        bad_zip_path = det_dir / f"{label}.zip"
        bad_zip_path.write_bytes(z_payload)
        m_bad, s_bad = build_detached_provenance(
            repository=repo,
            workflow=".github/workflows/aws-benchmarks.yml",
            event="workflow_dispatch",
            job_name="aws-c6i-aurora-benchmarks",
            ci_run_id=ci_run_id,
            artifact_id=artifact_id,
            artifact_name="aws-c6i-benchmark-results",
            artifact_url=f"https://github.com/{repo}/actions/runs/{ci_run_id}/artifacts/{artifact_id}",
            artifact_zip_sha256=hashlib.sha256(z_payload).hexdigest(),
            csv_path=extracted_dir / "aws_c6i_run_stats.csv",
            metadata_path=extracted_dir / "aws_c6i_metadata.json",
            aws_evidence_path=extracted_dir / "aws_resource_verification.json",
            key_version="aws-kms-v1",
            sign_digest_fn=lambda d: f"ed25519:{priv.sign(d.encode('utf-8')).hex()}",
            recorded_at=end_dt,
        )
        p_b = det_dir / f"{label}.json"
        s_b = det_dir / f"{label}.sig"
        p_b.write_text(json.dumps(m_bad), encoding="utf-8")
        s_b.write_text(s_bad + "\n", encoding="utf-8")
        gh = _serve(z_payload)
        res_bad = verify_aws_benchmarks(
            provenance_path=p_b,
            signature_path=s_b,
            trusted_public_keys=trusted,
            http_client=gh,
            zip_path=bad_zip_path,
        )
        gh.close()
        assert res_bad["status"] == "FAILED", f"Expected {label} ZIP to be rejected"


def test_p0_45_target_os_from_ec2_ami_or_ssm_and_unknown_fallback(tmp_path: Path) -> None:
    """Do not guess EC2 target OS from x86_64 architecture; use SSM/AMI or explicit unknown and keep runner_os separate."""
    priv, pub_pem = _ed25519_keypair()
    trusted = {"aws-kms-v1": pub_pem}
    start_dt = datetime.now(UTC) - timedelta(minutes=2)
    end_dt = datetime.now(UTC)

    # Generic AMI without SSM or Linux distro hints -> explicit unknown / UNVERIFIED
    generic_ec2 = _FakeEC2(
        instance_type="c6i.xlarge",
        ami_name="custom-golden-image",
        ami_description="Internal golden VM",
        platform_details="Linux/UNIX",
    )
    ev_unknown = verify_aws_target_resources(
        target_host="https://bench.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        execution_started_at=start_dt,
        execution_finished_at=end_dt,
        sts_client=_FakeSTS(),
        ec2_client=generic_ec2,
        rds_client=_FakeRDS(),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    assert ev_unknown["ec2"]["target_os"] == "unknown"
    assert ev_unknown["ec2"]["target_os_status"] == "UNVERIFIED"
    assert ev_unknown["ec2"]["target_os_source"] == "ec2_ami_generic_unverified"

    csv_p = tmp_path / "aws_c6i_run_stats.csv"
    csv_p.write_text(
        "Name,Request Count,Failure Count,95%,Requests/s\n"
        "H-1 CEL eval,1000,0,1.1,400\n"
        "H-2 propose ingress,1200,0,12.0,150\n"
        "H-3 PgBouncer cluster,2400,0,21.0,300\n",
        encoding="utf-8",
    )

    def _run_case(
        name: str,
        meta_dict: dict[str, Any],
        ev_dict: dict[str, Any],
        *,
        live_ssm: Any = None,
        live_ec2: Any = None,
    ) -> str:
        cdir = tmp_path / name
        cdir.mkdir()
        c = cdir / "aws_c6i_run_stats.csv"
        m = cdir / "aws_c6i_metadata.json"
        e = cdir / "aws_resource_verification.json"
        c.write_bytes(csv_p.read_bytes())
        m.write_text(json.dumps(meta_dict), encoding="utf-8")
        e.write_text(json.dumps(ev_dict), encoding="utf-8")
        z = cdir / "raw.zip"
        z.write_bytes(
            _zip_bytes(
                {
                    "aws_c6i_run_stats.csv": c.read_bytes(),
                    "aws_c6i_metadata.json": m.read_bytes(),
                    "aws_resource_verification.json": e.read_bytes(),
                }
            )
        )
        manifest, sig = build_detached_provenance(
            repository="romncihere-svg/PROOFRAIL",
            workflow=".github/workflows/aws-benchmarks.yml",
            event="workflow_dispatch",
            job_name="aws-c6i-aurora-benchmarks",
            ci_run_id="5544332211",
            artifact_id="11223344",
            artifact_name="aws-c6i-benchmark-results",
            artifact_url="https://github.com/romncihere-svg/PROOFRAIL/actions/runs/5544332211/artifacts/11223344",
            artifact_zip_sha256=hashlib.sha256(z.read_bytes()).hexdigest(),
            csv_path=c,
            metadata_path=m,
            aws_evidence_path=e,
            artifact_zip_path=z,
            key_version="aws-kms-v1",
            sign_digest_fn=lambda d: f"ed25519:{priv.sign(d.encode('utf-8')).hex()}",
            recorded_at=end_dt,
        )
        det = cdir / "det"
        det.mkdir()
        pp = det / "p.json"
        sp = det / "p.sig"
        pp.write_text(json.dumps(manifest), encoding="utf-8")
        sp.write_text(sig + "\n", encoding="utf-8")
        return verify_aws_benchmarks(
            provenance_path=pp,
            signature_path=sp,
            trusted_public_keys=trusted,
            zip_path=z,
            sts_client=_FakeSTS() if live_ssm is not None else None,
            ec2_client=live_ec2,
            rds_client=_FakeRDS() if live_ssm is not None else None,
            ssm_client=live_ssm,
            dns_resolver=(lambda _h: {"198.51.100.77"}) if live_ssm is not None else None,
        )["status"]

    base_meta = {
        "ec2_instance_id": "i-0123456789abcdef0",
        "instance_type": "c6i.xlarge",
        "rds_cluster_id": "proofrail-aurora-staging",
        "database_configuration": ev_unknown["rds"]["database_configuration"],
        "aws_region": "us-east-1",
        "target_host": "https://bench.proofrail.example.com",
        "target_os": "unknown",
        "target_os_status": "UNVERIFIED",
        "target_os_source": "ec2_ami_generic_unverified",
        "runner_os": "Linux (Ubuntu-24.04-x86_64)",
        "run_id": "gha-5544332211",
        "execution_started_at": start_dt.isoformat(),
        "execution_finished_at": end_dt.isoformat(),
        "timestamp": end_dt.isoformat(),
    }

    # Unknown OS cleanly allowed ONLY when marked unknown + UNVERIFIED and separate from runner_os
    assert _run_case("unknown_ok", base_meta, ev_unknown) == "PASSED"

    # Reject guessed Amazon Linux when status is UNVERIFIED
    guessed_ev = json.loads(json.dumps(ev_unknown))
    guessed_ev["ec2"]["target_os"] = "Amazon Linux"
    assert (
        _run_case("guessed_unverified", {**base_meta, "target_os": "Amazon Linux"}, guessed_ev)
        == "FAILED"
    )

    # Reject architecture-inferred source
    arch_ev = json.loads(json.dumps(ev_unknown))
    arch_ev["ec2"]["target_os"] = "Amazon Linux 2023"
    arch_ev["ec2"]["target_os_status"] = "VERIFIED"
    arch_ev["ec2"]["target_os_source"] = "architecture:x86_64"
    assert (
        _run_case(
            "arch_source",
            {
                **base_meta,
                "target_os": "Amazon Linux 2023",
                "target_os_status": "VERIFIED",
                "target_os_source": "architecture:x86_64",
            },
            arch_ev,
        )
        == "FAILED"
    )

    # Reject legacy conflated host_os field
    assert (
        _run_case(
            "legacy_host_os",
            {**base_meta, "host_os": "Amazon Linux / AWS EC2 (x86_64)"},
            ev_unknown,
        )
        == "FAILED"
    )

    # Reject live SSM OS mismatch against recorded artifact metadata (e.g. artifact claims AL2023 while live SSM says Ubuntu 22.04)
    al_ssm_ev = verify_aws_target_resources(
        target_host="https://bench.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        execution_started_at=start_dt,
        execution_finished_at=end_dt,
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="c6i.xlarge"),
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(platform_name="Amazon Linux", platform_version="2023"),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    al_meta = {
        **base_meta,
        "target_os": "Amazon Linux 2023",
        "target_os_status": "VERIFIED",
        "target_os_source": "ssm_instance_information",
    }
    assert (
        _run_case(
            "ssm_os_mismatch",
            al_meta,
            al_ssm_ev,
            live_ec2=_FakeEC2(instance_type="c6i.xlarge"),
            live_ssm=_FakeSSM(platform_name="Ubuntu", platform_version="22.04"),
        )
        == "FAILED"
    )
    # Authentic SSM-verified Ubuntu 22.04 EC2 target distinct from Ubuntu-24.04 GitHub runner passes
    ub_ssm_ev = verify_aws_target_resources(
        target_host="https://bench.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        execution_started_at=start_dt,
        execution_finished_at=end_dt,
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="c6i.xlarge"),
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(platform_name="Ubuntu", platform_version="22.04"),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    ub_meta = {
        **base_meta,
        "target_os": "Ubuntu 22.04",
        "target_os_status": "VERIFIED",
        "target_os_source": "ssm_instance_information",
    }
    assert (
        _run_case(
            "ssm_ubuntu_ok",
            ub_meta,
            ub_ssm_ev,
            live_ec2=_FakeEC2(instance_type="c6i.xlarge"),
            live_ssm=_FakeSSM(platform_name="Ubuntu", platform_version="22.04"),
        )
        == "PASSED"
    )


def test_p0_46_enforce_c6i_benchmark_identity(tmp_path: Path) -> None:
    """Enforce c6i.* EC2 instance family in AWS target verification, verifier checks, and CSV labels."""
    priv, pub_pem = _ed25519_keypair()
    trusted = {"aws-kms-v1": pub_pem}
    start_dt = datetime.now(UTC) - timedelta(minutes=2)
    end_dt = datetime.now(UTC)

    for bad_type in ("m6i.xlarge", "t3.xlarge", "r6i.large", "c5.xlarge", "c7i.xlarge"):
        with pytest.raises(ValueError, match="c6i"):
            verify_aws_target_resources(
                target_host="https://bench.proofrail.example.com",
                ec2_instance_id="i-0123456789abcdef0",
                rds_cluster_id="proofrail-aurora-staging",
                aws_region="us-east-1",
                require_c6i=True,
                sts_client=_FakeSTS(),
                ec2_client=_FakeEC2(instance_type=bad_type),
                rds_client=_FakeRDS(),
                ssm_client=_FakeSSM(),
                dns_resolver=lambda _h: {"198.51.100.77"},
            )

    # Even if require_c6i=False created evidence for m6i.xlarge, verify_aws_benchmarks rejects it for aws_c6i_aurora_benchmarks
    non_c6i_ev = verify_aws_target_resources(
        target_host="https://bench.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        require_c6i=False,
        execution_started_at=start_dt,
        execution_finished_at=end_dt,
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="m6i.xlarge"),
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    non_c6i_meta = {
        "ec2_instance_id": "i-0123456789abcdef0",
        "instance_type": "m6i.xlarge",
        "rds_cluster_id": "proofrail-aurora-staging",
        "database_configuration": non_c6i_ev["rds"]["database_configuration"],
        "aws_region": "us-east-1",
        "target_host": "https://bench.proofrail.example.com",
        "target_os": non_c6i_ev["ec2"]["target_os"],
        "target_os_status": non_c6i_ev["ec2"]["target_os_status"],
        "target_os_source": non_c6i_ev["ec2"]["target_os_source"],
        "runner_os": "Linux (Ubuntu-24.04-x86_64)",
        "run_id": "gha-101010",
        "execution_started_at": start_dt.isoformat(),
        "execution_finished_at": end_dt.isoformat(),
        "timestamp": end_dt.isoformat(),
    }
    c = tmp_path / "aws_c6i_run_stats.csv"
    m = tmp_path / "aws_c6i_metadata.json"
    e = tmp_path / "aws_resource_verification.json"
    c.write_text(
        "Name,Request Count,Failure Count,95%,Requests/s\n"
        "H-1 CEL m6i.xlarge,1000,0,1.1,400\n"
        "H-2 propose ingress,1200,0,12.0,150\n"
        "H-3 PgBouncer cluster,2400,0,21.0,300\n",
        encoding="utf-8",
    )
    m.write_text(json.dumps(non_c6i_meta), encoding="utf-8")
    e.write_text(json.dumps(non_c6i_ev), encoding="utf-8")
    z = tmp_path / "non_c6i.zip"
    z.write_bytes(
        _zip_bytes(
            {
                "aws_c6i_run_stats.csv": c.read_bytes(),
                "aws_c6i_metadata.json": m.read_bytes(),
                "aws_resource_verification.json": e.read_bytes(),
            }
        )
    )
    manifest, sig = build_detached_provenance(
        repository="romncihere-svg/PROOFRAIL",
        workflow=".github/workflows/aws-benchmarks.yml",
        event="workflow_dispatch",
        job_name="aws-c6i-aurora-benchmarks",
        ci_run_id="101010",
        artifact_id="202020",
        artifact_name="aws-c6i-benchmark-results",
        artifact_url="https://github.com/romncihere-svg/PROOFRAIL/actions/runs/101010/artifacts/202020",
        artifact_zip_sha256=hashlib.sha256(z.read_bytes()).hexdigest(),
        csv_path=c,
        metadata_path=m,
        aws_evidence_path=e,
        artifact_zip_path=z,
        key_version="aws-kms-v1",
        sign_digest_fn=lambda d: f"ed25519:{priv.sign(d.encode('utf-8')).hex()}",
        recorded_at=end_dt,
    )
    det = tmp_path / "det"
    det.mkdir()
    pp = det / "p.json"
    sp = det / "p.sig"
    pp.write_text(json.dumps(manifest), encoding="utf-8")
    sp.write_text(sig + "\n", encoding="utf-8")
    assert (
        verify_aws_benchmarks(
            provenance_path=pp, signature_path=sp, trusted_public_keys=trusted, zip_path=z
        )["status"]
        == "FAILED"
    )

    # Also reject misleading m6i.xlarge row inside CSV even when EC2 evidence is c6i.xlarge
    c6i_ev = verify_aws_target_resources(
        target_host="https://bench.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        require_c6i=True,
        execution_started_at=start_dt,
        execution_finished_at=end_dt,
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="c6i.xlarge"),
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    c6i_meta = {
        **non_c6i_meta,
        "instance_type": "c6i.xlarge",
    }
    m.write_text(json.dumps(c6i_meta), encoding="utf-8")
    e.write_text(json.dumps(c6i_ev), encoding="utf-8")
    z2 = tmp_path / "misleading_csv.zip"
    z2.write_bytes(
        _zip_bytes(
            {
                "aws_c6i_run_stats.csv": c.read_bytes(),
                "aws_c6i_metadata.json": m.read_bytes(),
                "aws_resource_verification.json": e.read_bytes(),
            }
        )
    )
    manifest2, sig2 = build_detached_provenance(
        repository="romncihere-svg/PROOFRAIL",
        workflow=".github/workflows/aws-benchmarks.yml",
        event="workflow_dispatch",
        job_name="aws-c6i-aurora-benchmarks",
        ci_run_id="101010",
        artifact_id="202020",
        artifact_name="aws-c6i-benchmark-results",
        artifact_url="https://github.com/romncihere-svg/PROOFRAIL/actions/runs/101010/artifacts/202020",
        artifact_zip_sha256=hashlib.sha256(z2.read_bytes()).hexdigest(),
        csv_path=c,
        metadata_path=m,
        aws_evidence_path=e,
        artifact_zip_path=z2,
        key_version="aws-kms-v1",
        sign_digest_fn=lambda d: f"ed25519:{priv.sign(d.encode('utf-8')).hex()}",
        recorded_at=end_dt,
    )
    pp2 = det / "p2.json"
    sp2 = det / "p2.sig"
    pp2.write_text(json.dumps(manifest2), encoding="utf-8")
    sp2.write_text(sig2 + "\n", encoding="utf-8")
    assert (
        verify_aws_benchmarks(
            provenance_path=pp2, signature_path=sp2, trusted_public_keys=trusted, zip_path=z2
        )["status"]
        == "FAILED"
    )


def test_p0_47_workflow_eliminates_all_context_interpolation_in_run_steps() -> None:
    """Static check proving zero ${{ ... }} interpolation inside any run: block in aws-benchmarks.yml."""
    root = Path(__file__).resolve().parent.parent.parent
    wf_raw = (root / ".github" / "workflows" / "aws-benchmarks.yml").read_text(encoding="utf-8")
    wf = yaml.safe_load(wf_raw)

    step_names_job1: list[str] = []
    for job_id, job_def in wf["jobs"].items():
        for idx, step in enumerate(job_def["steps"]):
            if job_id == "aws-c6i-aurora-benchmarks":
                step_names_job1.append(str(step.get("name") or step.get("uses") or idx))
            run_body = step.get("run")
            if run_body is not None:
                assert "${{" not in str(run_body), (
                    f"Direct GitHub context expression forbidden inside run: of {job_id} step {idx}"
                )
                assert "printenv" not in str(run_body)
                assert "set -x" not in str(run_body)

    # Validation step executes BEFORE Configure AWS credentials via GitHub OIDC
    val_idx = next(i for i, n in enumerate(step_names_job1) if "Validate workflow-dispatch" in n)
    oidc_idx = next(i for i, n in enumerate(step_names_job1) if "Configure AWS credentials" in n)
    assert val_idx < oidc_idx
    assert (
        wf["jobs"]["aws-c6i-aurora-benchmarks"]["steps"][oidc_idx]["with"]["mask-aws-account-id"]
        is True
    )

    # Step-level env mappings present and double-quoted in run: blocks
    val_step = wf["jobs"]["aws-c6i-aurora-benchmarks"]["steps"][val_idx]
    for env_var in (
        "TARGET_HOST",
        "AWS_REGION",
        "EC2_INSTANCE_ID",
        "RDS_CLUSTER_ID",
        "LOAD_BALANCER_ARN",
        "USERS",
        "RUN_TIME",
    ):
        assert env_var in val_step["env"]
        assert f'"${env_var}"' in val_step["run"]


def test_p0_47_workflow_input_validation_blocks_shell_injection_and_malformed_values(
    tmp_path: Path,
) -> None:
    """Reject injection payloads, shell metacharacters, newlines, and invalid formats cleanly."""
    valid = {
        "target_host": "https://bench.proofrail.example.com:8443",
        "aws_region": "us-east-1",
        "ec2_instance_id": "i-0123456789abcdef0",
        "rds_cluster_id": "proofrail-aurora-staging",
        "load_balancer_arn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/proofrail-alb/0123456789abcdef",
        "users": "64",
        "run_time": "5m",
    }
    parsed = validate_workflow_inputs(**valid)
    assert parsed["users"] == 64
    assert parsed["run_time_seconds"] == 300

    marker_file = tmp_path / "pwned_marker"
    injection_payloads = [
        f'"; touch {marker_file}; #',
        '"; echo INJECTION; #',
        "https://bench.example.com`id`",
        "https://bench.example.com$(id)",
        "us-east-1\necho INJECTION",
        "c6i|cat /etc/passwd",
        "64;id",
        "5m && whoami",
    ]
    for field in (
        "target_host",
        "aws_region",
        "ec2_instance_id",
        "rds_cluster_id",
        "load_balancer_arn",
        "users",
        "run_time",
    ):
        for payload in injection_payloads:
            bad = {**valid, field: payload}
            with pytest.raises(ValueError):
                validate_workflow_inputs(**bad)

    assert not marker_file.exists()

    # Reject semantic/format violations even without shell metacharacters
    invalid_cases = [
        ("target_host", "http://bench.proofrail.example.com"),
        ("target_host", "https://localhost:8443"),
        ("target_host", "https://user@bench.proofrail.example.com"),
        ("target_host", "https://bench.proofrail.example.com?q=1"),
        ("aws_region", "not-a-region"),
        ("aws_region", "US-EAST-1"),
        ("ec2_instance_id", "i-nothex12"),
        ("ec2_instance_id", "i-123"),
        ("ec2_instance_id", "i-0123456789abcdef0\n"),
        ("rds_cluster_id", "1starts-with-digit"),
        ("rds_cluster_id", "ends-with-hyphen-"),
        ("rds_cluster_id", "double--hyphen"),
        (
            "load_balancer_arn",
            "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/alb/0123456789abcdef",
        ),
        ("users", "0"),
        ("users", "-5"),
        ("users", "1001"),
        ("users", "64x"),
        ("run_time", "0s"),
        ("run_time", "61m"),
        ("run_time", "2h"),
        ("run_time", "5d"),
        ("run_time", "300"),
    ]
    for field, val in invalid_cases:
        with pytest.raises(ValueError, match="."):
            validate_workflow_inputs(**{**valid, field: val})

    # Verify CLI subprocess execution via quoted env vars treats payloads as inert data and exits 1
    root = Path(__file__).resolve().parent.parent.parent
    sub_env = {
        **os.environ,
        "TARGET_HOST": 'https://bench.proofrail.example.com"; echo INJECTION; #',
        "AWS_REGION": "us-east-1",
        "EC2_INSTANCE_ID": "i-0123456789abcdef0",
        "RDS_CLUSTER_ID": "proofrail-aurora-staging",
        "LOAD_BALANCER_ARN": "",
        "USERS": "64",
        "RUN_TIME": "5m",
    }
    proc = subprocess.run(
        [sys.executable, str(root / "scripts" / "aws_benchmark_provenance.py"), "validate-inputs"],
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "INJECTION" not in proc.stdout
    assert not marker_file.exists()

    # Also execute the actual workflow validate-inputs run: block under real bash with quoted "$VAR" expansion
    wf_yaml = yaml.safe_load(
        (root / ".github" / "workflows" / "aws-benchmarks.yml").read_text(encoding="utf-8")
    )
    val_run_script = next(
        s["run"]
        for s in wf_yaml["jobs"]["aws-c6i-aurora-benchmarks"]["steps"]
        if "Validate workflow-dispatch" in str(s.get("name") or "")
    )
    bash_candidates = [
        Path(r"C:\Program Files\Git\bin\bash.exe"),
        Path("/bin/bash"),
    ]
    bash_path = next((p for p in bash_candidates if p.exists()), None)
    if bash_path is not None:
        bash_env = {
            **sub_env,
            "PATH": f"{Path(sys.executable).parent}{os.pathsep}{sub_env.get('PATH', '')}",
            "TARGET_HOST": f'https://bench.example.com"; touch "{marker_file.as_posix()}"; #',
            "RUN_TIME": "`touch " + marker_file.as_posix() + "`",
        }
        bash_script = val_run_script.replace(
            "python scripts/aws_benchmark_provenance.py",
            f'"{Path(sys.executable).as_posix()}" "{(root / "scripts" / "aws_benchmark_provenance.py").as_posix()}"',
        )
        bash_proc = subprocess.run(
            [str(bash_path), "-euo", "pipefail", "-c", bash_script],
            cwd=str(root),
            env=bash_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert bash_proc.returncode != 0
        assert not marker_file.exists()


def test_p0_48_ssm_inventory_requires_online_ping_and_fresh_timestamp(tmp_path: Path) -> None:
    """Reject disconnected, missing-timestamp, naive, stale, or future SSM inventory; fallback safely."""
    priv, pub_pem = _ed25519_keypair()
    trusted = {"aws-kms-v1": pub_pem}
    ref_now = datetime.now(UTC)
    start_dt = ref_now - timedelta(minutes=2)
    end_dt = ref_now

    # 1. Online + fresh PingStatus & LastPingDateTime -> VERIFIED
    ev_online = verify_aws_target_resources(
        target_host="https://bench.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        execution_started_at=start_dt,
        execution_finished_at=end_dt,
        reference_now=ref_now,
        sts_client=_FakeSTS(),
        ec2_client=_FakeEC2(instance_type="c6i.xlarge"),
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(
            ping_status="Online",
            last_ping_date_time=ref_now - timedelta(minutes=2),
        ),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    assert ev_online["ec2"]["target_os"] == "Amazon Linux 2023"
    assert ev_online["ec2"]["target_os_status"] == "VERIFIED"
    assert ev_online["ec2"]["target_os_source"] == "ssm_instance_information"
    assert ev_online["ec2"]["ssm_ping_status"] == "Online"
    assert (
        ev_online["ec2"]["target_os_inventory_timestamp"]
        == (ref_now - timedelta(minutes=2)).isoformat()
    )

    # 2. Disconnected, stale, missing, naive, and future SSM cases -> fallback unknown/UNVERIFIED on generic AMI
    generic_ec2 = _FakeEC2(
        instance_type="c6i.xlarge",
        ami_name="al2023-custom",
        ami_description="Generic image",
        platform_details="Linux/UNIX",
    )
    bad_ssm_cases = [
        ("ConnectionLost", ref_now - timedelta(seconds=10), "ssm_ping_status_ConnectionLost"),
        ("Inactive", ref_now - timedelta(seconds=10), "ssm_ping_status_Inactive"),
        (
            "Online",
            ref_now - timedelta(seconds=SSM_INVENTORY_MAX_AGE_SECONDS + 120),
            "ssm_stale_last_ping",
        ),
        ("Online", None, "ssm_missing_or_invalid_last_ping"),
        ("Online", datetime(2026, 11, 27, 12, 0, 0), "ssm_missing_or_invalid_last_ping"),
        ("Online", ref_now + timedelta(minutes=10), "ssm_future_last_ping"),
    ]
    for ping_st, ping_ts, expected_reason in bad_ssm_cases:
        ev = verify_aws_target_resources(
            target_host="https://bench.proofrail.example.com",
            ec2_instance_id="i-0123456789abcdef0",
            rds_cluster_id="proofrail-aurora-staging",
            aws_region="us-east-1",
            execution_started_at=start_dt,
            execution_finished_at=end_dt,
            reference_now=ref_now,
            sts_client=_FakeSTS(),
            ec2_client=generic_ec2,
            rds_client=_FakeRDS(),
            ssm_client=_FakeSSM(ping_status=ping_st, last_ping_date_time=ping_ts),
            dns_resolver=lambda _h: {"198.51.100.77"},
        )
        assert ev["ec2"]["target_os"] == "unknown", f"Expected unknown for {expected_reason}"
        assert ev["ec2"]["target_os_status"] == "UNVERIFIED"
        assert ev["ec2"]["ssm_rejection_reason"] == expected_reason

    # 3. Stale SSM + explicit EC2 RHEL AMI platform falls back to VERIFIED_AMI_PLATFORM (never stale SSM string)
    rhel_ec2 = _FakeEC2(
        instance_type="c6i.xlarge",
        ami_name="RHEL-9.4_HVM",
        ami_description="Red Hat Enterprise Linux 9.4",
        platform_details="Red Hat Enterprise Linux",
    )
    ev_rhel = verify_aws_target_resources(
        target_host="https://bench.proofrail.example.com",
        ec2_instance_id="i-0123456789abcdef0",
        rds_cluster_id="proofrail-aurora-staging",
        aws_region="us-east-1",
        execution_started_at=start_dt,
        execution_finished_at=end_dt,
        reference_now=ref_now,
        sts_client=_FakeSTS(),
        ec2_client=rhel_ec2,
        rds_client=_FakeRDS(),
        ssm_client=_FakeSSM(
            platform_name="Ubuntu",
            platform_version="20.04",
            ping_status="ConnectionLost",
            last_ping_date_time=ref_now - timedelta(hours=3),
        ),
        dns_resolver=lambda _h: {"198.51.100.77"},
    )
    assert ev_rhel["ec2"]["target_os"] == "Red Hat Enterprise Linux"
    assert ev_rhel["ec2"]["target_os_status"] == "VERIFIED_AMI_PLATFORM"
    assert ev_rhel["ec2"]["target_os_source"] == "ec2_describe_images"
    assert ev_rhel["ec2"]["ssm_rejection_reason"] == "ssm_ping_status_ConnectionLost"

    # 4. Offline verifier verify_aws_benchmarks rejects forged/stale/disconnected SSM VERIFIED evidence
    csv_text = (
        "Name,Request Count,Failure Count,95%,Requests/s\n"
        "H-1 CEL eval,1000,0,1.1,400\n"
        "H-2 propose ingress,1200,0,12.0,150\n"
        "H-3 PgBouncer cluster,2400,0,21.0,300\n"
    )
    for idx, mutator in enumerate(
        [
            lambda e: e["ec2"].__setitem__("ssm_ping_status", "ConnectionLost"),
            lambda e: e["ec2"].__setitem__(
                "target_os_inventory_timestamp", (ref_now - timedelta(hours=2)).isoformat()
            ),
            lambda e: e["ec2"].__setitem__(
                "target_os_inventory_timestamp", (ref_now + timedelta(minutes=15)).isoformat()
            ),
            lambda e: e["ec2"].pop("target_os_inventory_timestamp", None),
        ]
    ):
        cdir = tmp_path / f"bad_ssm_{idx}"
        cdir.mkdir()
        forged_ev = json.loads(json.dumps(ev_online))
        forged_ev["verified_at"] = ref_now.isoformat()
        mutator(forged_ev)
        if idx == 3:
            forged_ev["ec2"].pop("ssm_last_ping_at", None)
        meta_obj = {
            "ec2_instance_id": "i-0123456789abcdef0",
            "instance_type": "c6i.xlarge",
            "rds_cluster_id": "proofrail-aurora-staging",
            "database_configuration": forged_ev["rds"]["database_configuration"],
            "aws_region": "us-east-1",
            "target_host": "https://bench.proofrail.example.com",
            "target_os": forged_ev["ec2"]["target_os"],
            "target_os_status": forged_ev["ec2"]["target_os_status"],
            "target_os_source": forged_ev["ec2"]["target_os_source"],
            "runner_os": "Linux (Ubuntu-24.04-x86_64)",
            "run_id": "gha-484848",
            "execution_started_at": start_dt.isoformat(),
            "execution_finished_at": end_dt.isoformat(),
            "timestamp": end_dt.isoformat(),
        }
        c = cdir / "aws_c6i_run_stats.csv"
        m = cdir / "aws_c6i_metadata.json"
        e = cdir / "aws_resource_verification.json"
        c.write_text(csv_text, encoding="utf-8")
        m.write_text(json.dumps(meta_obj), encoding="utf-8")
        e.write_text(json.dumps(forged_ev), encoding="utf-8")
        z = cdir / "raw.zip"
        z.write_bytes(
            _zip_bytes(
                {
                    "aws_c6i_run_stats.csv": c.read_bytes(),
                    "aws_c6i_metadata.json": m.read_bytes(),
                    "aws_resource_verification.json": e.read_bytes(),
                }
            )
        )
        manifest, sig = build_detached_provenance(
            repository="romncihere-svg/PROOFRAIL",
            workflow=".github/workflows/aws-benchmarks.yml",
            event="workflow_dispatch",
            job_name="aws-c6i-aurora-benchmarks",
            ci_run_id="484848",
            artifact_id="998877",
            artifact_name="aws-c6i-benchmark-results",
            artifact_url="https://github.com/romncihere-svg/PROOFRAIL/actions/runs/484848/artifacts/998877",
            artifact_zip_sha256=hashlib.sha256(z.read_bytes()).hexdigest(),
            csv_path=c,
            metadata_path=m,
            aws_evidence_path=e,
            artifact_zip_path=z,
            key_version="aws-kms-v1",
            sign_digest_fn=lambda d: f"ed25519:{priv.sign(d.encode('utf-8')).hex()}",
            recorded_at=end_dt,
        )
        pp = cdir / "p.json"
        sp = cdir / "p.sig"
        pp.write_text(json.dumps(manifest), encoding="utf-8")
        sp.write_text(sig + "\n", encoding="utf-8")
        assert (
            verify_aws_benchmarks(
                provenance_path=pp,
                signature_path=sp,
                trusted_public_keys=trusted,
                zip_path=z,
                now=ref_now,
            )["status"]
            == "FAILED"
        )
