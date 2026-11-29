"""AWS benchmark resource authentication and detached provenance builder (P0-43..P0-46).

Establishes real AWS EC2 compute (`c6i.*` family enforced), EC2 AMI + SSM OS inventory
without guessing OS from architecture, RDS Aurora PostgreSQL database, endpoint-to-target
binding, and post-upload detached Ed25519 provenance bound to exact ZIP archive members.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import sys
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from proofrail.core.config import get_settings
from proofrail.evidence.signers import ExternalHttpKmsEvidenceSigner, verify_ed25519_signature
from proofrail.idempotency.jcs import blake3_hash, jcs_canonicalize_bytes

AWS_INSTANCE_ID_RE = re.compile(r"\Ai-[0-9a-f]{8,17}\Z")
AWS_REGION_RE = re.compile(r"\A[a-z]{2}-[a-z-]+-\d+\Z")
AWS_EC2_TYPE_RE = re.compile(
    r"\A[a-z][a-z0-9-]*\.(?:nano|micro|small|medium|large|[0-9]*xlarge|metal(?:-[0-9]+xl)?)\Z"
)
AWS_C6I_INSTANCE_RE = re.compile(
    r"\Ac6i\.(?:large|xlarge|2xlarge|4xlarge|8xlarge|12xlarge|16xlarge|24xlarge|32xlarge|metal)\Z"
)
RDS_CLUSTER_ID_RE = re.compile(r"\A[a-z][a-z0-9-]{0,62}\Z")
ELBV2_ARN_RE = re.compile(
    r"\Aarn:aws:elasticloadbalancing:[a-z]{2}-[a-z-]+-\d+:\d{12}:loadbalancer/(?:app|net|gateway)/[A-Za-z0-9-]+/[0-9a-f]{16}\Z"
)
LOCUST_DURATION_RE = re.compile(r"\A(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?\Z")
HOSTNAME_RE = re.compile(
    r"\A(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z"
)
SHELL_META_RE = re.compile(r"[;&|`$<>\\(){}\[\]!~*?'\"\n\r\x00]")
MAX_BENCHMARK_USERS = 1000
MAX_RUN_TIME_SECONDS = 3600
SSM_INVENTORY_MAX_AGE_SECONDS = 900
SSM_INVENTORY_FUTURE_SKEW_SECONDS = 300
RUNNER_MARKERS = (
    "runnervm",
    "github-hosted",
    "fv-az",
    "hostedtoolcache",
    "actions-runner",
    "standard_d",
    "standard_e",
    "local",
    "workstation",
    "windows",
)

DnsResolver = Callable[[str], set[str]]


def _default_dns_resolver(hostname: str) -> set[str]:
    infos = socket.getaddrinfo(hostname, None)
    return {str(item[4][0]) for item in infos if item and item[4]}


def redact_aws_arn(arn: str) -> str:
    """Redact AWS account digits inside STS/IAM/ELB/RDS ARNs while keeping resource identity."""
    return re.sub(r":(\d{12}):", ":[REDACTED_ACCOUNT]:", arn)


def _ensure_safe_single_line(field_name: str, value: Any, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{field_name} contains prohibited control or newline characters.")
    if value != value.strip() or any(ch.isspace() for ch in value):
        raise ValueError(
            f"{field_name} contains prohibited leading, trailing, or inline whitespace."
        )
    if SHELL_META_RE.search(value):
        raise ValueError(f"{field_name} contains prohibited shell metacharacters.")
    if not allow_empty and not value:
        raise ValueError(f"{field_name} must not be empty.")
    return value


def parse_duration_seconds(value: str) -> int:
    """Parse Locust --run-time duration (e.g. 30s, 5m, 1h, 1h30m) and enforce MAX_RUN_TIME_SECONDS."""
    clean = _ensure_safe_single_line("run_time", value)
    m = LOCUST_DURATION_RE.fullmatch(clean)
    if m is None or not any(m.groups()):
        raise ValueError(
            f"Invalid Locust run_time '{clean}' (expected formats like '30s', '5m', '1h', up to {MAX_RUN_TIME_SECONDS}s)."
        )
    hours = int(m.group(1) or 0)
    minutes = int(m.group(2) or 0)
    seconds = int(m.group(3) or 0)
    total = hours * 3600 + minutes * 60 + seconds
    if total < 1 or total > MAX_RUN_TIME_SECONDS:
        raise ValueError(
            f"run_time '{clean}' ({total}s) must be between 1s and {MAX_RUN_TIME_SECONDS}s."
        )
    return total


def validate_workflow_inputs(
    *,
    target_host: str,
    aws_region: str,
    ec2_instance_id: str,
    rds_cluster_id: str,
    load_balancer_arn: str = "",
    users: str | int = "64",
    run_time: str = "5m",
) -> dict[str, Any]:
    """Strictly validate all GitHub workflow_dispatch benchmark inputs before shell or AWS use."""
    clean_host = _ensure_safe_single_line("target_host", target_host)
    parsed = urlparse(clean_host)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError(f"target_host must be an HTTPS URL without userinfo (got '{clean_host}').")
    if parsed.query or parsed.fragment:
        raise ValueError("target_host must not include query strings or URL fragments.")
    hostname = (parsed.hostname or "").lower()
    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False
    if not is_ip and not HOSTNAME_RE.fullmatch(hostname):
        raise ValueError(f"Invalid target_host hostname '{hostname}'.")
    if any(
        tok in hostname for tok in ("localhost", "127.0.0.1", "mock", "sample", *RUNNER_MARKERS)
    ):
        raise ValueError(f"Rejected non-cloud benchmark target_host '{clean_host}'.")
    try:
        port = parsed.port
    except ValueError as err:
        raise ValueError(f"Invalid port in target_host '{clean_host}'.") from err
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"target_host port {port} out of range 1..65535.")

    clean_region = _ensure_safe_single_line("aws_region", aws_region)
    if not AWS_REGION_RE.fullmatch(clean_region):
        raise ValueError(f"Invalid AWS region '{aws_region}'.")

    clean_ec2 = _ensure_safe_single_line("ec2_instance_id", ec2_instance_id)
    if not AWS_INSTANCE_ID_RE.fullmatch(clean_ec2):
        raise ValueError(f"Invalid AWS EC2 instance ID '{ec2_instance_id}'.")

    clean_rds = _ensure_safe_single_line("rds_cluster_id", rds_cluster_id)
    if (
        not RDS_CLUSTER_ID_RE.fullmatch(clean_rds)
        or clean_rds.endswith("-")
        or "--" in clean_rds
        or any(tok in clean_rds.lower() for tok in RUNNER_MARKERS)
    ):
        raise ValueError(f"Invalid AWS RDS cluster identifier '{rds_cluster_id}'.")

    clean_lb = _ensure_safe_single_line("load_balancer_arn", load_balancer_arn, allow_empty=True)
    if clean_lb:
        if not ELBV2_ARN_RE.fullmatch(clean_lb):
            raise ValueError(f"Invalid ELBv2 load_balancer_arn '{load_balancer_arn}'.")
        lb_region = clean_lb.split(":", 5)[3]
        if lb_region != clean_region:
            raise ValueError(
                f"load_balancer_arn region '{lb_region}' does not match aws_region '{clean_region}'."
            )

    users_raw = str(users) if isinstance(users, int) and not isinstance(users, bool) else users
    clean_users = _ensure_safe_single_line("users", users_raw)
    if not re.fullmatch(r"\A[1-9][0-9]*\Z", clean_users):
        raise ValueError(f"users must be a positive integer (got '{users_raw}').")
    users_int = int(clean_users)
    if users_int < 1 or users_int > MAX_BENCHMARK_USERS:
        raise ValueError(f"users {users_int} must be between 1 and {MAX_BENCHMARK_USERS}.")

    run_time_seconds = parse_duration_seconds(run_time)
    return {
        "target_host": clean_host,
        "aws_region": clean_region,
        "ec2_instance_id": clean_ec2,
        "rds_cluster_id": clean_rds,
        "load_balancer_arn": clean_lb,
        "users": users_int,
        "run_time": run_time,
        "run_time_seconds": run_time_seconds,
    }


def _parse_aws_timestamp(raw: Any) -> datetime | None:
    if isinstance(raw, datetime):
        return raw.astimezone(UTC) if raw.tzinfo is not None else None
    if isinstance(raw, str) and raw.strip():
        try:
            dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        return dt.astimezone(UTC) if dt.tzinfo is not None else None
    return None


def _resolve_target_os_evidence(
    *,
    clean_ec2_id: str,
    inst: dict[str, Any],
    ec2: Any,
    ssm_client: Any,
    clean_region: str,
    reference_now: datetime | None = None,
) -> dict[str, Any]:
    """Establish target OS from fresh online SSM inventory or explicit AMI API; never infer from arch."""
    ref_now = reference_now.astimezone(UTC) if reference_now is not None else datetime.now(UTC)
    image_id = str(inst.get("ImageId") or "").strip()
    platform_field = str(inst.get("Platform") or "").strip()
    platform_details = str(inst.get("PlatformDetails") or "").strip()

    ami_name = ""
    ami_platform_details = platform_details
    if image_id:
        try:
            img_resp = ec2.describe_images(ImageIds=[image_id])
            imgs = img_resp.get("Images") or []
            if imgs:
                ami_name = str(imgs[0].get("Name") or "").strip()
                ami_platform_details = str(
                    imgs[0].get("PlatformDetails") or ami_platform_details
                ).strip()
                if not platform_field:
                    platform_field = str(imgs[0].get("Platform") or "").strip()
        except (BotoCoreError, ClientError):
            pass

    ssm_name = ""
    ssm_version = ""
    ssm_type = ""
    ping_status = ""
    last_ping_dt: datetime | None = None
    ssm_rejection_reason: str | None = None
    ssm = ssm_client
    if ssm is None:
        try:
            ssm = boto3.client("ssm", region_name=clean_region)
        except Exception:
            ssm = None
    if ssm is None:
        ssm_rejection_reason = "ssm_client_unavailable"
    else:
        try:
            ssm_resp = ssm.describe_instance_information(
                Filters=[{"Key": "InstanceIds", "Values": [clean_ec2_id]}]
            )
            info_list = ssm_resp.get("InstanceInformationList") or []
            rec = next((x for x in info_list if x.get("InstanceId") == clean_ec2_id), None)
            if rec is None:
                ssm_rejection_reason = "ssm_instance_not_registered"
            else:
                ping_status = str(rec.get("PingStatus") or "").strip()
                last_ping_dt = _parse_aws_timestamp(rec.get("LastPingDateTime"))
                ssm_name = str(rec.get("PlatformName") or "").strip()
                ssm_version = str(rec.get("PlatformVersion") or "").strip()
                ssm_type = str(rec.get("PlatformType") or "").strip()
                if ping_status != "Online":
                    ssm_rejection_reason = f"ssm_ping_status_{ping_status or 'missing'}"
                elif last_ping_dt is None:
                    ssm_rejection_reason = "ssm_missing_or_invalid_last_ping"
                else:
                    age_sec = (ref_now - last_ping_dt).total_seconds()
                    if age_sec < -SSM_INVENTORY_FUTURE_SKEW_SECONDS:
                        ssm_rejection_reason = "ssm_future_last_ping"
                    elif age_sec > SSM_INVENTORY_MAX_AGE_SECONDS:
                        ssm_rejection_reason = "ssm_stale_last_ping"
                    elif not ssm_name:
                        ssm_rejection_reason = "ssm_missing_platform_name"
                    else:
                        target_os = f"{ssm_name} {ssm_version}".strip()
                        inv_iso = last_ping_dt.isoformat()
                        return {
                            "target_os": target_os,
                            "target_os_status": "VERIFIED",
                            "target_os_source": "ssm_instance_information",
                            "target_os_inventory_timestamp": inv_iso,
                            "ssm_ping_status": ping_status,
                            "ssm_last_ping_at": inv_iso,
                            "ssm_inventory_age_seconds": round(age_sec, 3),
                            "ssm_inventory_max_age_seconds": SSM_INVENTORY_MAX_AGE_SECONDS,
                            "target_platform_type": ssm_type or platform_field or "Linux",
                            "ami_id": image_id or "unknown",
                            "ami_name": ami_name or "unknown",
                            "ami_platform_details": ami_platform_details or "unknown",
                        }
        except (BotoCoreError, ClientError):
            ssm_rejection_reason = "ssm_api_error"

    ssm_diag: dict[str, Any] = {
        "ssm_ping_status": ping_status or "unavailable",
        "ssm_last_ping_at": last_ping_dt.isoformat() if last_ping_dt else None,
        "ssm_inventory_max_age_seconds": SSM_INVENTORY_MAX_AGE_SECONDS,
        "ssm_rejection_reason": ssm_rejection_reason or "unverified",
    }

    # Explicit non-generic AMI OS (e.g., Windows / RHEL / SUSE reported explicitly in PlatformDetails)
    low_details = ami_platform_details.lower()
    if platform_field.lower() == "windows" or "red hat" in low_details or "suse" in low_details:
        return {
            "target_os": ami_platform_details or platform_field,
            "target_os_status": "VERIFIED_AMI_PLATFORM",
            "target_os_source": "ec2_describe_images",
            "target_os_inventory_timestamp": ref_now.isoformat(),
            **ssm_diag,
            "target_platform_type": platform_field or "Linux/UNIX",
            "ami_id": image_id or "unknown",
            "ami_name": ami_name or "unknown",
            "ami_platform_details": ami_platform_details or "unknown",
        }

    # Generic Linux/UNIX without fresh online SSM inventory cannot establish exact distribution
    return {
        "target_os": "unknown",
        "target_os_status": "UNVERIFIED",
        "target_os_source": "ec2_ami_generic_unverified" if image_id else "unavailable",
        "target_os_inventory_timestamp": (
            last_ping_dt.isoformat() if last_ping_dt is not None else ref_now.isoformat()
        ),
        **ssm_diag,
        "target_platform_type": platform_field or ami_platform_details or "unknown",
        "ami_id": image_id or "unknown",
        "ami_name": ami_name or "unknown",
        "ami_platform_details": ami_platform_details or "unknown",
    }


def verify_aws_target_resources(
    *,
    target_host: str,
    ec2_instance_id: str,
    rds_cluster_id: str,
    aws_region: str,
    load_balancer_arn: str | None = None,
    execution_started_at: datetime | None = None,
    execution_finished_at: datetime | None = None,
    reference_now: datetime | None = None,
    require_c6i: bool = True,
    sts_client: Any = None,
    ec2_client: Any = None,
    rds_client: Any = None,
    elbv2_client: Any = None,
    ssm_client: Any = None,
    dns_resolver: DnsResolver | None = None,
) -> dict[str, Any]:
    """Authenticate AWS caller, query live EC2 + RDS + AMI/SSM APIs, and bind target_host."""
    validated = validate_workflow_inputs(
        target_host=target_host,
        aws_region=aws_region,
        ec2_instance_id=ec2_instance_id,
        rds_cluster_id=rds_cluster_id,
        load_balancer_arn=load_balancer_arn or "",
        users="64",
        run_time="5m",
    )
    target_host = validated["target_host"]
    parsed_host = urlparse(target_host)
    hostname = (parsed_host.hostname or "").strip().lower()
    clean_ec2_id = validated["ec2_instance_id"]
    clean_rds_id = validated["rds_cluster_id"]
    clean_region = validated["aws_region"]
    load_balancer_arn = validated["load_balancer_arn"] or None

    sts = sts_client or boto3.client("sts", region_name=clean_region)
    ec2 = ec2_client or boto3.client("ec2", region_name=clean_region)
    rds = rds_client or boto3.client("rds", region_name=clean_region)

    try:
        ident = sts.get_caller_identity()
        raw_arn = str(ident.get("Arn") or "")
        account_id = str(ident.get("Account") or "")
        if not raw_arn or not re.match(r"^\d{12}$", account_id):
            raise ValueError(
                "AWS STS get_caller_identity did not return a valid IAM/OIDC caller identity."
            )
    except (BotoCoreError, ClientError) as err:
        raise RuntimeError(f"AWS STS authentication check failed: {err}") from err

    try:
        ec2_resp = ec2.describe_instances(InstanceIds=[clean_ec2_id])
    except (BotoCoreError, ClientError) as err:
        raise RuntimeError(
            f"AWS EC2 describe_instances failed for '{clean_ec2_id}': {err}"
        ) from err

    reservations = ec2_resp.get("Reservations") or []
    instances = [inst for res in reservations for inst in (res.get("Instances") or [])]
    inst = next((i for i in instances if i.get("InstanceId") == clean_ec2_id), None)
    if inst is None:
        raise ValueError(f"EC2 instance '{clean_ec2_id}' not found in region '{clean_region}'.")

    inst_state = str((inst.get("State") or {}).get("Name") or "").lower()
    if inst_state != "running":
        raise ValueError(
            f"EC2 instance '{clean_ec2_id}' state is '{inst_state}' (expected 'running')."
        )

    inst_type = str(inst.get("InstanceType") or "").strip()
    if not AWS_EC2_TYPE_RE.match(inst_type):
        raise ValueError(
            f"EC2 instance '{clean_ec2_id}' returned invalid InstanceType '{inst_type}'."
        )
    if require_c6i and AWS_C6I_INSTANCE_RE.match(inst_type.lower()) is None:
        raise ValueError(
            f"AWS c6i benchmark workflow requires EC2 'c6i.*' instance family (authenticated instance is '{inst_type}')."
        )

    os_evidence = _resolve_target_os_evidence(
        clean_ec2_id=clean_ec2_id,
        inst=inst,
        ec2=ec2,
        ssm_client=ssm_client,
        clean_region=clean_region,
        reference_now=reference_now,
    )

    pub_ip = str(inst.get("PublicIpAddress") or "").strip()
    priv_ip = str(inst.get("PrivateIpAddress") or "").strip()
    pub_dns = str(inst.get("PublicDnsName") or "").strip().lower()
    priv_dns = str(inst.get("PrivateDnsName") or "").strip().lower()
    az = str((inst.get("Placement") or {}).get("AvailabilityZone") or "").strip()
    arch = str(inst.get("Architecture") or "").strip()

    resolver = dns_resolver or _default_dns_resolver
    binding_details: dict[str, Any]
    if load_balancer_arn:
        elbv2 = elbv2_client or boto3.client("elbv2", region_name=clean_region)
        try:
            lbs = (elbv2.describe_load_balancers(LoadBalancerArns=[load_balancer_arn])).get(
                "LoadBalancers"
            ) or []
            if not lbs:
                raise ValueError(f"LoadBalancer '{load_balancer_arn}' not found.")
            lb_dns = str(lbs[0].get("DNSName") or "").strip().lower()
            lb_ips = resolver(lb_dns) if lb_dns else set()
            host_ips: set[str] = set()
            try:
                ipaddress.ip_address(hostname)
                host_ips = {hostname}
            except ValueError:
                host_ips = resolver(hostname)
            if hostname != lb_dns and not (lb_ips and host_ips and lb_ips.intersection(host_ips)):
                raise ValueError(
                    f"target_host '{hostname}' does not resolve to authenticated LoadBalancer DNS '{lb_dns}'."
                )
            tgs = (elbv2.describe_target_groups(LoadBalancerArn=load_balancer_arn)).get(
                "TargetGroups"
            ) or []
            healthy_target_ids: set[str] = set()
            for tg in tgs:
                tg_arn = str(tg.get("TargetGroupArn") or "")
                if not tg_arn:
                    continue
                th = (elbv2.describe_target_health(TargetGroupArn=tg_arn)).get(
                    "TargetHealthDescriptions"
                ) or []
                for entry in th:
                    tid = str((entry.get("Target") or {}).get("Id") or "")
                    state = str((entry.get("TargetHealth") or {}).get("State") or "").lower()
                    if state == "healthy" and tid in {clean_ec2_id, priv_ip, pub_ip}:
                        healthy_target_ids.add(tid)
            if not healthy_target_ids:
                raise ValueError(
                    f"EC2 instance '{clean_ec2_id}' is not a healthy registered target behind LoadBalancer."
                )
            binding_details = {
                "mode": "elbv2_target_health",
                "load_balancer_arn": redact_aws_arn(load_balancer_arn),
                "load_balancer_dns": lb_dns,
                "healthy_targets": sorted(healthy_target_ids),
            }
        except (BotoCoreError, ClientError) as err:
            raise RuntimeError(f"AWS ELBv2 target verification failed: {err}") from err
    else:
        allowed_ips = {ip for ip in (pub_ip, priv_ip) if ip}
        allowed_dns = {d for d in (pub_dns, priv_dns) if d}
        try:
            ipaddress.ip_address(hostname)
            resolved_ips = {hostname}
        except ValueError:
            resolved_ips = resolver(hostname)
        matched_ips = sorted(allowed_ips.intersection(resolved_ips))
        if hostname not in allowed_dns and not matched_ips:
            raise ValueError(
                f"Benchmark endpoint '{hostname}' does not match authenticated EC2 instance '{clean_ec2_id}' "
                f"(DNS={sorted(allowed_dns)}, resolved={sorted(resolved_ips)}, instance_ips={sorted(allowed_ips)})."
            )
        binding_details = {
            "mode": "ec2_direct_endpoint",
            "matched_ips": matched_ips,
            "ec2_dns_names": sorted(allowed_dns),
        }

    try:
        rds_resp = rds.describe_db_clusters(DBClusterIdentifier=clean_rds_id)
    except (BotoCoreError, ClientError) as err:
        raise RuntimeError(
            f"AWS RDS describe_db_clusters failed for '{clean_rds_id}': {err}"
        ) from err

    clusters = rds_resp.get("DBClusters") or []
    cluster = next((c for c in clusters if c.get("DBClusterIdentifier") == clean_rds_id), None)
    if cluster is None:
        raise ValueError(f"Aurora cluster '{clean_rds_id}' not found in region '{clean_region}'.")

    cluster_status = str(cluster.get("Status") or "").lower()
    if cluster_status != "available":
        raise ValueError(
            f"Aurora cluster '{clean_rds_id}' status is '{cluster_status}' (expected 'available')."
        )
    engine = str(cluster.get("Engine") or "").strip().lower()
    engine_version = str(cluster.get("EngineVersion") or "").strip()
    if engine != "aurora-postgresql" or not engine_version:
        raise ValueError(
            f"RDS cluster '{clean_rds_id}' engine='{engine}' version='{engine_version}' must be 'aurora-postgresql'."
        )

    sv2_cfg = cluster.get("ServerlessV2ScalingConfiguration")
    member_ids = [
        str(m.get("DBInstanceIdentifier") or "")
        for m in (cluster.get("DBClusterMembers") or [])
        if m.get("DBInstanceIdentifier")
    ]
    member_classes: list[str] = []
    if member_ids:
        inst_resp = rds.describe_db_instances(
            Filters=[{"Name": "db-cluster-id", "Values": [clean_rds_id]}]
        )
        for db_inst in inst_resp.get("DBInstances") or []:
            cls = str(db_inst.get("DBInstanceClass") or "").strip()
            if cls:
                member_classes.append(cls)

    if isinstance(sv2_cfg, dict) and (
        sv2_cfg.get("MinCapacity") is not None or sv2_cfg.get("MaxCapacity") is not None
    ):
        min_acu = sv2_cfg.get("MinCapacity")
        max_acu = sv2_cfg.get("MaxCapacity")
        db_config_str = (
            f"Aurora PostgreSQL {engine_version} Serverless v2 ({min_acu}-{max_acu} ACU)"
        )
        capacity_info: dict[str, Any] = {
            "deployment_mode": "serverless_v2",
            "min_acu": min_acu,
            "max_acu": max_acu,
            "member_classes": sorted(set(member_classes)),
        }
    elif member_classes:
        db_config_str = f"Aurora PostgreSQL {engine_version} Provisioned ({','.join(sorted(set(member_classes)))})"
        capacity_info = {
            "deployment_mode": "provisioned",
            "member_classes": sorted(set(member_classes)),
        }
    else:
        raise ValueError(
            f"Aurora cluster '{clean_rds_id}' lacks ServerlessV2ScalingConfiguration and member DBInstanceClass details."
        )

    verified_at = datetime.now(UTC)
    exec_start = execution_started_at or verified_at
    exec_end = execution_finished_at or verified_at
    if exec_end < exec_start:
        raise ValueError("execution_finished_at cannot precede execution_started_at.")

    return {
        "verification_status": "VERIFIED",
        "aws_region": clean_region,
        "verified_at": verified_at.isoformat(),
        "execution_started_at": exec_start.isoformat(),
        "execution_finished_at": exec_end.isoformat(),
        "sts_caller": {
            "account_sha256": hashlib.sha256(account_id.encode("utf-8")).hexdigest()[:16],
            "arn": redact_aws_arn(raw_arn),
        },
        "target_host": target_host,
        "target_binding": binding_details,
        "ec2": {
            "instance_id": clean_ec2_id,
            "instance_type": inst_type,
            "state": inst_state,
            "availability_zone": az,
            "architecture": arch,
            "public_ip": pub_ip,
            "private_ip": priv_ip,
            "public_dns_name": pub_dns,
            "private_dns_name": priv_dns,
            **os_evidence,
        },
        "rds": {
            "cluster_identifier": clean_rds_id,
            "cluster_arn": redact_aws_arn(str(cluster.get("DBClusterArn") or "")),
            "engine": engine,
            "engine_version": engine_version,
            "status": cluster_status,
            "database_configuration": db_config_str,
            **capacity_info,
        },
    }


def resolve_actual_zip_member_map(zip_bytes: bytes) -> dict[str, str]:
    """Inspect real artifact ZIP members and map required benchmark roles to exact archive paths."""
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        raw_names = [info.filename for info in zf.infolist() if not info.is_dir()]

    if len(set(raw_names)) != len(raw_names):
        raise ValueError("Uploaded benchmark ZIP contains duplicate archive member names.")

    expected_basenames = {
        "csv": "aws_c6i_run_stats.csv",
        "metadata": "aws_c6i_metadata.json",
        "aws_evidence": "aws_resource_verification.json",
    }
    found: dict[str, str] = {}
    unexpected: list[str] = []

    for name in raw_names:
        norm = name.replace("\\", "/")
        if norm.startswith("/") or ".." in Path(norm).parts:
            raise ValueError(f"Unsafe archive member path '{name}'.")
        if "provenance" in norm.lower() or norm.lower().endswith(".sig"):
            raise ValueError(f"Circular provenance member rejected inside raw ZIP: '{name}'.")
        base = norm.rsplit("/", 1)[-1]
        matched_role = next((r for r, b in expected_basenames.items() if b == base), None)
        if matched_role is None:
            unexpected.append(norm)
            continue
        if matched_role in found:
            raise ValueError(f"Duplicate benchmark artifact file '{base}' inside ZIP.")
        found[matched_role] = norm

    if unexpected:
        raise ValueError(f"Unexpected archive member(s) inside raw benchmark ZIP: {unexpected}.")
    missing = sorted(set(expected_basenames) - set(found))
    if missing:
        raise ValueError(f"Missing expected archive member(s) inside raw benchmark ZIP: {missing}.")
    return found


def build_detached_provenance(
    *,
    repository: str,
    workflow: str,
    event: str,
    job_name: str,
    ci_run_id: str,
    artifact_id: str,
    artifact_name: str,
    artifact_url: str,
    artifact_zip_sha256: str,
    csv_path: Path,
    metadata_path: Path,
    aws_evidence_path: Path,
    key_version: str,
    sign_digest_fn: Callable[[str], str],
    artifact_zip_path: Path | None = None,
    recorded_at: datetime | None = None,
) -> tuple[dict[str, Any], str]:
    """Construct and cryptographically sign a post-upload detached benchmark provenance manifest."""
    meta = json.loads(metadata_path.read_text(encoding="utf-8"))
    aws_ev = json.loads(aws_evidence_path.read_text(encoding="utf-8"))
    if aws_ev.get("verification_status") != "VERIFIED":
        raise ValueError("Cannot build detached provenance without VERIFIED AWS API evidence.")

    csv_bytes = csv_path.read_bytes()
    meta_bytes = metadata_path.read_bytes()
    aws_ev_bytes = aws_evidence_path.read_bytes()
    csv_sha = hashlib.sha256(csv_bytes).hexdigest()
    meta_sha = hashlib.sha256(meta_bytes).hexdigest()
    aws_ev_sha = hashlib.sha256(aws_ev_bytes).hexdigest()

    if artifact_zip_path is not None:
        zip_bytes = artifact_zip_path.read_bytes()
        actual_zip_sha = hashlib.sha256(zip_bytes).hexdigest()
        if actual_zip_sha != artifact_zip_sha256.lower():
            raise ValueError(
                f"Provided artifact_zip_sha256 '{artifact_zip_sha256}' disagrees with '{actual_zip_sha}'."
            )
        member_map = resolve_actual_zip_member_map(zip_bytes)
        with zipfile.ZipFile(artifact_zip_path, "r") as zf:
            if zf.read(member_map["csv"]) != csv_bytes:
                raise ValueError("ZIP CSV bytes differ from csv_path.")
            if zf.read(member_map["metadata"]) != meta_bytes:
                raise ValueError("ZIP metadata bytes differ from metadata_path.")
            if zf.read(member_map["aws_evidence"]) != aws_ev_bytes:
                raise ValueError(
                    "ZIP aws_resource_verification bytes differ from aws_evidence_path."
                )
    else:
        member_map = {
            "csv": "aws_c6i_run_stats.csv",
            "metadata": "aws_c6i_metadata.json",
            "aws_evidence": "aws_resource_verification.json",
        }

    ts = (recorded_at or datetime.now(UTC)).isoformat()
    ec2_block = aws_ev["ec2"]
    rds_block = aws_ev["rds"]
    manifest_core: dict[str, Any] = {
        "schema_version": "proofrail.aws_benchmark_detached_provenance/v1",
        "repository": repository,
        "workflow": workflow,
        "event": event,
        "job_name": job_name,
        "run_id": f"gha-{ci_run_id}",
        "ci_run_id": ci_run_id,
        "artifact_id": artifact_id,
        "artifact_name": artifact_name,
        "artifact_url": artifact_url,
        "provenance_artifact_name": "aws-c6i-benchmark-provenance",
        "artifact_member_path": member_map["csv"],
        "artifact_metadata_path": member_map["metadata"],
        "artifact_aws_evidence_path": member_map["aws_evidence"],
        "artifact_zip_sha256": artifact_zip_sha256.lower(),
        "csv_sha256": csv_sha,
        "metadata_sha256": meta_sha,
        "aws_evidence_sha256": aws_ev_sha,
        "ec2_instance_id": ec2_block["instance_id"],
        "instance_type": ec2_block["instance_type"],
        "target_os": meta.get("target_os") or ec2_block.get("target_os", "unknown"),
        "target_os_status": ec2_block.get("target_os_status")
        or meta.get("target_os_status", "UNVERIFIED"),
        "target_os_source": ec2_block.get("target_os_source")
        or meta.get("target_os_source", "unavailable"),
        "target_os_inventory_timestamp": ec2_block.get("target_os_inventory_timestamp")
        or meta.get("target_os_inventory_timestamp"),
        "runner_os": meta.get("runner_os") or "unknown",
        "rds_cluster_id": rds_block["cluster_identifier"],
        "database_configuration": rds_block["database_configuration"],
        "target_host": aws_ev["target_host"],
        "execution_started_at": meta.get("execution_started_at") or aws_ev["execution_started_at"],
        "execution_finished_at": meta.get("execution_finished_at")
        or aws_ev["execution_finished_at"],
        "recorded_at": ts,
    }
    digest = blake3_hash(jcs_canonicalize_bytes(manifest_core))
    signature = sign_digest_fn(digest)
    manifest = {
        **manifest_core,
        "key_version": key_version,
        "signature": signature,
        "manifest_digest_blake3": digest,
    }
    return manifest, signature


def verify_detached_provenance_signature(
    manifest: dict[str, Any],
    *,
    trusted_public_keys: dict[str, str],
    signature_override: str | None = None,
) -> dict[str, Any]:
    """Recompute canonical detached provenance digest and verify Ed25519 signature."""
    key_version = str(manifest.get("key_version") or "").strip()
    sig = str(signature_override or manifest.get("signature") or "").strip()
    if not key_version or key_version not in trusted_public_keys:
        raise ValueError(
            f"Detached provenance key_version '{key_version}' missing from trusted public keys."
        )
    if not sig.startswith("ed25519:"):
        raise ValueError("Detached provenance signature must use 'ed25519:' prefix.")

    excluded = {
        "key_version",
        "signature",
        "manifest_digest_blake3",
        "github_api_run_url",
        "github_api_jobs_url",
        "github_api_artifacts_url",
        "github_api_provenance_artifacts_url",
    }
    core = {k: v for k, v in manifest.items() if k not in excluded and v is not None}
    digest = blake3_hash(jcs_canonicalize_bytes(core))
    if manifest.get("manifest_digest_blake3") and manifest["manifest_digest_blake3"] != digest:
        raise ValueError(
            "Detached provenance manifest_digest_blake3 does not match canonical payload."
        )
    if not verify_ed25519_signature(trusted_public_keys[key_version], digest, sig):
        raise ValueError("Detached AWS benchmark provenance Ed25519 signature failed verification.")
    return core


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="AWS benchmark verification & detached provenance CLI."
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    v_p = sub.add_parser(
        "validate-inputs",
        help="Validate workflow_dispatch benchmark inputs using strict allowlists.",
    )
    v_p.add_argument("--target-host", default=None)
    v_p.add_argument("--aws-region", default=None)
    v_p.add_argument("--ec2-instance-id", default=None)
    v_p.add_argument("--rds-cluster-id", default=None)
    v_p.add_argument("--load-balancer-arn", default=None)
    v_p.add_argument("--users", default=None)
    v_p.add_argument("--run-time", default=None)

    q_p = sub.add_parser(
        "verify-target", help="Authenticate c6i EC2 + Aurora targets & OS/endpoint."
    )
    q_p.add_argument("--target-host", required=True)
    q_p.add_argument("--ec2-instance-id", required=True)
    q_p.add_argument("--rds-cluster-id", required=True)
    q_p.add_argument("--aws-region", required=True)
    q_p.add_argument("--load-balancer-arn", default="")
    q_p.add_argument("--output", type=Path, required=True)
    q_p.add_argument("--quiet", action="store_true")

    b_p = sub.add_parser("build-detached-provenance", help="Sign post-upload detached provenance.")
    b_p.add_argument("--repository", required=True)
    b_p.add_argument("--workflow", default=".github/workflows/aws-benchmarks.yml")
    b_p.add_argument("--event", required=True)
    b_p.add_argument("--job-name", default="aws-c6i-aurora-benchmarks")
    b_p.add_argument("--ci-run-id", required=True)
    b_p.add_argument("--artifact-id", required=True)
    b_p.add_argument("--artifact-name", default="aws-c6i-benchmark-results")
    b_p.add_argument("--artifact-url", required=True)
    b_p.add_argument("--artifact-zip-sha256", required=True)
    b_p.add_argument("--artifact-zip-path", type=Path, default=None)
    b_p.add_argument("--csv-path", type=Path, required=True)
    b_p.add_argument("--metadata-path", type=Path, required=True)
    b_p.add_argument("--aws-evidence-path", type=Path, required=True)
    b_p.add_argument("--output-manifest", type=Path, required=True)
    b_p.add_argument("--output-signature", type=Path, required=True)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "validate-inputs":
            validated = validate_workflow_inputs(
                target_host=(
                    args.target_host
                    if args.target_host is not None
                    else os.environ.get("TARGET_HOST", "")
                ),
                aws_region=(
                    args.aws_region
                    if args.aws_region is not None
                    else os.environ.get("AWS_REGION", "")
                ),
                ec2_instance_id=(
                    args.ec2_instance_id
                    if args.ec2_instance_id is not None
                    else os.environ.get("EC2_INSTANCE_ID", "")
                ),
                rds_cluster_id=(
                    args.rds_cluster_id
                    if args.rds_cluster_id is not None
                    else os.environ.get("RDS_CLUSTER_ID", "")
                ),
                load_balancer_arn=(
                    args.load_balancer_arn
                    if args.load_balancer_arn is not None
                    else os.environ.get("LOAD_BALANCER_ARN", "")
                ),
                users=(args.users if args.users is not None else os.environ.get("USERS", "64")),
                run_time=(
                    args.run_time if args.run_time is not None else os.environ.get("RUN_TIME", "5m")
                ),
            )
            print(json.dumps({"status": "VALID", **validated}, indent=2))
            return 0

        if args.cmd == "verify-target":
            result = verify_aws_target_resources(
                target_host=args.target_host,
                ec2_instance_id=args.ec2_instance_id,
                rds_cluster_id=args.rds_cluster_id,
                aws_region=args.aws_region,
                load_balancer_arn=args.load_balancer_arn or None,
                require_c6i=True,
            )
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
            if not args.quiet:
                print(
                    json.dumps(
                        {
                            "verification_status": result["verification_status"],
                            "ec2_instance_id": result["ec2"]["instance_id"],
                            "instance_type": result["ec2"]["instance_type"],
                            "target_os": result["ec2"]["target_os"],
                            "target_os_status": result["ec2"]["target_os_status"],
                            "rds_cluster_id": result["rds"]["cluster_identifier"],
                        },
                        indent=2,
                    )
                )
            return 0

        cfg = get_settings()
        if (
            not cfg.evidence_signer_url
            or not cfg.evidence_signer_token
            or not cfg.evidence_trusted_public_keys
        ):
            raise RuntimeError(
                "EVIDENCE_SIGNER_URL, EVIDENCE_SIGNER_TOKEN, and EVIDENCE_TRUSTED_PUBLIC_KEYS are required to sign detached provenance."
            )
        signer = ExternalHttpKmsEvidenceSigner(
            endpoint_url=str(cfg.evidence_signer_url),
            auth_token=str(cfg.evidence_signer_token),
            trusted_public_keys=cfg.evidence_trusted_public_keys,
            key_version=cfg.evidence_signer_key_version,
            revoked_key_versions=cfg.evidence_revoked_key_versions,
            ca_cert_path=cfg.evidence_signer_ca_cert_path,
            verify_tls=cfg.evidence_signer_verify_tls,
        )
        signer.verify_startup_health()
        manifest, sig = build_detached_provenance(
            repository=args.repository,
            workflow=args.workflow,
            event=args.event,
            job_name=args.job_name,
            ci_run_id=args.ci_run_id,
            artifact_id=args.artifact_id,
            artifact_name=args.artifact_name,
            artifact_url=args.artifact_url,
            artifact_zip_sha256=args.artifact_zip_sha256,
            artifact_zip_path=args.artifact_zip_path,
            csv_path=args.csv_path,
            metadata_path=args.metadata_path,
            aws_evidence_path=args.aws_evidence_path,
            key_version=signer.key_version,
            sign_digest_fn=signer.sign_digest,
        )
        args.output_manifest.parent.mkdir(parents=True, exist_ok=True)
        args.output_manifest.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        args.output_signature.write_text(sig + "\n", encoding="utf-8")
        print(
            f"Published signed detached provenance {args.output_manifest} (key_version={signer.key_version})."
        )
        return 0
    except Exception as exc:
        print(f"ERROR ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
