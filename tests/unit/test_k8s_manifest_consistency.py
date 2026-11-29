"""Consistency, TLS mount, dependency connectivity, CI/release workflow, and digest-pin tests."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.stamp_k8s_image_digest import (
    stamp_deployments_image,
    validate_real_digest,
    verify_deployments_pinned,
)

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
K8S_DIR = ROOT_DIR / "deploy" / "k8s"
WORKFLOWS_DIR = ROOT_DIR / ".github" / "workflows"


def _load_all_docs() -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    for path in sorted(K8S_DIR.glob("*.yaml")):
        raw_text = path.read_text(encoding="utf-8")
        # P0-36: Private keys and certificates must never be committed in cluster YAML manifests
        assert "-----BEGIN " not in raw_text, f"Committed key/certificate detected in {path}"
        for doc in yaml.safe_load_all(raw_text):
            if doc:
                doc["_source"] = path.name
                docs.append(doc)
    return docs


def test_k8s_namespaces_ports_temporal_tls_mount_and_network_policies_are_consistent() -> None:
    docs = _load_all_docs()
    assert len(docs) >= 13

    namespaces = [d for d in docs if d.get("kind") == "Namespace"]
    assert any(ns["metadata"]["name"] == "proofrail" for ns in namespaces)

    deployments = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "Deployment"}
    services = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "Service"}
    policies = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "NetworkPolicy"}
    certificates = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "Certificate"}

    for doc in docs:
        if doc.get("kind") != "Namespace":
            assert doc["metadata"].get("namespace") == "proofrail", (
                f"{doc['kind']} {doc['metadata'].get('name')} in {doc['_source']} "
                "must target namespace 'proofrail'"
            )

    core_images: set[str] = set()
    fake_sha = "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"
    for name in ("proofrail-api", "proofrail-egress-proxy", "proofrail-worker"):
        dep = deployments[name]
        for container in dep["spec"]["template"]["spec"]["containers"]:
            image = container["image"]
            assert ":latest" not in image
            assert fake_sha not in image
            core_images.add(image)
            env_map = {e["name"]: e["value"] for e in container.get("env", []) if "value" in e}
            assert env_map.get("ENVIRONMENT") == "production"
            assert env_map.get("CREDENTIAL_AUTHORITY_BACKEND") == "vault_http"
            assert env_map.get("DATABASE_HOST") == "proofrail-postgres.proofrail.svc.cluster.local"

    assert len(core_images) == 1

    # Temporal dependency & worker readiness probe checks (P0-32)
    assert "proofrail-temporal" in deployments
    assert "proofrail-temporal" in services
    assert "proofrail-postgres" in services
    assert "proofrail-redis" in services
    assert services["proofrail-temporal"]["spec"]["ports"][0]["port"] == 7233

    worker_container = deployments["proofrail-worker"]["spec"]["template"]["spec"]["containers"][0]
    worker_env = {e["name"]: e["value"] for e in worker_container.get("env", []) if "value" in e}
    assert worker_env["TEMPORAL_ENABLED"] == "true"
    assert worker_env["TEMPORAL_HOST"] == "proofrail-temporal.proofrail.svc.cluster.local:7233"
    assert worker_container["readinessProbe"]["httpGet"]["path"] == "/readyz"
    assert worker_container["readinessProbe"]["httpGet"]["port"] == 8081
    assert worker_container["livenessProbe"]["httpGet"]["path"] == "/livez"

    # Egress proxy TLS Secret volume + read-only mount verification (P0-36)
    proxy_pod_spec = deployments["proofrail-egress-proxy"]["spec"]["template"]["spec"]
    proxy_container = proxy_pod_spec["containers"][0]
    assert proxy_container["ports"][0]["containerPort"] == 8443
    assert "proofrail.egress.proxy:app" in proxy_container["command"]
    assert "/etc/proofrail/tls/tls.key" in proxy_container["command"]
    assert "/etc/proofrail/tls/tls.crt" in proxy_container["command"]
    assert proxy_container["readinessProbe"]["httpGet"]["path"] == "/egress/v1/health"
    assert proxy_container["readinessProbe"]["httpGet"]["port"] == 8443
    assert proxy_container["livenessProbe"]["httpGet"]["path"] == "/livez"

    mounts = proxy_container.get("volumeMounts") or []
    tls_mount = next(m for m in mounts if m.get("mountPath") == "/etc/proofrail/tls")
    assert tls_mount["readOnly"] is True

    vols = proxy_pod_spec.get("volumes") or []
    tls_vol = next(v for v in vols if v["name"] == tls_mount["name"])
    assert tls_vol["secret"]["secretName"] == "proofrail-egress-proxy-tls"
    assert tls_vol["secret"]["defaultMode"] == 0o400
    mapped_keys = {item["key"]: item["path"] for item in tls_vol["secret"]["items"]}
    assert mapped_keys == {"tls.crt": "tls.crt", "tls.key": "tls.key"}

    cert = certificates["proofrail-egress-proxy-tls"]
    assert cert["spec"]["secretName"] == "proofrail-egress-proxy-tls"
    assert "proofrail-egress-proxy.proofrail.svc.cluster.local" in cert["spec"]["dnsNames"]

    proxy_svc = services["proofrail-egress-proxy"]
    assert proxy_svc["spec"]["ports"][0]["port"] == 8443
    assert proxy_svc["spec"]["ports"][0]["targetPort"] == 8443

    expected_proxy_url = "https://proofrail-egress-proxy.proofrail.svc.cluster.local:8443/egress/v1"
    for name in ("proofrail-api", "proofrail-worker"):
        container = deployments[name]["spec"]["template"]["spec"]["containers"][0]
        env_map = {e["name"]: e["value"] for e in container.get("env", []) if "value" in e}
        assert env_map.get("EGRESS_PROXY_URL") == expected_proxy_url

    worker_np = policies["proofrail-worker-egress-boundary"]
    allowed_worker_ports = {
        p.get("port") for rule in worker_np["spec"]["egress"] for p in rule.get("ports", [])
    }
    assert {53, 5432, 6379, 8443, 7233}.issubset(allowed_worker_ports)
    assert not any(
        "ipBlock" in peer for rule in worker_np["spec"]["egress"] for peer in rule.get("to", [])
    )

    proxy_np = policies["proofrail-proxy-boundary-policy"]
    assert any(
        p.get("port") == 8443 for rule in proxy_np["spec"]["ingress"] for p in rule.get("ports", [])
    )
    ip_rules = [
        peer["ipBlock"]
        for rule in proxy_np["spec"]["egress"]
        for peer in rule.get("to", [])
        if "ipBlock" in peer
    ]
    ipv4_except = next(r["except"] for r in ip_rules if r["cidr"] == "0.0.0.0/0")
    ipv6_except = next(r["except"] for r in ip_rules if r["cidr"] == "::/0")
    assert "169.254.0.0/16" in ipv4_except
    assert "fc00::/7" in ipv6_except


def test_release_and_dual_stack_cilium_workflows_and_digest_stamper(tmp_path: Path) -> None:
    release_wf = yaml.safe_load((WORKFLOWS_DIR / "release.yml").read_text(encoding="utf-8"))
    steps = release_wf["jobs"]["build-scan-publish"]["steps"]
    step_uses = " ".join(str(s.get("uses", "")) for s in steps)
    assert "trivy-action" in step_uses
    assert "build-push-action" in step_uses
    assert "attest-build-provenance" in step_uses

    verify_job = release_wf["jobs"]["verify-release-artifacts"]
    assert verify_job["needs"] == "build-scan-publish"
    verify_uses = " ".join(str(s.get("uses", "")) for s in verify_job["steps"])
    assert "actions/download-artifact" in verify_uses
    verify_runs = "\n".join(str(s.get("run", "")) for s in verify_job["steps"])
    assert "stamp_k8s_image_digest.py --verify-only" in verify_runs
    assert "/etc/proofrail/tls" in verify_runs
    assert "proofrail-egress-proxy-tls" in verify_runs
    assert "test_k8s_manifest_consistency.py" in verify_runs

    tmp_manifest = tmp_path / "proofrail-deployments.yaml"
    shutil.copyfile(K8S_DIR / "proofrail-deployments.yaml", tmp_manifest)
    with pytest.raises(ValueError):
        verify_deployments_pinned(tmp_manifest)
    with pytest.raises(ValueError, match="placeholder"):
        validate_real_digest(
            "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"
        )

    real_digest = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    stamped = stamp_deployments_image(
        tmp_manifest,
        image_repo="ghcr.io/example/proofrail-api",
        digest=real_digest,
    )
    assert stamped.endswith(real_digest)
    assert verify_deployments_pinned(tmp_manifest) == stamped

    # Removing TLS mount must cause verify_deployments_pinned to fail closed (P0-36)
    broken_docs = list(yaml.safe_load_all(tmp_manifest.read_text(encoding="utf-8")))
    for d in broken_docs:
        if (
            d.get("kind") == "Deployment"
            and d.get("metadata", {}).get("name") == "proofrail-egress-proxy"
        ):
            d["spec"]["template"]["spec"]["containers"][0]["volumeMounts"] = []
    broken_manifest = tmp_path / "broken.yaml"
    broken_manifest.write_text(
        "\n---\n".join(yaml.safe_dump(d, sort_keys=False) for d in broken_docs),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="/etc/proofrail/tls"):
        verify_deployments_pinned(broken_manifest)

    ci_wf = yaml.safe_load((WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8"))
    k8s_job = ci_wf["jobs"]["k8s-dual-stack-cilium-isolation"]
    joined = "\n".join(str(s.get("run", "")) for s in k8s_job["steps"])
    assert "ipFamily: dual" in joined
    assert "ipv6.enabled=true" in joined
    assert "verify_linux_egress_isolation.sh --mode k8s proofrail" in joined
    assert "IPv4" in joined and "IPv6" in joined
