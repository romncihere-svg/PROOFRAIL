"""Production overlay static preflight regression tests."""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest
import yaml

from scripts.production_preflight import ProductionPreflightError, verify_static_release
from scripts.stamp_k8s_image_digest import stamp_deployments_image

ROOT = Path(__file__).resolve().parents[2]
K8S = ROOT / "deploy" / "k8s"


def _release_fixture(tmp_path: Path) -> Path:
    shutil.copy2(K8S / "proofrail-deployments.yaml", tmp_path / "proofrail-deployments.yaml")
    for name in (
        "network-policy-worker.yaml",
        "network-policy-proxy.yaml",
        "proxy-tls-certificate.yaml",
    ):
        shutil.copy2(K8S / name, tmp_path / name)
    shutil.copytree(K8S / "production", tmp_path / "production")
    digest = hashlib.sha256(b"proofrail-production-preflight-test-image").hexdigest()
    stamp_deployments_image(
        tmp_path / "proofrail-deployments.yaml",
        image_repo="ghcr.io/romncihere-svg/proofrail-api",
        digest=f"sha256:{digest}",
    )
    return tmp_path


def test_production_overlay_passes_static_release_preflight(tmp_path: Path) -> None:
    release = _release_fixture(tmp_path)
    result = verify_static_release(release)

    assert result["status"] == "PASSED"
    assert result["external_secret"] == "proofrail-runtime"
    assert result["cluster_secret_store"] == "proofrail-production"
    assert set(result["hpa_coverage"]) == {
        "proofrail-api",
        "proofrail-egress-proxy",
        "proofrail-worker",
    }
    assert set(result["pdb_coverage"]) == {
        "proofrail-api",
        "proofrail-egress-proxy",
        "proofrail-worker",
    }
    assert result["pod_security"] == "restricted"
    assert result["managed_stateful_dependencies"] is True


def test_production_overlay_rejects_single_replica_demo_dependencies(tmp_path: Path) -> None:
    release = _release_fixture(tmp_path)
    path = release / "production" / "kustomization.yaml"
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    config["resources"].append("../dependencies.yaml")
    path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")

    with pytest.raises(ProductionPreflightError, match="single-replica"):
        verify_static_release(release)


def test_production_overlay_rejects_unready_external_secret_contract(tmp_path: Path) -> None:
    release = _release_fixture(tmp_path)
    path = release / "production" / "external-secrets.yaml"
    docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
    docs[0]["spec"]["secretStoreRef"]["name"] = "default"
    path.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="utf-8")

    with pytest.raises(ProductionPreflightError, match="ClusterSecretStore"):
        verify_static_release(release)


def test_production_overlay_rejects_missing_hpa_coverage(tmp_path: Path) -> None:
    release = _release_fixture(tmp_path)
    path = release / "production" / "autoscaling.yaml"
    docs = [doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if doc]
    docs = [
        doc
        for doc in docs
        if not (
            doc.get("kind") == "HorizontalPodAutoscaler"
            and doc.get("metadata", {}).get("name") == "proofrail-worker"
        )
    ]
    path.write_text(yaml.safe_dump_all(docs, sort_keys=False), encoding="utf-8")

    with pytest.raises(ProductionPreflightError, match="HPA coverage"):
        verify_static_release(release)
