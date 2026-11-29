"""Stamp and verify authentic immutable OCI SHA-256 digests in Kubernetes deployments (P0-31)."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
FORBIDDEN_PLACEHOLDER_DIGESTS = {
    "sha256:6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
    "sha256:" + "0" * 64,
    "sha256:" + "f" * 64,
}
CORE_WORKLOAD_DEPLOYMENTS = ("proofrail-api", "proofrail-egress-proxy", "proofrail-worker")


def validate_real_digest(digest: str) -> str:
    cleaned = digest.strip().lower()
    if not DIGEST_PATTERN.match(cleaned):
        raise ValueError(f"Invalid OCI digest '{digest}': expected 'sha256:<64 hex chars>'.")
    if cleaned in FORBIDDEN_PLACEHOLDER_DIGESTS or len(set(cleaned.removeprefix("sha256:"))) <= 2:
        raise ValueError(f"Refusing placeholder or synthetic OCI digest '{digest}'.")
    return cleaned


def stamp_deployments_image(
    manifest_path: Path,
    *,
    image_repo: str,
    digest: str,
) -> str:
    valid_digest = validate_real_digest(digest)
    full_ref = f"{image_repo.rstrip('/')}@{valid_digest}"
    docs: list[dict[str, Any]] = [
        d for d in yaml.safe_load_all(manifest_path.read_text(encoding="utf-8")) if d
    ]
    found_targets: set[str] = set()
    for doc in docs:
        if doc.get("kind") != "Deployment":
            continue
        name = doc["metadata"]["name"]
        if name in CORE_WORKLOAD_DEPLOYMENTS:
            for container in doc["spec"]["template"]["spec"]["containers"]:
                container["image"] = full_ref
            found_targets.add(name)

    missing = set(CORE_WORKLOAD_DEPLOYMENTS) - found_targets
    if missing:
        raise ValueError(f"Manifest {manifest_path} missing core Deployments: {sorted(missing)}")

    rendered = "\n---\n".join(yaml.safe_dump(d, sort_keys=False).rstrip() for d in docs) + "\n"
    manifest_path.write_text(rendered, encoding="utf-8")
    return full_ref


def verify_deployments_pinned(manifest_path: Path) -> str:
    docs: list[dict[str, Any]] = [
        d for d in yaml.safe_load_all(manifest_path.read_text(encoding="utf-8")) if d
    ]
    refs: dict[str, str] = {}
    for doc in docs:
        if doc.get("kind") != "Deployment":
            continue
        name = doc["metadata"]["name"]
        if name in CORE_WORKLOAD_DEPLOYMENTS:
            for container in doc["spec"]["template"]["spec"]["containers"]:
                img = str(container.get("image") or "")
                if ":latest" in img or "@sha256:" not in img:
                    raise ValueError(
                        f"Deployment {name} image '{img}' is not pinned by a real OCI @sha256 digest."
                    )
                _repo, digest = img.rsplit("@", 1)
                validate_real_digest(digest)
                refs[name] = img
        if name == "proofrail-egress-proxy":
            pod_spec = doc["spec"]["template"]["spec"]
            container = pod_spec["containers"][0]
            mounts = container.get("volumeMounts") or []
            if not any(
                m.get("mountPath") == "/etc/proofrail/tls" and m.get("readOnly") is True
                for m in mounts
            ):
                raise ValueError(
                    "proofrail-egress-proxy missing read-only /etc/proofrail/tls volumeMount."
                )
            vols = pod_spec.get("volumes") or []
            if not any(
                (v.get("secret") or {}).get("secretName") == "proofrail-egress-proxy-tls"
                for v in vols
            ):
                raise ValueError(
                    "proofrail-egress-proxy missing TLS secret volume 'proofrail-egress-proxy-tls'."
                )

    if set(refs.keys()) != set(CORE_WORKLOAD_DEPLOYMENTS):
        raise ValueError(f"Expected {CORE_WORKLOAD_DEPLOYMENTS}, found {sorted(refs.keys())}")
    unique_refs = set(refs.values())
    if len(unique_refs) != 1:
        raise ValueError(f"Core workload image mismatch across deployments: {refs}")
    return next(iter(unique_refs))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stamp and verify immutable K8s image digests.")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("deploy/k8s/proofrail-deployments.yaml"),
    )
    parser.add_argument("--image-repo", default="ghcr.io/proofrail/proofrail-api")
    parser.add_argument("--digest", help="Authentic OCI digest sha256:<64 hex>")
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Fail closed if manifest lacks a real matching OCI digest across all deployments.",
    )
    args = parser.parse_args(argv)

    if args.verify_only:
        pinned = verify_deployments_pinned(args.manifest)
        print(f"VERIFIED immutable deployment image across all core pods: {pinned}")
        return 0

    if not args.digest:
        print("ERROR: --digest is required unless --verify-only is passed.", file=sys.stderr)
        return 2

    pinned = stamp_deployments_image(args.manifest, image_repo=args.image_repo, digest=args.digest)
    verified = verify_deployments_pinned(args.manifest)
    assert pinned == verified
    print(f"STAMPED & VERIFIED image across core deployments: {verified}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
