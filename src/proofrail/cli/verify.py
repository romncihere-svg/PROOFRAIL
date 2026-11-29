"""PROOFRAIL Offline Evidence Receipt & Merkle Chain Verifier (`proofrail-verify`)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from proofrail.evidence.chain import compute_evidence_block_hash
from proofrail.evidence.merkle import ProofElement, verify_merkle_proof
from proofrail.evidence.schemas import EvidenceReceiptBundle
from proofrail.evidence.signers import verify_ed25519_signature


def load_trusted_key_manifest(path: Path) -> tuple[dict[str, str], set[str]]:
    """Load externally provisioned key_version -> PEM trust map and revoked key list."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "keys" in raw:
        keys = {str(k): str(v) for k, v in dict(raw["keys"]).items()}
        revoked = {str(k) for k in list(raw.get("revoked_key_versions") or [])}
        return keys, revoked
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items()}, set()
    raise ValueError(
        "Trusted key manifest must be a JSON object mapping key_version to PEM public key."
    )


def verify_receipt_bundle(
    bundle: EvidenceReceiptBundle,
    *,
    trusted_keys: Mapping[str, str] | None = None,
    trusted_public_key_pem: str | None = None,
    revoked_key_versions: set[str] | frozenset[str] | None = None,
    require_anchors: bool = True,
    allow_untrusted_embedded_key: bool = False,
) -> tuple[bool, list[str]]:
    """Verify hash chains, Ed25519 signatures, key rotation, anchors, and Merkle proofs offline.

    NEVER trusts `bundle.public_key_pem` unless independently corroborated by `trusted_keys` /
    `trusted_public_key_pem` (or explicit unsafe dev-only flag `allow_untrusted_embedded_key`).
    """
    errors: list[str] = []
    revoked = set(revoked_key_versions or ())

    if not bundle.records:
        return False, ["Receipt bundle contains zero evidence records"]

    if require_anchors and not bundle.merkle_anchors:
        return False, ["Receipt bundle contains zero signed Merkle anchors"]

    if trusted_keys is None and trusted_public_key_pem is None:
        if not allow_untrusted_embedded_key:
            return False, [
                "No externally provisioned trusted public keys supplied; refusing to trust receipt-embedded key."
            ]

    def _resolve_trusted_key(key_version: str) -> str | None:
        if key_version in revoked:
            return None
        if trusted_keys is not None:
            return trusted_keys.get(key_version)
        if trusted_public_key_pem is not None:
            return trusted_public_key_pem
        if allow_untrusted_embedded_key:
            return bundle.public_key_pem
        return None

    sorted_records = sorted(bundle.records, key=lambda r: r.sequence_number)

    # 1. Verify Merkle anchors first and build verified sequence ranges -> active key_version
    verified_seq_keys: dict[int, str] = {}
    for anchor in bundle.merkle_anchors:
        if anchor.key_version in revoked:
            errors.append(
                f"MerkleAnchor {anchor.id} uses revoked key_version '{anchor.key_version}'"
            )
            continue
        pem = _resolve_trusted_key(anchor.key_version)
        if pem is None:
            errors.append(
                f"MerkleAnchor {anchor.id} references untrusted/unknown key_version '{anchor.key_version}'"
            )
            continue
        if not anchor.signature or not verify_ed25519_signature(
            pem, anchor.merkle_root, anchor.signature
        ):
            errors.append(f"Invalid Ed25519 signature on MerkleAnchor {anchor.id}")
            continue

        anchored_recs = [
            r
            for r in sorted_records
            if anchor.start_sequence <= r.sequence_number <= anchor.end_sequence
        ]
        for rec in anchored_recs:
            raw_steps = bundle.inclusion_proofs.get(rec.block_hash)
            if raw_steps is None:
                errors.append(f"Missing Merkle inclusion proof for block seq={rec.sequence_number}")
                continue
            elems = [
                ProofElement(sibling_hash=s.sibling_hash, position=s.position) for s in raw_steps
            ]
            if not verify_merkle_proof(rec.block_hash, elems, anchor.merkle_root):
                errors.append(
                    f"Merkle inclusion proof failed for seq={rec.sequence_number} against root {anchor.merkle_root}"
                )
                continue
            verified_seq_keys[rec.sequence_number] = anchor.key_version

    # 2. Verify every evidence record hash, chain linkage, anchor coverage, and Ed25519 signature
    for idx, rec in enumerate(sorted_records):
        recomputed = compute_evidence_block_hash(
            tenant_id=rec.tenant_id,
            action_id=rec.action_id,
            event_type=rec.event_type,
            sequence_number=rec.sequence_number,
            prev_block_hash=rec.prev_block_hash,
            payload_hash=rec.payload_hash,
            created_at=rec.created_at,
        )
        if recomputed != rec.block_hash:
            errors.append(
                f"Block seq={rec.sequence_number} hash mismatch: expected {recomputed}, found {rec.block_hash}"
            )
        if (
            idx > 0
            and sorted_records[idx].sequence_number == sorted_records[idx - 1].sequence_number + 1
        ):
            if sorted_records[idx].prev_block_hash != sorted_records[idx - 1].block_hash:
                errors.append(f"Broken contiguous chain link at seq={rec.sequence_number}")

        kv = verified_seq_keys.get(rec.sequence_number)
        if kv is None:
            errors.append(
                f"Record seq={rec.sequence_number} is not covered by a verified signed Merkle anchor"
            )
            continue
        pem = _resolve_trusted_key(kv)
        if (
            pem is None
            or not rec.platform_signature
            or not verify_ed25519_signature(pem, rec.block_hash, rec.platform_signature)
        ):
            errors.append(
                f"Missing or invalid Ed25519 signature on record seq={rec.sequence_number} under key '{kv}'"
            )

    return len(errors) == 0, errors


def verify_receipt_dict(
    raw: dict[str, Any],
    *,
    trusted_keys: Mapping[str, str] | None = None,
    trusted_public_key_pem: str | None = None,
    revoked_key_versions: set[str] | frozenset[str] | None = None,
    require_anchors: bool = True,
    allow_untrusted_embedded_key: bool = False,
) -> tuple[bool, list[str]]:
    """Parse raw dictionary into EvidenceReceiptBundle and verify against external trust roots."""
    bundle = EvidenceReceiptBundle.model_validate(raw)
    return verify_receipt_bundle(
        bundle,
        trusted_keys=trusted_keys,
        trusted_public_key_pem=trusted_public_key_pem,
        revoked_key_versions=revoked_key_versions,
        require_anchors=require_anchors,
        allow_untrusted_embedded_key=allow_untrusted_embedded_key,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="proofrail-verify",
        description="Verify a PROOFRAIL Evidence Receipt bundle offline against external trusted public keys.",
    )
    parser.add_argument("receipt_path", type=Path, help="Path to receipt JSON file")
    parser.add_argument(
        "--trusted-key-pem", type=Path, help="Path to trusted Ed25519 public key PEM file"
    )
    parser.add_argument(
        "--trusted-keys",
        type=Path,
        help="Path to JSON trust manifest mapping key_version -> PEM public key",
    )
    parser.add_argument(
        "--revoked-key-versions",
        default="",
        help="Comma-separated revoked key versions to reject",
    )
    parser.add_argument(
        "--unsafe-trust-embedded-key",
        action="store_true",
        help="DEV ONLY: fall back to public key embedded in receipt when no trust file is supplied",
    )
    parser.add_argument(
        "--json", action="store_true", help="Emit machine-readable verification JSON"
    )
    args = parser.parse_args(argv)

    if not args.receipt_path.exists():
        msg = f"Receipt file not found: {args.receipt_path}"
        if args.json:
            print(json.dumps({"valid": False, "errors": [msg]}))
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return 2

    trusted_keys: dict[str, str] | None = None
    trusted_pem: str | None = None
    revoked: set[str] = {k.strip() for k in args.revoked_key_versions.split(",") if k.strip()}

    if args.trusted_keys:
        if not args.trusted_keys.exists():
            print(f"ERROR: Trusted keys manifest not found: {args.trusted_keys}", file=sys.stderr)
            return 2
        trusted_keys, manifest_revoked = load_trusted_key_manifest(args.trusted_keys)
        revoked |= manifest_revoked
    if args.trusted_key_pem:
        if not args.trusted_key_pem.exists():
            print(f"ERROR: Trusted PEM not found: {args.trusted_key_pem}", file=sys.stderr)
            return 2
        trusted_pem = args.trusted_key_pem.read_text(encoding="utf-8")

    raw = json.loads(args.receipt_path.read_text(encoding="utf-8"))
    bundle = EvidenceReceiptBundle.model_validate(raw)
    ok, errors = verify_receipt_bundle(
        bundle,
        trusted_keys=trusted_keys,
        trusted_public_key_pem=trusted_pem,
        revoked_key_versions=revoked,
        allow_untrusted_embedded_key=args.unsafe_trust_embedded_key,
    )

    if args.json:
        print(
            json.dumps(
                {
                    "valid": ok,
                    "action_id": str(bundle.action_id),
                    "tenant_id": str(bundle.tenant_id),
                    "records_verified": len(bundle.records),
                    "merkle_anchors_verified": len(bundle.merkle_anchors),
                    "crypto_shredded": bundle.crypto_shredded,
                    "errors": errors,
                },
                indent=2,
            )
        )
    else:
        status_label = "VALID" if ok else "INVALID"
        print(
            f"PROOFRAIL Evidence Verification: {status_label} "
            f"(action={bundle.action_id}, records={len(bundle.records)}, "
            f"anchors={len(bundle.merkle_anchors)}, crypto_shredded={bundle.crypto_shredded})"
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
