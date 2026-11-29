"""Unit tests covering RFC 8785 JCS/BLAKE3, CEL Policy Engine, Predicates, Recovery Taxonomy, Merkle & CLI Verifier."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from proofrail.cli.verify import main as verify_cli_main
from proofrail.cli.verify import verify_receipt_bundle
from proofrail.evidence.chain import compute_evidence_block_hash
from proofrail.evidence.merkle import MerkleTree, ProofElement, verify_merkle_proof
from proofrail.evidence.schemas import (
    EvidenceReceiptBundle,
    EvidenceRecordResponse,
    MerkleAnchorResponse,
    MerkleProofStep,
)
from proofrail.evidence.signers import (
    EvidenceSignerUnavailableError,
    ExternalHttpKmsEvidenceSigner,
    LocalEd25519EvidenceSigner,
)
from proofrail.idempotency.jcs import (
    blake3_hash,
    blake3_mac,
    jcs_canonicalize,
    verify_blake3_mac,
)
from proofrail.mcp.server import build_proofrail_mcp_server
from proofrail.policy.engine import (
    CelPolicyEngine,
    PolicyEffect,
    PolicyEvaluationError,
    PolicyRuleSpec,
    RemoteOpaPolicyEngineAdapter,
    compute_composite_risk_score,
)
from proofrail.recovery.taxonomy import CompensationTier, classify_recovery_tier
from proofrail.verification.predicates import evaluate_expected_outcome


def test_rfc8785_jcs_and_blake3_mac() -> None:
    obj1 = {"b": [2, -0.0, True], "a": {"z": "hello\n", "x": 1.0}}
    obj2 = {"a": {"x": 1, "z": "hello\n"}, "b": [2, 0.0, True]}
    assert jcs_canonicalize(obj1) == jcs_canonicalize(obj2)
    assert jcs_canonicalize(obj1) == '{"a":{"x":1,"z":"hello\\n"},"b":[2,0,true]}'

    digest = blake3_hash(jcs_canonicalize(obj1))
    assert len(digest) == 64

    key = b"k" * 32
    mac = blake3_mac(key, "payload-1")
    assert verify_blake3_mac(key, "payload-1", mac) is True
    assert verify_blake3_mac(key, "payload-2", mac) is False


@pytest.mark.asyncio
async def test_cel_policy_engine_precedence_and_fail_closed() -> None:
    engine = CelPolicyEngine()
    engine.validate_expression('payload.amount > 100 && environment == "production"')
    with pytest.raises(PolicyEvaluationError):
        engine.validate_expression("invalid ==== syntax")

    rules = [
        PolicyRuleSpec(
            policy_id=uuid4(),
            version_number=1,
            target_system="stripe",
            action_type="payments.*",
            cel_expression="payload.amount >= 500",
            effect=PolicyEffect.REQUIRE_APPROVAL,
            risk_weight=0.7,
            approval_config={"required_approvals": 2, "approver_roles": ["admin", "security_lead"]},
        ),
        PolicyRuleSpec(
            policy_id=uuid4(),
            version_number=1,
            target_system="stripe",
            action_type="payments.refund",
            cel_expression="payload.amount >= 10000",
            effect=PolicyEffect.DENY,
            risk_weight=1.0,
        ),
    ]

    # DENY overrides REQUIRE_APPROVAL
    deny_dec = await engine.evaluate(
        tenant_id=uuid4(),
        agent_id=uuid4(),
        action_type="payments.refund",
        target_system="stripe",
        payload={"amount": 15000},
        environment="production",
        context={},
        rules=rules,
    )
    assert deny_dec.effect == PolicyEffect.DENY
    assert deny_dec.allowed is False

    # REQUIRE_APPROVAL beats ALLOW
    hitl_dec = await engine.evaluate(
        tenant_id=uuid4(),
        agent_id=uuid4(),
        action_type="payments.refund",
        target_system="stripe",
        payload={"amount": 750},
        environment="production",
        context={},
        rules=rules,
    )
    assert hitl_dec.effect == PolicyEffect.REQUIRE_APPROVAL
    assert hitl_dec.required_approvals == 2

    # Non-boolean CEL fails closed
    bad_rules = [
        PolicyRuleSpec(
            policy_id=uuid4(),
            version_number=1,
            target_system="*",
            action_type="*",
            cel_expression="payload.amount + 1",
            effect=PolicyEffect.ALLOW,
        )
    ]
    with pytest.raises(PolicyEvaluationError):
        await engine.evaluate(
            tenant_id=uuid4(),
            agent_id=None,
            action_type="x",
            target_system="y",
            payload={"amount": 5},
            environment="dev",
            context={},
            rules=bad_rules,
        )

    assert (
        compute_composite_risk_score(
            target_system="stripe",
            action_type="payments.transfer",
            environment="production",
            payload={"amount": 500},
        )
        >= 0.85
    )

    # External OPA adapter requires HTTPS in non-dev or fails closed on unreachable endpoint
    opa = RemoteOpaPolicyEngineAdapter(opa_url="http://127.0.0.1:1", timeout_seconds=0.2)
    with pytest.raises(PolicyEvaluationError):
        await opa.evaluate(
            tenant_id=uuid4(),
            agent_id=None,
            action_type="x",
            target_system="y",
            payload={},
            environment="dev",
            context={},
            rules=[],
        )


def test_verification_predicate_operators() -> None:
    expected = {
        "assertions": [
            {"target_path": "status", "operator": "EQUALS", "expected_value": "SETTLED"},
            {"target_path": "status", "operator": "NOT_EQUALS", "expected_value": "FAILED"},
            {"target_path": "amount", "operator": "GREATER_OR_EQUAL", "expected_value": 250},
            {"target_path": "amount", "operator": "LESS_OR_EQUAL", "expected_value": 250},
            {"target_path": "amount", "operator": "GREATER_THAN", "expected_value": 10},
            {"target_path": "amount", "operator": "LESS_THAN", "expected_value": 1000},
            {"target_path": "note", "operator": "CONTAINS", "expected_value": "invoice"},
            {"target_path": "trace_id", "operator": "EXISTS", "expected_value": True},
            {
                "target_path": "receipt",
                "operator": "JSON_SCHEMA_MATCH",
                "expected_value": {
                    "type": "object",
                    "required": ["ok"],
                    "properties": {"ok": {"type": "boolean"}},
                },
            },
        ]
    }
    observed = {
        "status": "SETTLED",
        "amount": 250,
        "note": "payment invoice settled",
        "trace_id": "abc",
        "receipt": {"ok": True},
    }
    res = evaluate_expected_outcome(expected, observed)
    assert res.passed is True

    bad_observed = {**observed, "status": "PENDING"}
    res_bad = evaluate_expected_outcome(expected, bad_observed)
    assert res_bad.passed is False


def test_recovery_3_tier_taxonomy() -> None:
    t1 = classify_recovery_tier(
        trigger_reason="PRE_DISPATCH_LEASE_EXPIRED", transmission_started=False
    )
    assert t1.tier == CompensationTier.SAFE_CLEANUP
    assert t1.auto_compensate_allowed is True

    t2 = classify_recovery_tier(
        trigger_reason="VERIFICATION_MISMATCH",
        reversible=True,
        has_compensator=True,
    )
    assert t2.tier == CompensationTier.GATED_COMPENSATION
    assert t2.auto_compensate_allowed is True

    for ambig in (
        "AMBIGUOUS_OUTCOME",
        "VERIFICATION_TIMED_OUT",
        "PHANTOM_SUCCESS",
        "SOCKET_TIMEOUT",
    ):
        t3 = classify_recovery_tier(trigger_reason=ambig, reversible=True, has_compensator=True)
        assert t3.tier == CompensationTier.QUARANTINE_AND_ISOLATE
        assert t3.auto_compensate_allowed is False
        assert t3.quarantine_required is True


def test_merkle_tree_and_offline_cli_verifier(tmp_path: Path) -> None:
    tenant_id = uuid4()
    action_id = uuid4()
    signer = LocalEd25519EvidenceSigner(seed_material="unit-test-seed")

    with pytest.raises((ValueError, EvidenceSignerUnavailableError)):
        ExternalHttpKmsEvidenceSigner(
            endpoint_url="http://insecure.local",
            auth_token="tok",
            trusted_public_keys={"kms-ed25519-v1": signer.public_key_pem()},
        )

    now = datetime.now(UTC)
    prev = "0" * 64
    records: list[EvidenceRecordResponse] = []
    for seq in (1, 2, 3):
        p_hash = blake3_hash(f"ev-{seq}")
        b_hash = compute_evidence_block_hash(
            tenant_id=tenant_id,
            action_id=action_id,
            event_type=f"EV_{seq}",
            sequence_number=seq,
            prev_block_hash=prev,
            payload_hash=p_hash,
            created_at=now,
        )
        sig = signer.sign_digest(b_hash)
        records.append(
            EvidenceRecordResponse(
                id=uuid4(),
                tenant_id=tenant_id,
                action_id=action_id,
                event_type=f"EV_{seq}",
                sequence_number=seq,
                prev_block_hash=prev,
                payload_hash=p_hash,
                block_hash=b_hash,
                platform_signature=sig,
                created_at=now,
            )
        )
        prev = b_hash

    tree = MerkleTree([r.block_hash for r in records])
    proof_steps = {
        r.block_hash: [
            MerkleProofStep(sibling_hash=s.sibling_hash, position=s.position)
            for s in tree.proof_for_index(idx)
        ]
        for idx, r in enumerate(records)
    }
    # Direct verify_merkle_proof
    assert verify_merkle_proof(
        records[1].block_hash,
        [ProofElement(s.sibling_hash, s.position) for s in proof_steps[records[1].block_hash]],
        tree.root,
    )

    anchor = MerkleAnchorResponse(
        id=uuid4(),
        tenant_id=tenant_id,
        merkle_root=tree.root,
        key_version=signer.key_version,
        start_sequence=1,
        end_sequence=3,
        total_events=3,
        signed_manifest_uri="file:///worm.json",
        signature=signer.sign_digest(tree.root),
        anchored_at=now,
    )
    bundle = EvidenceReceiptBundle(
        tenant_id=tenant_id,
        action_id=action_id,
        generated_at=now,
        records=records,
        merkle_anchors=[anchor],
        inclusion_proofs=proof_steps,
        public_key_pem=signer.public_key_pem(),
    )

    # External trust key required offline (untrusted embedded key rejected by default)
    ok_untrusted, _ = verify_receipt_bundle(bundle)
    assert ok_untrusted is False

    ok, errors = verify_receipt_bundle(bundle, trusted_public_key_pem=signer.public_key_pem())
    assert ok is True
    assert errors == []

    trusted_pem_file = tmp_path / "trusted.pem"
    trusted_pem_file.write_text(signer.public_key_pem(), encoding="utf-8")
    receipt_file = tmp_path / "receipt.json"
    receipt_file.write_text(bundle.model_dump_json(), encoding="utf-8")
    assert (
        verify_cli_main([str(receipt_file), "--trusted-key-pem", str(trusted_pem_file), "--json"])
        == 0
    )
    assert verify_cli_main([str(tmp_path / "missing.json")]) == 2

    # Tamper record payload_hash -> must FAIL offline verification (exit 1)
    tampered = json.loads(receipt_file.read_text(encoding="utf-8"))
    tampered["records"][0]["payload_hash"] = "f" * 64
    tampered_file = tmp_path / "tampered.json"
    tampered_file.write_text(json.dumps(tampered), encoding="utf-8")
    assert verify_cli_main([str(tampered_file), "--trusted-key-pem", str(trusted_pem_file)]) == 1


@pytest.mark.asyncio
async def test_mcp_server_tools_and_resources_registered() -> None:
    mcp = build_proofrail_mcp_server()
    tools = await mcp.list_tools()
    names = {t.name for t in tools}
    assert {
        "propose_action",
        "get_action_status",
        "list_pending_approvals",
        "get_evidence_receipt",
    }.issubset(names)
