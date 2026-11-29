"""Unit tests for deterministic canonical request fingerprint computation."""

from uuid import UUID, uuid4

from proofrail.execution.fingerprint import compute_request_fingerprint


def test_identical_parameters_produce_identical_fingerprints() -> None:
    """Verify determinism across multiple runs with identical inputs."""
    env_id = uuid4()
    p1 = {"amount": 100, "currency": "USD", "items": ["a", "b"]}
    p2 = {"currency": "USD", "items": ["a", "b"], "amount": 100}  # Reordered keys
    outcome = {"delivered": True}

    fp1 = compute_request_fingerprint(
        action_type="payment.charge",
        target_system="stripe",
        environment_id=env_id,
        payload=p1,
        expected_outcome=outcome,
    )
    fp2 = compute_request_fingerprint(
        action_type="payment.charge",
        target_system="stripe",
        environment_id=env_id,
        payload=p2,
        expected_outcome=outcome,
    )

    assert fp1 == fp2
    assert len(fp1) == 64


def test_uuid_string_and_object_normalization() -> None:
    """Verify UUID objects and string representations normalize to identical fingerprints."""
    raw_uuid = "12345678-1234-5678-1234-567812345678"
    uuid_obj = UUID(raw_uuid)

    fp_obj = compute_request_fingerprint(
        action_type="user.create",
        target_system="auth0",
        environment_id=uuid_obj,
        payload={"ref": uuid_obj},
    )
    fp_str = compute_request_fingerprint(
        action_type="user.create",
        target_system="auth0",
        environment_id=raw_uuid,
        payload={"ref": raw_uuid},
    )

    assert fp_obj == fp_str


def test_payload_tampering_changes_fingerprint() -> None:
    """Verify any modification to the payload changes the resulting fingerprint."""
    env_id = uuid4()
    base_fp = compute_request_fingerprint(
        action_type="order.submit",
        target_system="erp",
        environment_id=env_id,
        payload={"amount": 50.0},
    )
    tampered_fp = compute_request_fingerprint(
        action_type="order.submit",
        target_system="erp",
        environment_id=env_id,
        payload={"amount": 50.01},
    )

    assert base_fp != tampered_fp


def test_target_system_or_action_type_change_changes_fingerprint() -> None:
    """Verify action_type and target_system alterations modify the fingerprint."""
    env_id = uuid4()
    fp1 = compute_request_fingerprint("deploy", "aws", env_id, {"v": 1})
    fp2 = compute_request_fingerprint("deploy", "gcp", env_id, {"v": 1})
    fp3 = compute_request_fingerprint("release", "aws", env_id, {"v": 1})

    assert fp1 != fp2
    assert fp1 != fp3


def test_all_ten_semantic_fields_independently_change_fingerprint() -> None:
    """Verify every one of the 10 semantically meaningful fields independently changes the fingerprint."""
    env_id = uuid4()
    agent_id = uuid4()

    base_args = {
        "action_type": "infra.provision",
        "target_system": "terraform",
        "environment_id": env_id,
        "agent_id": agent_id,
        "invocation_id": "inv-001",
        "payload": {"region": "us-east-1", "nodes": 3, "tags": {"env": "prod"}},
        "expected_outcome": {"status": "created", "cluster_ready": True},
        "risk_score": 0.25,
        "correlation_id": "corr-12345",
        "expires_in_seconds": 3600,
    }
    base_fp = compute_request_fingerprint(**base_args)
    assert len(base_fp) == 64

    # 1. action_type modification
    fp_action = compute_request_fingerprint(**{**base_args, "action_type": "infra.deprovision"})
    assert fp_action != base_fp

    # 2. target_system modification
    fp_target = compute_request_fingerprint(**{**base_args, "target_system": "cloudformation"})
    assert fp_target != base_fp

    # 3. environment_id modification
    fp_env = compute_request_fingerprint(**{**base_args, "environment_id": uuid4()})
    assert fp_env != base_fp

    # 4. agent_id modification
    fp_agent = compute_request_fingerprint(**{**base_args, "agent_id": uuid4()})
    assert fp_agent != base_fp

    # 5. invocation_id modification (different value and None)
    fp_inv = compute_request_fingerprint(**{**base_args, "invocation_id": "inv-002"})
    assert fp_inv != base_fp
    fp_inv_none = compute_request_fingerprint(**{**base_args, "invocation_id": None})
    assert fp_inv_none != base_fp

    # 6. payload modification
    fp_payload = compute_request_fingerprint(
        **{
            **base_args,
            "payload": {"region": "us-east-1", "nodes": 4, "tags": {"env": "prod"}},
        }
    )
    assert fp_payload != base_fp

    # 7. expected_outcome modification
    fp_outcome = compute_request_fingerprint(
        **{
            **base_args,
            "expected_outcome": {"status": "created", "cluster_ready": False},
        }
    )
    assert fp_outcome != base_fp

    # 8. risk_score modification
    fp_risk = compute_request_fingerprint(**{**base_args, "risk_score": 0.75})
    assert fp_risk != base_fp
    fp_risk_zero = compute_request_fingerprint(**{**base_args, "risk_score": 0.0})
    assert fp_risk_zero != base_fp

    # 9. correlation_id modification (different value and None)
    fp_corr = compute_request_fingerprint(**{**base_args, "correlation_id": "corr-99999"})
    assert fp_corr != base_fp
    fp_corr_none = compute_request_fingerprint(**{**base_args, "correlation_id": None})
    assert fp_corr_none != base_fp

    # 10. expires_in_seconds modification (different value and None)
    fp_expires = compute_request_fingerprint(**{**base_args, "expires_in_seconds": 7200})
    assert fp_expires != base_fp
    fp_expires_none = compute_request_fingerprint(**{**base_args, "expires_in_seconds": None})
    assert fp_expires_none != base_fp

    # Verify all variations produce distinct fingerprints
    all_fps = {
        base_fp,
        fp_action,
        fp_target,
        fp_env,
        fp_agent,
        fp_inv,
        fp_payload,
        fp_outcome,
        fp_risk,
        fp_corr,
        fp_expires,
    }
    assert len(all_fps) == 11, "All 10 field modifications must produce distinct fingerprints!"


def test_dictionary_key_ordering_deep_invariance() -> None:
    """Verify multi-level nested dictionaries and lists of dicts maintain identical fingerprints regardless of key ordering."""
    env_id = uuid4()
    agent_id = uuid4()

    d1 = {
        "z_section": {
            "m_list": [{"b": 2, "a": 1}, {"y": 20, "x": 10}],
            "d_dict": {"k2": "val2", "k1": "val1"},
        },
        "a_section": {"inner": {"c": 3, "b": 2, "a": 1}},
    }
    d2 = {
        "a_section": {"inner": {"a": 1, "c": 3, "b": 2}},
        "z_section": {
            "d_dict": {"k1": "val1", "k2": "val2"},
            "m_list": [{"a": 1, "b": 2}, {"x": 10, "y": 20}],
        },
    }

    fp1 = compute_request_fingerprint(
        action_type="data.process",
        target_system="spark",
        environment_id=env_id,
        agent_id=agent_id,
        payload=d1,
        expected_outcome={"metrics": {"records": 100, "errors": 0}},
    )
    fp2 = compute_request_fingerprint(
        action_type="data.process",
        target_system="spark",
        environment_id=env_id,
        agent_id=agent_id,
        payload=d2,
        expected_outcome={"metrics": {"errors": 0, "records": 100}},
    )
    assert fp1 == fp2


def test_uuid_representations_normalize_consistently() -> None:
    """Verify UUID normalization across objects, lowercase, uppercase, non-hyphenated, and whitespace representations for top-level UUIDs and typed UUID objects."""
    raw = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"
    env_obj = UUID(raw)
    env_lower = raw.lower()
    env_upper = raw.upper()
    env_no_hyphens = raw.replace("-", "")
    env_whitespace = f"   {raw}   "

    agent_raw = "e2b3c4d5-6f7a-8b9c-0d1e-2f3a4b5c6d7e"
    agent_obj = UUID(agent_raw)
    agent_upper = agent_raw.upper()
    agent_no_hyphens = agent_raw.replace("-", "")

    fp1 = compute_request_fingerprint(
        action_type="user.sync",
        target_system="ldap",
        environment_id=env_obj,
        agent_id=agent_obj,
        payload={"ref": env_obj, "nested": {"agent": agent_obj}},
    )
    fp2 = compute_request_fingerprint(
        action_type="user.sync",
        target_system="ldap",
        environment_id=env_lower,
        agent_id=agent_upper,
        payload={"ref": UUID(env_upper), "nested": {"agent": UUID(agent_no_hyphens)}},
    )
    fp3 = compute_request_fingerprint(
        action_type="user.sync",
        target_system="ldap",
        environment_id=env_no_hyphens,
        agent_id=agent_raw,
        payload={"ref": UUID(raw), "nested": {"agent": UUID(agent_upper)}},
    )
    fp4 = compute_request_fingerprint(
        action_type="user.sync",
        target_system="ldap",
        environment_id=env_whitespace,
        agent_id=agent_raw,
        payload={"ref": env_obj, "nested": {"agent": agent_obj}},
    )

    assert fp1 == fp2
    assert fp2 == fp3
    assert fp3 == fp4


def test_numeric_normalization_determinism() -> None:
    """Verify integer and float equivalents normalize to identical fingerprints."""
    env_id = uuid4()
    agent_id = uuid4()

    # Integral floats vs pure integers
    fp_int = compute_request_fingerprint(
        action_type="billing.charge",
        target_system="stripe",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"amount": 100, "count": 1, "zero": 0},
        risk_score=0,
        expires_in_seconds=3600,
    )
    fp_float = compute_request_fingerprint(
        action_type="billing.charge",
        target_system="stripe",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"amount": 100.0, "count": 1.0, "zero": 0.0},
        risk_score=0.0,
        expires_in_seconds=3600,
    )
    fp_neg_zero = compute_request_fingerprint(
        action_type="billing.charge",
        target_system="stripe",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"amount": 100, "count": 1, "zero": -0.0},
        risk_score=None,  # None defaults to 0.0 -> 0
        expires_in_seconds=3600,
    )

    assert fp_int == fp_float
    assert fp_float == fp_neg_zero


def test_string_whitespace_trimming() -> None:
    """Verify string fields trim leading and trailing whitespace consistently."""
    env_id = uuid4()
    agent_id = uuid4()

    fp_clean = compute_request_fingerprint(
        action_type="vm.restart",
        target_system="vsphere",
        environment_id=env_id,
        agent_id=agent_id,
        invocation_id="inv-prod-01",
        correlation_id="corr-batch-99",
    )
    fp_padded = compute_request_fingerprint(
        action_type="   vm.restart   ",
        target_system="  vsphere  ",
        environment_id=env_id,
        agent_id=agent_id,
        invocation_id="  inv-prod-01  ",
        correlation_id="   corr-batch-99   ",
    )
    assert fp_clean == fp_padded


def test_unrounded_risk_score_differs_beyond_tenth_decimal() -> None:
    """Verify distinct risk scores differing beyond 10 decimal places produce different fingerprints."""
    env_id = uuid4()
    agent_id = uuid4()

    fp1 = compute_request_fingerprint(
        action_type="risk.evaluate",
        target_system="engine",
        environment_id=env_id,
        agent_id=agent_id,
        risk_score=0.12345678901,
    )
    fp2 = compute_request_fingerprint(
        action_type="risk.evaluate",
        target_system="engine",
        environment_id=env_id,
        agent_id=agent_id,
        risk_score=0.12345678902,
    )

    assert fp1 != fp2


def test_payload_floats_differing_beyond_ten_decimals_produce_different_fingerprints() -> None:
    """Verify payload floating point numbers differing at 11th decimal place do not collapse."""
    env_id = uuid4()
    agent_id = uuid4()

    fp1 = compute_request_fingerprint(
        action_type="calc.rate",
        target_system="pricing",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"rate": 1.00000000001},
    )
    fp2 = compute_request_fingerprint(
        action_type="calc.rate",
        target_system="pricing",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"rate": 1.00000000002},
    )

    assert fp1 != fp2


def test_integral_equivalence_preserved_without_lossy_rounding() -> None:
    """Verify integral float 1.0 and integer 1 produce identical fingerprints."""
    env_id = uuid4()
    agent_id = uuid4()

    fp_int = compute_request_fingerprint(
        action_type="item.count",
        target_system="inventory",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"count": 1},
    )
    fp_float = compute_request_fingerprint(
        action_type="item.count",
        target_system="inventory",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"count": 1.0},
    )

    assert fp_int == fp_float


def test_legacy_fingerprint_v1_and_v2_distinction() -> None:
    """Verify compute_legacy_request_fingerprint matches v1 and differs from v2 when extra fields exist."""
    env_id = uuid4()
    agent_id = uuid4()
    payload = {"k": "v"}
    outcome = {"ok": True}

    from proofrail.execution.fingerprint import (
        FINGERPRINT_VERSION_V1,
        FINGERPRINT_VERSION_V2,
        compute_legacy_request_fingerprint,
    )

    fp_legacy = compute_legacy_request_fingerprint(
        action_type="action.run",
        target_system="runner",
        environment_id=env_id,
        payload=payload,
        expected_outcome=outcome,
    )
    fp_v1 = compute_request_fingerprint(
        action_type="action.run",
        target_system="runner",
        environment_id=env_id,
        agent_id=agent_id,
        payload=payload,
        expected_outcome=outcome,
        version=FINGERPRINT_VERSION_V1,
    )
    fp_v2 = compute_request_fingerprint(
        action_type="action.run",
        target_system="runner",
        environment_id=env_id,
        agent_id=agent_id,
        payload=payload,
        expected_outcome=outcome,
        version=FINGERPRINT_VERSION_V2,
    )

    assert fp_legacy == fp_v1
    assert fp_v1 != fp_v2


def test_historical_v1_golden_fingerprints_match_exact_fixtures() -> None:
    """Verify compute_legacy_request_fingerprint reproduces fixed golden digests from original pre-P1-02 implementation.

    These golden hashes are hardcoded constants derived directly from the original v1 algorithm.
    They verify that original v1 canonicalization semantics are preserved independently of v2.
    """
    from proofrail.execution.fingerprint import (
        FINGERPRINT_VERSION_V1,
        compute_legacy_request_fingerprint,
    )

    # Fixture 1: Standard types
    fp1 = compute_legacy_request_fingerprint(
        action_type="payment.charge",
        target_system="stripe",
        environment_id="12345678-1234-5678-1234-567812345678",
        payload={"amount": 1500, "currency": "USD"},
        expected_outcome={"status": "succeeded"},
    )
    assert fp1 == "d2b714ba1036c09ed82e178fd03fc20a2344ef48188a24cb2c4c4b0a96541f0e"

    # Fixture 2: UUID instance, nested lists and dicts with reordering
    fp2 = compute_legacy_request_fingerprint(
        action_type="data.sync",
        target_system="warehouse",
        environment_id=UUID("abcdefab-cdef-abcd-efab-cdefabcdefab"),
        payload={"z": 1, "a": [3, 2, {"k": "v"}], "m": {"b": 2, "a": 1}},
        expected_outcome={"synced": True},
    )
    assert fp2 == "23ae20eada4001bf790feab43eb311e11492ec49a7f9b09818c0a62eec319a12"

    # Fixture 3: Floating point value and string with padding (v1 preserved string padding in values)
    fp3 = compute_legacy_request_fingerprint(
        action_type="calc.rate",
        target_system="pricing",
        environment_id="00000000-0000-0000-0000-000000000000",
        payload={"rate": 1.0, "notes": "  padded string  "},
        expected_outcome={"done": True},
    )
    assert fp3 == "b53a74c8ae6542b9aa54195c3c4db9080a290d0a132e547970cbb22be6fd9b82"

    # Fixture 4: Empty payload and empty expected outcome
    fp4 = compute_legacy_request_fingerprint(
        action_type="health.ping",
        target_system="internal",
        environment_id="11111111-2222-3333-4444-555555555555",
        payload={},
        expected_outcome={},
    )
    assert fp4 == "daf3c290738575016d0dd7d9f6106349fe85fd54aa236f6c1feb84d3ae78e351"

    # Also verify compute_request_fingerprint(version=FINGERPRINT_VERSION_V1) matches
    fp1_via_v1_flag = compute_request_fingerprint(
        action_type="payment.charge",
        target_system="stripe",
        environment_id="12345678-1234-5678-1234-567812345678",
        payload={"amount": 1500, "currency": "USD"},
        expected_outcome={"status": "succeeded"},
        version=FINGERPRINT_VERSION_V1,
    )
    assert fp1_via_v1_flag == "d2b714ba1036c09ed82e178fd03fc20a2344ef48188a24cb2c4c4b0a96541f0e"


def test_exact_payload_semantics_and_whitespace_preservation() -> None:
    """Verify exact payload semantics: string whitespace, dict keys, list order, and opaque strings."""
    env_id = uuid4()
    agent_id = uuid4()

    # 1. Payload string "deploy " and "deploy" produce different fingerprints
    fp_deploy_padded = compute_request_fingerprint(
        action_type="app.deploy",
        target_system="k8s",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"command": "deploy "},
    )
    fp_deploy_clean = compute_request_fingerprint(
        action_type="app.deploy",
        target_system="k8s",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"command": "deploy"},
    )
    assert fp_deploy_padded != fp_deploy_clean

    # 2. Payload string " value" and "value" produce different fingerprints
    fp_val_padded = compute_request_fingerprint(
        action_type="config.set",
        target_system="consul",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"key": " value"},
    )
    fp_val_clean = compute_request_fingerprint(
        action_type="config.set",
        target_system="consul",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"key": "value"},
    )
    assert fp_val_padded != fp_val_clean

    # 3. Dictionary key "name" and " name " produce different fingerprints
    fp_key_clean = compute_request_fingerprint(
        action_type="user.create",
        target_system="idp",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"name": "test"},
    )
    fp_key_padded = compute_request_fingerprint(
        action_type="user.create",
        target_system="idp",
        environment_id=env_id,
        agent_id=agent_id,
        payload={" name ": "test"},
    )
    assert fp_key_clean != fp_key_padded

    # 4. Reordered dictionary keys still produce identical fingerprints
    fp_reorder_1 = compute_request_fingerprint(
        action_type="data.sync",
        target_system="db",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"a": 1, "b": 2, "c": {"x": 10, "y": 20}},
    )
    fp_reorder_2 = compute_request_fingerprint(
        action_type="data.sync",
        target_system="db",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"b": 2, "c": {"y": 20, "x": 10}, "a": 1},
    )
    assert fp_reorder_1 == fp_reorder_2

    # 5. Nested whitespace-sensitive strings remain distinct
    fp_nested_1 = compute_request_fingerprint(
        action_type="script.run",
        target_system="runner",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"config": {"path": "/etc/app/config.json "}},
    )
    fp_nested_2 = compute_request_fingerprint(
        action_type="script.run",
        target_system="runner",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"config": {"path": "/etc/app/config.json"}},
    )
    assert fp_nested_1 != fp_nested_2

    # 6. List ordering remains significant
    fp_list_1 = compute_request_fingerprint(
        action_type="pipeline.run",
        target_system="ci",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"steps": ["build", "test", "deploy"]},
    )
    fp_list_2 = compute_request_fingerprint(
        action_type="pipeline.run",
        target_system="ci",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"steps": ["build", "deploy", "test"]},
    )
    assert fp_list_1 != fp_list_2

    # 7. Opaque strings resembling UUIDs are not reinterpreted as UUIDs
    raw_uuid_str = "abcdefab-cdef-abcd-efab-cdefabcdefab"
    fp_uuid_lower = compute_request_fingerprint(
        action_type="token.validate",
        target_system="vault",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"token": raw_uuid_str.lower()},
    )
    fp_uuid_upper = compute_request_fingerprint(
        action_type="token.validate",
        target_system="vault",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"token": raw_uuid_str.upper()},
    )
    fp_uuid_padded = compute_request_fingerprint(
        action_type="token.validate",
        target_system="vault",
        environment_id=env_id,
        agent_id=agent_id,
        payload={"token": f"  {raw_uuid_str}  "},
    )
    assert fp_uuid_lower != fp_uuid_upper
    assert fp_uuid_lower != fp_uuid_padded

    # 8. Expected outcome exact whitespace semantics
    fp_outcome_1 = compute_request_fingerprint(
        action_type="query.run",
        target_system="analytics",
        environment_id=env_id,
        agent_id=agent_id,
        expected_outcome={"result": "SUCCESS "},
    )
    fp_outcome_2 = compute_request_fingerprint(
        action_type="query.run",
        target_system="analytics",
        environment_id=env_id,
        agent_id=agent_id,
        expected_outcome={"result": "SUCCESS"},
    )
    assert fp_outcome_1 != fp_outcome_2
