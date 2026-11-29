"""Unit tests for SQLAlchemy 2.x model mappings and schema invariants."""

from proofrail.infrastructure.database.models import (
    Action,
    ActionAttempt,
    ActionDispatchGate,
    Agent,
    ApiKey,
    ApprovalRequest,
    ApprovalVote,
    Base,
    EgressJournal,
    Environment,
    EphemeralVaultKey,
    EvidenceRecord,
    FencingCoordination,
    MerkleAnchor,
    Organization,
    PendingEvent,
    Policy,
    PolicyVersion,
    QuarantinedEntity,
    ReconciliationJob,
    Tenant,
    TenantMembership,
    User,
    UserInvitation,
    VerificationProbe,
)


def test_schema_mappings() -> None:
    """Verify that models are bound to their respective architecture schemas."""
    assert Organization.__table__.schema == "identity"
    assert Tenant.__table__.schema == "identity"
    assert Environment.__table__.schema == "identity"
    assert Agent.__table__.schema == "identity"
    assert User.__table__.schema == "identity"
    assert ApiKey.__table__.schema == "identity"
    assert TenantMembership.__table__.schema == "identity"
    assert UserInvitation.__table__.schema == "identity"

    assert Policy.__table__.schema == "policy"
    assert PolicyVersion.__table__.schema == "policy"

    assert FencingCoordination.__table__.schema == "execution"
    assert Action.__table__.schema == "execution"
    assert ActionAttempt.__table__.schema == "execution"
    assert ActionDispatchGate.__table__.schema == "execution"
    assert EgressJournal.__table__.schema == "execution"

    assert ApprovalRequest.__table__.schema == "approval"
    assert ApprovalVote.__table__.schema == "approval"

    assert VerificationProbe.__table__.schema == "verification"

    assert ReconciliationJob.__table__.schema == "recovery"
    assert QuarantinedEntity.__table__.schema == "recovery"

    assert PendingEvent.__table__.schema == "evidence"
    assert EvidenceRecord.__table__.schema == "evidence"
    assert MerkleAnchor.__table__.schema == "evidence"
    assert EphemeralVaultKey.__table__.schema == "evidence"


def test_primary_keys() -> None:
    """Verify primary key columns across critical models."""
    assert "id" in [c.name for c in Organization.__table__.primary_key]
    assert "id" in [c.name for c in Tenant.__table__.primary_key]
    assert "id" in [c.name for c in Action.__table__.primary_key]
    assert "counter_name" in [c.name for c in FencingCoordination.__table__.primary_key]
    assert "action_id" in [c.name for c in ActionDispatchGate.__table__.primary_key]


def test_metadata_tables_count() -> None:
    """Verify that all required tables are registered in the global metadata."""
    expected_tables = {
        "identity.organizations",
        "identity.tenants",
        "identity.environments",
        "identity.agents",
        "identity.users",
        "identity.api_keys",
        "policy.policies",
        "policy.policy_versions",
        "execution.fencing_coordination",
        "execution.actions",
        "execution.action_attempts",
        "execution.action_dispatch_gates",
        "execution.egress_journal",
        "approval.approval_requests",
        "approval.approval_votes",
        "verification.verification_probes",
        "recovery.reconciliation_jobs",
        "recovery.quarantined_entities",
        "evidence.pending_events",
        "evidence.evidence_records",
        "evidence.merkle_anchors",
        "evidence.ephemeral_vault_keys",
    }
    actual_tables = set(Base.metadata.tables.keys())
    assert expected_tables.issubset(actual_tables)
