"""PROOFRAIL Database Models Package.

Exports all SQLAlchemy 2.x declarative models across all architecture-mandated schemas:
- identity: Organization, Tenant, Environment, Agent, User, ApiKey
- policy: Policy, PolicyVersion
- execution: FencingCoordination, Action, ActionAttempt, ActionDispatchGate, EgressJournal
- approval: ApprovalRequest, ApprovalVote
- verification: VerificationProbe
- recovery: ReconciliationJob, QuarantinedEntity
- evidence: PendingEvent, EvidenceRecord, MerkleAnchor, EphemeralVaultKey
"""

from proofrail.infrastructure.database.base import Base, TimestampMixin
from proofrail.infrastructure.database.models.approval import ApprovalRequest, ApprovalVote
from proofrail.infrastructure.database.models.evidence import (
    AdapterIdentity,
    ConsumedEvidenceReceipt,
    EphemeralVaultKey,
    EvidenceRecord,
    MerkleAnchor,
    PendingEvent,
)
from proofrail.infrastructure.database.models.execution import (
    Action,
    ActionAttempt,
    ActionDispatchGate,
    AuthorizationEvidence,
    DispatchOutbox,
    EgressCredential,
    EgressJournal,
    FencingCoordination,
    ProtectedDispatchPayload,
)
from proofrail.infrastructure.database.models.identity import (
    Agent,
    ApiKey,
    Environment,
    Organization,
    Tenant,
    TenantMembership,
    User,
    UserInvitation,
)
from proofrail.infrastructure.database.models.policy import Policy, PolicyVersion
from proofrail.infrastructure.database.models.recovery import QuarantinedEntity, ReconciliationJob
from proofrail.infrastructure.database.models.verification import VerificationProbe

__all__ = [
    "Base",
    "TimestampMixin",
    # identity
    "Organization",
    "Tenant",
    "Environment",
    "Agent",
    "User",
    "ApiKey",
    "TenantMembership",
    "UserInvitation",
    # policy
    "Policy",
    "PolicyVersion",
    # execution
    "FencingCoordination",
    "Action",
    "ActionAttempt",
    "ActionDispatchGate",
    "AuthorizationEvidence",
    "EgressJournal",
    "EgressCredential",
    "DispatchOutbox",
    "ProtectedDispatchPayload",
    # approval
    "ApprovalRequest",
    "ApprovalVote",
    # verification
    "VerificationProbe",
    # recovery
    "ReconciliationJob",
    "QuarantinedEntity",
    # evidence
    "AdapterIdentity",
    "ConsumedEvidenceReceipt",
    "PendingEvent",
    "EvidenceRecord",
    "MerkleAnchor",
    "EphemeralVaultKey",
]
