"""Initial PROOFRAIL multi-schema relational architecture.

Revision ID: 0001_initial_schema
Revises: None
Create Date: 2026-11-19 21:45:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SCHEMAS = [
    "identity",
    "policy",
    "execution",
    "approval",
    "verification",
    "recovery",
    "evidence",
]


def upgrade() -> None:
    # 1. Extensions
    op.execute('CREATE EXTENSION IF NOT EXISTS "uuid-ossp"')
    op.execute('CREATE EXTENSION IF NOT EXISTS "pgcrypto"')

    # 2. Schemas
    for schema in SCHEMAS:
        op.execute(f"CREATE SCHEMA IF NOT EXISTS {schema}")

    # 3. SCHEMA: identity
    op.create_table(
        "organizations",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("billing_tier", sa.String(length=32), server_default="standard", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_organizations")),
        sa.UniqueConstraint("slug", name=op.f("uq_organizations_slug")),
        schema="identity",
    )

    op.create_table(
        "tenants",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="active", nullable=False),
        sa.Column(
            "quotas",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text(
                '\'{"max_actions_per_month": 100000, "max_concurrent_workflows": 50}\'::jsonb'
            ),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organization_id"],
            ["identity.organizations.id"],
            name=op.f("fk_tenants_organization_id_organizations"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tenants")),
        sa.UniqueConstraint("organization_id", "slug", name="uq_org_tenant_slug"),
        schema="identity",
    )

    op.create_table(
        "environments",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("slug", sa.String(length=64), nullable=False),
        sa.Column("is_production", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_environments_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_environments")),
        sa.UniqueConstraint("tenant_id", "slug", name="uq_tenant_env_slug"),
        schema="identity",
    )

    op.create_table(
        "agents",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("framework", sa.String(length=64), server_default="custom", nullable=False),
        sa.Column("identity_urn", sa.String(length=255), nullable=False),
        sa.Column(
            "permissions",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_agents_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agents")),
        sa.UniqueConstraint("identity_urn", name=op.f("uq_agents_identity_urn")),
        schema="identity",
    )

    op.create_table(
        "users",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=64), server_default="operator", nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_users_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("tenant_id", "email", name="uq_tenant_user_email"),
        schema="identity",
    )

    op.create_table(
        "api_keys",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("key_prefix", sa.String(length=16), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column(
            "scopes",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text('\'["actions:propose", "actions:read"]\'::jsonb'),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["identity.agents.id"],
            name=op.f("fk_api_keys_agent_id_agents"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_api_keys_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_api_keys")),
        sa.UniqueConstraint("key_hash", name=op.f("uq_api_keys_key_hash")),
        schema="identity",
    )

    # 4. SCHEMA: policy
    op.create_table(
        "policies",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("target_system", sa.String(length=128), nullable=False),
        sa.Column("action_type", sa.String(length=128), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_policies_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policies")),
        schema="policy",
    )

    op.create_table(
        "policy_versions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("policy_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("cel_expression", sa.Text(), nullable=False),
        sa.Column("effect", sa.String(length=32), nullable=False),
        sa.Column(
            "approval_config",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("risk_weight", sa.Float(), server_default=sa.text("0.5"), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["identity.users.id"],
            name=op.f("fk_policy_versions_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["policy.policies.id"],
            name=op.f("fk_policy_versions_policy_id_policies"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_versions")),
        sa.UniqueConstraint("policy_id", "version_number", name="uq_policy_version"),
        schema="policy",
    )

    # 5. SCHEMA: execution
    op.create_table(
        "fencing_coordination",
        sa.Column("counter_name", sa.String(length=64), nullable=False),
        sa.Column("current_token", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "last_reseeded_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("counter_name", name=op.f("pk_fencing_coordination")),
        schema="execution",
    )
    # Seed authoritative cluster monotonic counter
    op.execute(
        "INSERT INTO execution.fencing_coordination (counter_name, current_token) "
        "VALUES ('global_action_fencing', 0) ON CONFLICT DO NOTHING"
    )

    op.create_table(
        "actions",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("environment_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("invocation_id", sa.String(length=128), nullable=False),
        sa.Column("operation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action_type", sa.String(length=128), nullable=False),
        sa.Column("target_system", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=64), server_default="PROPOSED", nullable=False),
        sa.Column(
            "last_fencing_token", sa.BigInteger(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("sanitized_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("wire_payload_digest", sa.String(length=64), nullable=False),
        sa.Column("ephemeral_vault_uri", sa.String(length=1024), nullable=True),
        sa.Column("expected_outcome", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("risk_score", sa.Float(), server_default=sa.text("0.0"), nullable=False),
        sa.Column("correlation_id", sa.String(length=255), nullable=False),
        sa.Column("temporal_workflow_id", sa.String(length=255), nullable=True),
        sa.Column("error_summary", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["agent_id"],
            ["identity.agents.id"],
            name=op.f("fk_actions_agent_id_agents"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["environment_id"],
            ["identity.environments.id"],
            name=op.f("fk_actions_environment_id_environments"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_actions_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_actions")),
        sa.UniqueConstraint("temporal_workflow_id", name=op.f("uq_actions_temporal_workflow_id")),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_tenant_idempotency"),
        sa.UniqueConstraint("tenant_id", "invocation_id", name="uq_actions_tenant_invocation"),
        sa.UniqueConstraint("tenant_id", "operation_id", name="uq_actions_tenant_operation"),
        schema="execution",
    )

    op.create_table(
        "action_attempts",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("fencing_token", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("http_status_code", sa.Integer(), nullable=True),
        sa.Column(
            "sanitized_request_headers", postgresql.JSONB(astext_type=sa.Text()), nullable=True
        ),
        sa.Column("sanitized_request", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "sanitized_response_headers", postgresql.JSONB(astext_type=sa.Text()), nullable=True
        ),
        sa.Column("sanitized_response", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("wire_payload_digest", sa.String(length=64), nullable=False),
        sa.Column("ephemeral_vault_uri", sa.String(length=1024), nullable=True),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "completed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["execution.actions.id"],
            name=op.f("fk_action_attempts_action_id_actions"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_action_attempts")),
        sa.UniqueConstraint("action_id", "attempt_number", name="uq_action_attempt"),
        schema="execution",
    )

    op.create_table(
        "action_dispatch_gates",
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("gate_state", sa.String(length=32), server_default="IDLE", nullable=False),
        sa.Column(
            "active_fencing_token", sa.BigInteger(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column("active_journal_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("active_proxy_id", sa.String(length=64), nullable=True),
        sa.Column("gate_acquired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("heartbeat_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["execution.actions.id"],
            name=op.f("fk_action_dispatch_gates_action_id_actions"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_action_dispatch_gates_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("action_id", name=op.f("pk_action_dispatch_gates")),
        schema="execution",
    )

    op.create_table(
        "egress_journal",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("fencing_token", sa.BigInteger(), nullable=False),
        sa.Column("operation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_endpoint", sa.String(length=512), nullable=False),
        sa.Column("payload_digest", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="ADMITTED", nullable=False),
        sa.Column("proxy_id", sa.String(length=64), nullable=False),
        sa.Column("dispatched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_summary", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["execution.actions.id"],
            name=op.f("fk_egress_journal_action_id_actions"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_egress_journal_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_egress_journal")),
        schema="execution",
    )

    # 6. SCHEMA: approval
    op.create_table(
        "approval_requests",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="PENDING", nullable=False),
        sa.Column("required_approvals", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column(
            "approver_roles",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text('\'["admin", "security_lead"]\'::jsonb'),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["execution.actions.id"],
            name=op.f("fk_approval_requests_action_id_actions"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_approval_requests_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approval_requests")),
        schema="approval",
    )

    op.create_table(
        "approval_votes",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("approval_request_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("signature", sa.String(length=512), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["approval_request_id"],
            ["approval.approval_requests.id"],
            name=op.f("fk_approval_votes_approval_request_id_approval_requests"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["identity.users.id"],
            name=op.f("fk_approval_votes_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_approval_votes")),
        sa.UniqueConstraint("approval_request_id", "user_id", name="uq_approval_user_vote"),
        schema="approval",
    )

    # 7. SCHEMA: verification
    op.create_table(
        "verification_probes",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("probe_number", sa.Integer(), nullable=False),
        sa.Column("verification_mode", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("probe_query", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("observed_state", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "assertion_passed", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("failure_reason", sa.Text(), nullable=True),
        sa.Column(
            "probed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["execution.actions.id"],
            name=op.f("fk_verification_probes_action_id_actions"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_verification_probes")),
        sa.UniqueConstraint("action_id", "probe_number", name="uq_action_probe"),
        schema="verification",
    )

    # 8. SCHEMA: recovery
    op.create_table(
        "reconciliation_jobs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("trigger_reason", sa.String(length=64), nullable=False),
        sa.Column(
            "compensation_classification",
            sa.String(length=32),
            server_default="QUARANTINE_AND_ISOLATE",
            nullable=False,
        ),
        sa.Column("status", sa.String(length=32), server_default="IN_PROGRESS", nullable=False),
        sa.Column("compensation_strategy", sa.String(length=64), nullable=False),
        sa.Column("compensation_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("execution_result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["execution.actions.id"],
            name=op.f("fk_reconciliation_jobs_action_id_actions"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_reconciliation_jobs")),
        schema="recovery",
    )

    op.create_table(
        "quarantined_entities",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entity_urn", sa.String(length=255), nullable=False),
        sa.Column("quarantine_reason", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), server_default="QUARANTINED", nullable=False),
        sa.Column("resolved_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("resolution_action", sa.String(length=64), nullable=True),
        sa.Column("resolution_audit_note", sa.Text(), nullable=True),
        sa.Column(
            "quarantined_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["execution.actions.id"],
            name=op.f("fk_quarantined_entities_action_id_actions"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["resolved_by"],
            ["identity.users.id"],
            name=op.f("fk_quarantined_entities_resolved_by_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_quarantined_entities_tenant_id_tenants"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_quarantined_entities")),
        schema="recovery",
    )

    # 9. SCHEMA: evidence
    op.create_table(
        "pending_events",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("payload_hash", sa.String(length=64), nullable=False),
        sa.Column("platform_signature", sa.String(length=512), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_pending_events")),
        schema="evidence",
    )

    op.execute(
        """
        CREATE TABLE evidence.evidence_records (
            id UUID DEFAULT gen_random_uuid(),
            tenant_id UUID NOT NULL,
            action_id UUID NOT NULL,
            event_type VARCHAR(64) NOT NULL,
            sequence_number BIGINT NOT NULL,
            prev_block_hash VARCHAR(64) NOT NULL,
            payload_hash VARCHAR(64) NOT NULL,
            block_hash VARCHAR(64) NOT NULL,
            platform_signature VARCHAR(512) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY (tenant_id, created_at, id)
        ) PARTITION BY RANGE (created_at);
        """
    )

    op.execute(
        """
        CREATE TABLE evidence.evidence_records_2026_11 PARTITION OF evidence.evidence_records
            FOR VALUES FROM ('2026-11-01 00:00:00+00') TO ('2026-12-01 00:00:00+00');
        CREATE TABLE evidence.evidence_records_2026_12 PARTITION OF evidence.evidence_records
            FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
        """
    )

    op.create_table(
        "merkle_anchors",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("merkle_root", sa.String(length=64), nullable=False),
        sa.Column("key_version", sa.String(length=32), server_default="v1", nullable=False),
        sa.Column("start_sequence", sa.BigInteger(), nullable=False),
        sa.Column("end_sequence", sa.BigInteger(), nullable=False),
        sa.Column("total_events", sa.Integer(), nullable=False),
        sa.Column("signed_manifest_uri", sa.String(length=1024), nullable=False),
        sa.Column("signature", sa.String(length=512), nullable=False),
        sa.Column(
            "anchored_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_merkle_anchors")),
        sa.UniqueConstraint("merkle_root", name=op.f("uq_merkle_anchors_merkle_root")),
        schema="evidence",
    )

    op.create_table(
        "ephemeral_vault_keys",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("tenant_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("attempt_number", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("kms_key_path", sa.String(length=512), nullable=False),
        sa.Column("s3_uri", sa.String(length=1024), nullable=False),
        sa.Column("iv", sa.LargeBinary(), nullable=False),
        sa.Column("auth_tag", sa.LargeBinary(), nullable=False),
        sa.Column("erasure_stage", sa.String(length=64), server_default="ACTIVE", nullable=False),
        sa.Column("is_shredded", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("active_erasure_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("backup_retention_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("permanent_destruction_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("clock_timestamp()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["action_id"],
            ["execution.actions.id"],
            name=op.f("fk_ephemeral_vault_keys_action_id_actions"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["identity.tenants.id"],
            name=op.f("fk_ephemeral_vault_keys_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ephemeral_vault_keys")),
        sa.UniqueConstraint(
            "tenant_id", "action_id", "attempt_number", name="uq_ephemeral_vault_record"
        ),
        schema="evidence",
    )

    # 10. Database Triggers for Tamper Protection
    op.execute(
        """
        CREATE OR REPLACE FUNCTION evidence.prevent_evidence_tampering()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'SECURITY VIOLATION: Updates and deletes are prohibited on evidence.evidence_records. Row ID: %', OLD.id
                USING ERRCODE = 'integrity_constraint_violation';
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER trg_immutable_evidence_records
        BEFORE UPDATE OR DELETE ON evidence.evidence_records
        FOR EACH ROW EXECUTE FUNCTION evidence.prevent_evidence_tampering();
        """
    )

    # 11. Performance Indexes
    op.execute("CREATE INDEX idx_actions_tenant_status ON execution.actions(tenant_id, status);")
    op.execute(
        "CREATE INDEX idx_actions_tenant_created ON execution.actions(tenant_id, created_at DESC);"
    )
    op.execute(
        "CREATE INDEX idx_actions_correlation ON execution.actions(tenant_id, correlation_id);"
    )
    op.execute("CREATE INDEX idx_actions_operation ON execution.actions(operation_id);")
    op.execute("CREATE INDEX idx_attempts_fencing ON execution.action_attempts(fencing_token);")

    op.execute(
        "CREATE INDEX idx_pending_events_tenant ON evidence.pending_events(tenant_id, created_at);"
    )
    op.execute(
        "CREATE INDEX idx_evidence_tenant_sequence ON evidence.evidence_records(tenant_id, sequence_number);"
    )
    op.execute("CREATE INDEX idx_evidence_action ON evidence.evidence_records(action_id);")
    op.execute(
        "CREATE INDEX idx_vault_keys_action ON evidence.ephemeral_vault_keys(tenant_id, action_id);"
    )

    # 12. Row-Level Security (RLS) Policies on ALL Tenant-Scoped Tables
    op.execute(
        """
        -- 1. Direct tenant-owned tables
        ALTER TABLE identity.tenants ENABLE ROW LEVEL SECURITY;
        ALTER TABLE identity.tenants FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_tenants ON identity.tenants FOR ALL
            USING (id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE identity.environments ENABLE ROW LEVEL SECURITY;
        ALTER TABLE identity.environments FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_environments ON identity.environments FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE identity.agents ENABLE ROW LEVEL SECURITY;
        ALTER TABLE identity.agents FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_agents ON identity.agents FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE identity.users ENABLE ROW LEVEL SECURITY;
        ALTER TABLE identity.users FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_users ON identity.users FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE identity.api_keys ENABLE ROW LEVEL SECURITY;
        ALTER TABLE identity.api_keys FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_api_keys ON identity.api_keys FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE policy.policies ENABLE ROW LEVEL SECURITY;
        ALTER TABLE policy.policies FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_policies ON policy.policies FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        -- Child table: policy_versions (protected via parent policies.tenant_id)
        ALTER TABLE policy.policy_versions ENABLE ROW LEVEL SECURITY;
        ALTER TABLE policy.policy_versions FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_policy_versions ON policy.policy_versions FOR ALL
            USING (EXISTS (SELECT 1 FROM policy.policies p WHERE p.id = policy_versions.policy_id AND p.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID))
            WITH CHECK (EXISTS (SELECT 1 FROM policy.policies p WHERE p.id = policy_versions.policy_id AND p.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID));

        ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY;
        ALTER TABLE execution.actions FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_actions ON execution.actions FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        -- Child table: action_attempts (protected via parent actions.tenant_id)
        ALTER TABLE execution.action_attempts ENABLE ROW LEVEL SECURITY;
        ALTER TABLE execution.action_attempts FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_action_attempts ON execution.action_attempts FOR ALL
            USING (EXISTS (SELECT 1 FROM execution.actions a WHERE a.id = action_attempts.action_id AND a.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID))
            WITH CHECK (EXISTS (SELECT 1 FROM execution.actions a WHERE a.id = action_attempts.action_id AND a.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID));

        ALTER TABLE execution.action_dispatch_gates ENABLE ROW LEVEL SECURITY;
        ALTER TABLE execution.action_dispatch_gates FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_dispatch_gates ON execution.action_dispatch_gates FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE execution.egress_journal ENABLE ROW LEVEL SECURITY;
        ALTER TABLE execution.egress_journal FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_egress_journal ON execution.egress_journal FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE approval.approval_requests ENABLE ROW LEVEL SECURITY;
        ALTER TABLE approval.approval_requests FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_approval_requests ON approval.approval_requests FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        -- Child table: approval_votes (protected via parent approval_requests.tenant_id)
        ALTER TABLE approval.approval_votes ENABLE ROW LEVEL SECURITY;
        ALTER TABLE approval.approval_votes FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_approval_votes ON approval.approval_votes FOR ALL
            USING (EXISTS (SELECT 1 FROM approval.approval_requests r WHERE r.id = approval_votes.approval_request_id AND r.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID))
            WITH CHECK (EXISTS (SELECT 1 FROM approval.approval_requests r WHERE r.id = approval_votes.approval_request_id AND r.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID));

        -- Child table: verification_probes (protected via parent actions.tenant_id)
        ALTER TABLE verification.verification_probes ENABLE ROW LEVEL SECURITY;
        ALTER TABLE verification.verification_probes FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_verification_probes ON verification.verification_probes FOR ALL
            USING (EXISTS (SELECT 1 FROM execution.actions a WHERE a.id = verification_probes.action_id AND a.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID))
            WITH CHECK (EXISTS (SELECT 1 FROM execution.actions a WHERE a.id = verification_probes.action_id AND a.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID));

        -- Child table: reconciliation_jobs (protected via parent actions.tenant_id)
        ALTER TABLE recovery.reconciliation_jobs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE recovery.reconciliation_jobs FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_reconciliation_jobs ON recovery.reconciliation_jobs FOR ALL
            USING (EXISTS (SELECT 1 FROM execution.actions a WHERE a.id = reconciliation_jobs.action_id AND a.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID))
            WITH CHECK (EXISTS (SELECT 1 FROM execution.actions a WHERE a.id = reconciliation_jobs.action_id AND a.tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID));

        ALTER TABLE recovery.quarantined_entities ENABLE ROW LEVEL SECURITY;
        ALTER TABLE recovery.quarantined_entities FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_quarantined_entities ON recovery.quarantined_entities FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE evidence.pending_events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE evidence.pending_events FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_pending_events ON evidence.pending_events FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE evidence.evidence_records ENABLE ROW LEVEL SECURITY;
        ALTER TABLE evidence.evidence_records FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_evidence_records ON evidence.evidence_records FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE evidence.merkle_anchors ENABLE ROW LEVEL SECURITY;
        ALTER TABLE evidence.merkle_anchors FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_merkle_anchors ON evidence.merkle_anchors FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        ALTER TABLE evidence.ephemeral_vault_keys ENABLE ROW LEVEL SECURITY;
        ALTER TABLE evidence.ephemeral_vault_keys FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation_ephemeral_vault_keys ON evidence.ephemeral_vault_keys FOR ALL
            USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
            WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

        -- 13. Grant explicit runtime permissions to proofrail_app role
        DO $$
        BEGIN
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'proofrail_app') THEN
                GRANT USAGE ON SCHEMA identity, policy, execution, approval, verification, recovery, evidence TO proofrail_app;
                GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA identity, policy, execution, approval, verification, recovery, evidence TO proofrail_app;
                GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA identity, policy, execution, approval, verification, recovery, evidence TO proofrail_app;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    # Drop policies and triggers first
    op.execute(
        "DROP TRIGGER IF EXISTS trg_immutable_evidence_records ON evidence.evidence_records;"
    )
    op.execute("DROP FUNCTION IF EXISTS evidence.prevent_evidence_tampering();")

    # Drop tables in reverse order
    op.drop_table("ephemeral_vault_keys", schema="evidence")
    op.drop_table("merkle_anchors", schema="evidence")
    op.execute("DROP TABLE IF EXISTS evidence.evidence_records_2026_12;")
    op.execute("DROP TABLE IF EXISTS evidence.evidence_records_2026_11;")
    op.execute("DROP TABLE IF EXISTS evidence.evidence_records;")
    op.drop_table("pending_events", schema="evidence")

    op.drop_table("quarantined_entities", schema="recovery")
    op.drop_table("reconciliation_jobs", schema="recovery")

    op.drop_table("verification_probes", schema="verification")

    op.drop_table("approval_votes", schema="approval")
    op.drop_table("approval_requests", schema="approval")

    op.drop_table("egress_journal", schema="execution")
    op.drop_table("action_dispatch_gates", schema="execution")
    op.drop_table("action_attempts", schema="execution")
    op.drop_table("actions", schema="execution")
    op.drop_table("fencing_coordination", schema="execution")

    op.drop_table("policy_versions", schema="policy")
    op.drop_table("policies", schema="policy")

    op.drop_table("api_keys", schema="identity")
    op.drop_table("users", schema="identity")
    op.drop_table("agents", schema="identity")
    op.drop_table("environments", schema="identity")
    op.drop_table("tenants", schema="identity")
    op.drop_table("organizations", schema="identity")

    for schema in reversed(SCHEMAS):
        op.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")
