"""Integration test verifying Alembic offline migration generation and PostgreSQL DDL validity."""

import pytest
from alembic import command
from alembic.config import Config


def test_alembic_offline_sql_generation(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify that Alembic generates complete, reproducible PostgreSQL DDL in offline mode for base migrations."""
    alembic_cfg = Config("alembic.ini")

    # Run upgrade up to 0019 in SQL mode
    command.upgrade(alembic_cfg, "0019_p1_fingerprint_version", sql=True)
    captured = capsys.readouterr()
    generated_sql = captured.out

    assert 'CREATE EXTENSION IF NOT EXISTS "uuid-ossp"' in generated_sql
    assert 'CREATE EXTENSION IF NOT EXISTS "pgcrypto"' in generated_sql

    # Verify all schemas
    for schema in [
        "identity",
        "policy",
        "execution",
        "approval",
        "verification",
        "recovery",
        "evidence",
    ]:
        assert f"CREATE SCHEMA IF NOT EXISTS {schema}" in generated_sql

    # Verify key tables
    assert "CREATE TABLE identity.organizations" in generated_sql
    assert "CREATE TABLE identity.tenants" in generated_sql
    assert "CREATE TABLE execution.fencing_coordination" in generated_sql
    assert "CREATE TABLE execution.actions" in generated_sql
    assert "CREATE TABLE execution.action_dispatch_gates" in generated_sql
    assert "CREATE TABLE execution.egress_journal" in generated_sql
    assert "CREATE TABLE evidence.evidence_records" in generated_sql
    assert "CREATE TABLE evidence.ephemeral_vault_keys" in generated_sql

    # Verify triggers and functions
    assert "CREATE OR REPLACE FUNCTION evidence.prevent_evidence_tampering()" in generated_sql
    assert "CREATE TRIGGER trg_immutable_evidence_records" in generated_sql

    # Verify Row Level Security policies
    assert "ALTER TABLE execution.actions ENABLE ROW LEVEL SECURITY" in generated_sql
    assert "CREATE POLICY tenant_isolation_actions ON execution.actions" in generated_sql
    assert "app.current_tenant_id" in generated_sql


def test_migration_0020_offline_mode_rejected() -> None:
    """Verify that Alembic explicitly rejects offline SQL generation for migration 0020.

    Offline execution is disabled to prevent silently skipping recursive payload and
    metadata sanitization, ensuring historical credentials are never left unredacted.
    """
    alembic_cfg = Config("alembic.ini")
    with pytest.raises(RuntimeError) as exc_info:
        command.upgrade(alembic_cfg, "head", sql=True)

    assert "Migration 0020 requires online database execution" in str(exc_info.value)
    assert "Offline SQL generation is disabled" in str(exc_info.value)
