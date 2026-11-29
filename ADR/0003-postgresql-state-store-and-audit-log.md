# ADR 0003: Primary Storage Engine — PostgreSQL vs. Document / NoSQL Stores

## Status
Accepted

## Context
PROOFRAIL requires persistent storage for:
1. Multi-tenant organizational hierarchies, API keys, role-based access controls (RBAC), and agent identities.
2. Declarative policy definitions and historical rule revisions.
3. Action proposals, execution payloads, intermediate verification states, and reconciliation tracking.
4. Cryptographic tamper-evident audit ledgers (hash-chained evidence blocks).
5. Fast queryability for operator dashboards, compliance audits, and real-time operational status.

Evaluating options:
1. **NoSQL / Document DB (MongoDB, DynamoDB):** Flexible schema for diverse agent action payloads, but lacks relational integrity across tenants, policies, and actions. Weak transactional guarantees across multi-entity mutations; complex to enforce immutable append-only hash chains without custom locking.
2. **Dedicated Immutable Ledger (Amazon QLDB, immudb):** High cryptographic guarantees, but introduces specialized query semantics, cloud vendor lock-in (QLDB was deprecated by AWS in 2024), and requires dual-writing between relational operational data and ledger data.
3. **PostgreSQL (v16+):** Industry-standard ACID relational database. Rich JSON support (`JSONB`) with GIN indexing for arbitrary action payloads; robust row-level security (RLS) for multi-tenancy; window functions and recursive queries for hash chains; native partition pruning for audit scaling; and wide tooling support via SQLAlchemy 2.0 and Alembic.

## Decision
Adopt **PostgreSQL 16+** as the single primary storage engine.
- Use **SQLAlchemy 2.0 (AsyncIO)** with `asyncpg` for type-safe, asynchronous ORM and Core query generation.
- Use **Alembic** for deterministic, version-controlled schema migrations.
- Store structured relational entities (tenants, users, agents, policies, executions) in normalized tables.
- Store dynamic, polymorphic action arguments, verification criteria, and raw external responses in `JSONB` columns with schema validation enforced at the application boundary via Pydantic v2.
- Implement the cryptographic audit log as an append-only, partitioned table (`evidence_records`) with cryptographic checksums and parent hash links (Merkle/hash-chain pattern), protected by database triggers that reject `UPDATE` and `DELETE` operations.

## Consequences

### Positive
- **Single Source of Truth:** Operational state, identity, policies, and audit records reside in one engine, enabling transactional consistency (`BEGIN...COMMIT`) where needed.
- **Hybrid Relational + Semi-structured:** Normalized relations protect identity and permissions, while `JSONB` accommodates unpredictable agent action payloads and third-party response schemas.
- **Zero Lock-in:** Operates on standard cloud managed databases (AWS RDS/Aurora, GCP Cloud SQL, Azure Database, Supabase) and standard open-source local Docker containers.
- **Row-Level Security (RLS):** Defense-in-depth tenant data isolation enforced at the PostgreSQL engine level.

### Negative / Trade-offs
- **Horizontal Write Scalability:** Relational databases have upper bounds on concurrent single-node writes. For PROOFRAIL's target scale (thousands of actions/sec), standard PostgreSQL with connection pooling (PgBouncer) and table partitioning handles workload comfortably; sharding is deferred.
- **JSONB Schema Drift:** Because dynamic payloads reside in `JSONB`, schema migrations on deep JSON properties must be handled programmatically via application logic rather than standard DDL.

