# PROOFRAIL — Architectural Decision Records (ADRs)

This directory contains the formal Architectural Decision Records documenting key architectural, operational, and structural choices for the PROOFRAIL platform.

| ADR | Title | Status | Date |
| :--- | :--- | :---: | :---: |
| **[ADR 0001](0001-modular-monolith-vs-microservices.md)** | Architectural Pattern — Modular Monolith vs. Microservices | Accepted | 2026-11-18 |
| **[ADR 0002](0002-temporal-for-durable-orchestration.md)** | Orchestration Engine — Temporal vs. Custom DB State Machines vs. Celery | Accepted | 2026-11-18 |
| **[ADR 0003](0003-postgresql-state-store-and-audit-log.md)** | Primary Storage Engine — PostgreSQL vs. Document / NoSQL Stores | Accepted | 2026-11-18 |
| **[ADR 0004](0004-two-phase-action-verification-model.md)** | Action Verification Model — Two-Phase Independent Verification | Accepted (Amended & Finalized) | 2026-11-19 |
| **[ADR 0005](0005-idempotency-and-duplicate-suppression.md)** | Idempotency, Concurrency Control, and Fencing Tokens | Accepted (Amended & Finalized) | 2026-11-19 |
| **[ADR 0006](0006-cryptographic-tamper-evident-evidence-log.md)** | Cryptographic Evidence Ledger, Privacy & Tamper-Evidence | Accepted (Amended & Finalized) | 2026-11-19 |
| **[ADR 0007](0007-agent-integration-protocols-rest-and-mcp.md)** | Agent Integration Protocols — REST Gateway vs. Model Context Protocol (MCP) | Accepted (Amended & Finalized) | 2026-11-19 |
| **[ADR 0008](0008-policy-engine-selection-rego-opa-vs-in-process.md)** | Policy Decision Engine — Open Policy Agent (OPA/Rego) vs. Python In-Process DSL | Accepted | 2026-11-18 |
