# ADR 0001: Architectural Pattern — Modular Monolith vs. Microservices

## Status
Accepted

## Context
PROOFRAIL is a critical-path infrastructure platform mediating actions between autonomous AI agents and enterprise systems of record. The platform encompasses:
- Ingestion API & Gateway
- Authentication, Tenant & Agent Identity Management
- Policy Evaluation Engine
- Human-in-the-Loop Approval Service
- Durable Execution & Orchestration
- External Verification Engine
- Reconciliation & Compensating Transaction Engine
- Tamper-evident Cryptographic Audit Log
- Observability & Metrics

The team consists of an individual founding platform engineer working with AI-assisted software engineering tooling. The platform requires high developer velocity, strict transactional boundaries across core domains (e.g., action state transitions linked atomically to audit hash chains), low operational overhead, and minimal cross-network latency. Microservice architectures introduce network partition risks, distributed tracing complexity, multi-repo synchronization overhead, distributed consensus hurdles, and significant cloud infrastructure costs before product-market validation.

## Decision
Adopt a **Modular Monolith** architecture for PROOFRAIL v1.
- **Language & Framework:** Python 3.12+ with FastAPI and AsyncIO.
- **Structural Boundaries:** Strict internal package-level boundaries enforced by Python imports, static type analysis (`mypy --strict`), and architectural linting (`import-linter`).
- **Data Encapsulation:** A single PostgreSQL database with logically separated schemas (`gateway`, `identity`, `policy`, `execution`, `verification`, `evidence`). Direct cross-module database queries are forbidden; modules communicate only via defined in-memory interfaces (Domain Services / Ports and Adapters) or internal event buses.
- **Orchestration Decoupling:** Long-running, asynchronous, and failure-prone operational sequences (approvals, multi-step execution, polling verification, reconciliation) are delegated to a dedicated durable workflow engine (Temporal), separating transient HTTP request handling from durable execution without requiring a distributed microservices topology.

## Consequences

### Positive
- **Developer Velocity:** Single codebase, single deployment unit, unified test runner (`pytest`), zero microservice network mocking overhead.
- **Atomic Operations:** Local transactional consistency (ACID) across related entities within the same database where required (e.g., action submission + initial audit log entry).
- **Reduced Latency:** Zero serialization/deserialization and zero TCP round-trips between internal modules during synchronous path processing (gateway -> policy check -> state check).
- **Simpler Infrastructure:** Operable on a single container instance or scaled horizontally as a homogeneous set of stateless web/worker pods behind a load balancer.

### Negative / Trade-offs
- **Language Confinement:** Monolithic codebase ties all core components to Python runtime performance characteristics (mitigated by using `uvloop`, async I/O, and delegating compute-intensive cryptographic hashing to optimized native C/Rust extensions via `cryptography` / `blake3`).
- **Discipline Overhead:** Engineers must strictly enforce domain module boundaries via CI linters to prevent the modular monolith from degenerating into a "big ball of mud."
- **Coupled Deployments:** A bug in an auxiliary module (e.g., evidence reporting) deployed to the monolith can theoretically crash the worker process handling core execution (mitigated by process isolation between FastAPI web workers and Temporal background workers).

## Evolution Path
If specific modules exhibit vastly different scaling profiles (e.g., high-throughput verification polling or cryptographic batch hashing), those modules can be extracted into independent microservices by replacing their internal domain service interfaces with gRPC/REST clients without rewriting domain logic.

