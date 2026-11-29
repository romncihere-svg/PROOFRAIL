# ADR 0008: Policy Decision Engine — Open Policy Agent (OPA/Rego) vs. Python In-Process DSL

## Status
Accepted

## Context
PROOFRAIL must evaluate incoming action proposals against granular security, governance, and operational policies:
- Attribute-Based Access Control (ABAC): Can Agent X invoke `delete_database` in Environment `production`?
- Value Limits & Rate Throttling: Can Agent Y transfer more than $1,000 without multi-party approval?
- Temporal Constraints: Can Agent Z deploy changes outside change-freeze maintenance windows?
- Dynamic Routing: Does Action A require human approval from role `security-admin` versus `finance-manager`?

Evaluating options:
1. **Ad-hoc Hardcoded Python Logic:** Simple initially, but policies cannot be dynamically updated without code deployments; difficult for non-engineers to audit; lacks formal declarative verification.
2. **External OPA / Rego Daemon:** Standard in cloud-native authorization (Kubernetes, Envoy). Highly expressive declarative language (`Rego`). However, running OPA as a separate network sidecar adds operational overhead, serialization costs, and complexity for a single-developer baseline.
3. **Hybrid Engine — In-Process Declarative Policy DSL (JSON/CEL/Pydantic) with OPA/Rego Compilation Path:** An in-process declarative rule engine using Google's Common Expression Language (CEL) via `cel-python` or declarative JSON schemas, designed with standard input/output schemas compatible with Open Policy Agent (OPA).

## Decision
Adopt a **Two-Layer Hybrid Policy Architecture**:
1. **v1 Baseline: In-Process Declarative Policy Engine using CEL (Common Expression Language)**
   - Policy rules are authored as declarative structured YAML/JSON specifications stored in PostgreSQL and cached in memory.
   - Expressions are evaluated using Google's **Common Expression Language (CEL)** (`cel-python`), which provides safe, deterministic, non-Turing-complete, sub-millisecond evaluation with strict typing and no arbitrary code execution risks.
   - A single policy document evaluates the tuple: `(tenant, agent, action_type, target_system, payload, environment, context) -> PolicyDecision(allowed: bool, require_approval: bool, approver_roles: list[str], risk_score: float, constraints: dict)`.
2. **v2 Enterprise Extension: Optional Remote OPA / Cedar Evaluator**
   - The policy evaluator interface (`IPolicyEngine`) isolates the engine from the rest of the application.
   - For enterprise customers requiring integration with existing enterprise policy repositories, PROOFRAIL will provide an adapter delegating evaluation to external Open Policy Agent (OPA) clusters or AWS Cedar via gRPC/HTTP.

## Consequences

### Positive
- **High Performance:** In-process CEL evaluations execute in <1ms without network hop latency.
- **Security:** CEL eliminates code injection vulnerabilities (unlike Python `eval()`) while providing standard boolean logic, string manipulation, list comprehensions, and timestamp math.
- **Dynamic Configuration:** Policies are stored in PostgreSQL and reloaded dynamically via cache invalidation hooks without redeploying the application.
- **Extensible:** The clean `IPolicyEngine` abstraction allows swapping the internal CEL engine for OPA or Cedar when required.

### Negative / Trade-offs
- **Language Familiarity:** Engineers and policy authors must learn CEL syntax (similar to C/Java/TypeScript expressions), although it is simpler than Rego.
- **Complex Hierarchies:** Highly recursive policy structures (e.g., deep organizational graph traversals) are harder to express in pure CEL than in full general-purpose programming languages.

