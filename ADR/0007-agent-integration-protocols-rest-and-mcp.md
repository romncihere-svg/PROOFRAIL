# ADR 0007: Agent Integration Protocols — REST Gateway vs. Model Context Protocol (MCP)

## Status
Accepted (Amended following Architecture Review)

## Context
AI agents are implemented across diverse frameworks:
- LangChain / LangGraph (Python, TypeScript)
- AutoGen / CrewAI / Semantic Kernel
- Custom LLM loops interacting directly with OpenAI, Anthropic, Gemini, or local models via Ollama/vLLM
- Anthropic Model Context Protocol (MCP) clients (Claude Desktop, Cursor, AI IDEs, enterprise MCP orchestrators)

A successful AI infrastructure platform must provide low-friction integration for existing developer ecosystems while positioning itself as the enterprise control plane for emerging standards like MCP.

However, standard MCP tool calls expect near-synchronous execution (sub-minute return). Actions requiring multi-hour human approval break standard client timeouts and can freeze LLM conversation threads.

## Decision
PROOFRAIL supports a **Dual-Protocol Ingress Architecture** with specialized long-running approval handling:

### 1. REST / OpenAPI Core Ingress (Universal Protocol)
- Standard HTTP/JSON API (`/api/v1/actions/propose`, `/api/v1/actions/{id}/status`, etc.) documented via OpenAPI 3.1.
- Ingress default: Returns `HTTP 202 Accepted` with action tracking tokens. Optional `?wait_timeout_seconds=5` parameter allows short polling on fast operations without holding long-lived gateway connections.
- Provides native language SDKs (Python and TypeScript first) wrapping standard REST endpoints.

### 2. Model Context Protocol (MCP) Safe Tool Proxy & Suspension Protocol
- PROOFRAIL implements an MCP Server adapter (`proofrail-mcp`) operating over stdio and Server-Sent Events (SSE).
- Enterprise tools and downstream adapters are exposed to MCP-compliant host environments (Claude Desktop, Cursor).
- **Handling Multi-Hour Human Approvals in MCP:**
  - When an action triggers policy `REQUIRE_HUMAN_APPROVAL`, the PROOFRAIL MCP proxy **does not hang the connection**.
  - Instead, the MCP adapter immediately returns a structured intermediate tool completion:
    ```json
    {
      "content": [
        {
          "type": "text",
          "text": "Action 'stripe.charges.refund' requires human authorization under policy 'pol_finance_01'. Proposal suspended under tracking ID '7b82c16a...'. An operator has been alerted. Once approved and verified, the outcome will be delivered out-of-band."
        }
      ],
      "isError": false
    }
    ```
  - The LLM host receives immediate clean completion, informs the user, and avoids client timeout crashes.
  - When approval and independent verification resolve out-of-band, PROOFRAIL dispatches a notification via webhook or desktop alert, allowing the user or agent to resume the workflow in a subsequent turn.

### 3. Outbound Notification & Webhook Subscriptions
- Clients can poll the REST API, stream events via Server-Sent Events (SSE), or register HMAC-signed webhooks for terminal execution and verification notifications.

## Consequences

### Positive
- Universal adoption: Supports both legacy REST agent loops and modern MCP hosts.
- Zero MCP client timeouts: Long-running human approvals are safely acknowledged without hanging Claude Desktop or Cursor.
- Security intermediation: Acts as an enterprise zero-trust boundary for MCP tools.

### Negative / Trade-offs
- The agent must be capable of multi-turn resumption if an action requires out-of-band human approval.
