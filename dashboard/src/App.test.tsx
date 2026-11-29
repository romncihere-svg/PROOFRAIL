import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";

const MOCK_TENANT = "11111111-1111-1111-1111-111111111111";
const MOCK_ACTION_ID = "22222222-2222-2222-2222-222222222222";
const MOCK_APPROVAL_ID = "33333333-3333-3333-3333-333333333333";
const MOCK_QUARANTINE_ID = "44444444-4444-4444-4444-444444444444";

function createStandardFetchMock(overrides?: {
  loginStatus?: number;
  expiresInMs?: number;
  actionsStatus?: number;
  frozenInitial?: boolean;
}) {
  let frozen = overrides?.frozenInitial ?? false;
  let shredded = false;
  let quarantineStatus = "ACTIVE";
  const expiresAt = new Date(Date.now() + (overrides?.expiresInMs ?? 120_000)).toISOString();

  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);

    if (url.endsWith("/api/v1/auth/me")) {
      return new Response(JSON.stringify({ detail: "Unauthenticated" }), { status: 401 });
    }

    if (url.endsWith("/api/v1/auth/login") && init?.method === "POST") {
      const status = overrides?.loginStatus ?? 200;
      if (status !== 200) {
        return new Response(JSON.stringify({ detail: "Invalid credentials" }), { status });
      }
      return new Response(
        JSON.stringify({
          access_token: "ephemeral-mem-jwt",
          token_type: "bearer",
          expires_at: expiresAt,
          user_id: "99999999-9999-9999-9999-999999999999",
          email: "sec@proofrail.io",
          role: "admin",
          tenant_id: MOCK_TENANT,
          authorized_tenants: [MOCK_TENANT],
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/auth/logout") && init?.method === "POST") {
      return new Response(
        JSON.stringify({ status: "logged_out", detail: "Session token has been invalidated" }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/actions")) {
      if (overrides?.actionsStatus && overrides.actionsStatus !== 200) {
        return new Response(JSON.stringify({ detail: "Forbidden" }), {
          status: overrides.actionsStatus,
        });
      }
      return new Response(
        JSON.stringify([
          {
            id: MOCK_ACTION_ID,
            tenant_id: MOCK_TENANT,
            environment_id: MOCK_TENANT,
            agent_id: MOCK_TENANT,
            idempotency_key: "k1",
            operation_id: MOCK_ACTION_ID,
            action_type: "payments.transfer",
            target_system: "stripe",
            status: "PROPOSED",
            lifecycle_stage: "PENDING_APPROVAL",
            version: 1,
            risk_score: 0.75,
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ]),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/approvals")) {
      return new Response(
        JSON.stringify([
          {
            id: MOCK_APPROVAL_ID,
            tenant_id: MOCK_TENANT,
            action_id: MOCK_ACTION_ID,
            status: "PENDING",
            required_approvals: 1,
            approver_roles: ["admin"],
            expires_at: new Date(Date.now() + 60_000).toISOString(),
            created_at: new Date().toISOString(),
            votes: [],
          },
        ]),
        { status: 200 }
      );
    }

    if (url.endsWith(`/api/v1/approvals/${MOCK_APPROVAL_ID}/decision`) && init?.method === "POST") {
      return new Response(
        JSON.stringify({
          id: MOCK_APPROVAL_ID,
          tenant_id: MOCK_TENANT,
          action_id: MOCK_ACTION_ID,
          status: "APPROVED",
          required_approvals: 1,
          approver_roles: ["admin"],
          expires_at: new Date().toISOString(),
          created_at: new Date().toISOString(),
          votes: [],
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/quarantine")) {
      return new Response(
        JSON.stringify([
          {
            id: MOCK_QUARANTINE_ID,
            tenant_id: MOCK_TENANT,
            action_id: MOCK_ACTION_ID,
            entity_urn: "urn:stripe:transfer:tr_123",
            quarantine_reason: "SOCKET_TIMEOUT_POST_TX",
            status: quarantineStatus,
            quarantined_at: new Date().toISOString(),
          },
        ]),
        { status: 200 }
      );
    }

    if (
      url.endsWith(`/api/v1/quarantine/${MOCK_QUARANTINE_ID}/resolve`) &&
      init?.method === "POST"
    ) {
      quarantineStatus = "RESOLVED";
      return new Response(
        JSON.stringify({
          action_status: "FAILED",
          quarantine: {
            id: MOCK_QUARANTINE_ID,
            tenant_id: MOCK_TENANT,
            action_id: MOCK_ACTION_ID,
            entity_urn: "urn:stripe:transfer:tr_123",
            quarantine_reason: "SOCKET_TIMEOUT_POST_TX",
            status: "RESOLVED",
            quarantined_at: new Date().toISOString(),
          },
        }),
        { status: 200 }
      );
    }

    if (url.endsWith("/api/v1/policies")) {
      return new Response(
        JSON.stringify([
          {
            id: "55555555-5555-5555-5555-555555555555",
            tenant_id: MOCK_TENANT,
            name: "HighValueTransfer",
            target_system: "stripe",
            action_type: "payments.*",
            is_enabled: true,
            latest_version: {
              version_number: 1,
              cel_expression: "payload.amount >= 1000",
              effect: "REQUIRE_APPROVAL",
              risk_weight: 0.8,
            },
          },
        ]),
        { status: 200 }
      );
    }

    if (url.endsWith(`/api/v1/evidence/actions/${MOCK_ACTION_ID}/receipt`)) {
      return new Response(
        JSON.stringify({
          schema_version: "1.0",
          action_id: MOCK_ACTION_ID,
          records: [],
          merkle_anchors: [],
          inclusion_proofs: {},
          crypto_shredded: shredded,
        }),
        { status: 200 }
      );
    }

    if (
      url.endsWith(`/api/v1/evidence/actions/${MOCK_ACTION_ID}/shred`) &&
      init?.method === "POST"
    ) {
      shredded = true;
      return new Response(JSON.stringify([{ is_shredded: true }]), { status: 200 });
    }

    if (url.endsWith("/api/v1/system/ingress-freeze")) {
      if (init?.method === "POST") {
        frozen = !frozen;
      }
      return new Response(JSON.stringify({ frozen, reason: null }), { status: 200 });
    }

    return new Response(JSON.stringify([]), { status: 200 });
  });
}

async function signInThroughUi() {
  fireEvent.change(screen.getByLabelText("Operator Email"), {
    target: { value: "sec@proofrail.io" },
  });
  fireEvent.change(screen.getByLabelText("Operator Password"), {
    target: { value: "StrongOperatorPass123!" },
  });
  fireEvent.click(screen.getByText("Sign In"));
}

describe("PROOFRAIL Operator Dashboard", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.useRealTimers();
  });

  it("authenticates cleanly without storing raw JWT in localStorage and drives approvals, quarantine, policies, evidence & freeze", async () => {
    const fetchMock = createStandardFetchMock();
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);
    await signInThroughUi();

    await waitFor(() => {
      expect(screen.getByText("payments.transfer")).toBeInTheDocument();
    });

    // Security check: JWT never written to localStorage
    expect(localStorage.getItem("pr_token")).toBeNull();
    expect(localStorage.length).toBe(0);

    // Inspect CSRF header and same-origin credentials on fetch
    const actionsCall = fetchMock.mock.calls.find(([u]) => String(u).endsWith("/api/v1/actions"));
    expect(actionsCall).toBeTruthy();
    expect((actionsCall![1] as RequestInit).credentials).toBe("same-origin");
    expect((actionsCall![1]!.headers as Record<string, string>)["X-Requested-With"]).toBe("fetch");

    // HITL Approvals workflow
    fireEvent.click(screen.getByText(/HITL Approvals/i));
    await waitFor(() => expect(screen.getByText("Approve")).toBeInTheDocument());
    fireEvent.click(screen.getByText("Approve"));
    await waitFor(() => expect(screen.getByText(/marked APPROVE/i)).toBeInTheDocument());

    // Quarantine resolution workflow
    fireEvent.click(screen.getByText(/Quarantine Exit/i));
    await waitFor(() => expect(screen.getByText("urn:stripe:transfer:tr_123")).toBeInTheDocument());
    fireEvent.click(screen.getByText("Manual Reconcile FAILED"));
    await waitFor(() => expect(screen.getByText(/Quarantine resolved/i)).toBeInTheDocument());

    // CEL Policies tab
    fireEvent.click(screen.getByText(/CEL Policies/i));
    await waitFor(() => expect(screen.getByText("HighValueTransfer")).toBeInTheDocument());

    // Evidence Receipt & Crypto-shred workflow
    fireEvent.click(screen.getByText(/Actions & Telemetry/i));
    fireEvent.click(screen.getByText("Inspect Receipt"));
    await waitFor(() => expect(screen.getByText("Crypto-Shred Stream C")).toBeInTheDocument());
    fireEvent.click(screen.getByText("Crypto-Shred Stream C"));
    await waitFor(() => expect(screen.getByText(/Crypto Shredded: true/i)).toBeInTheDocument());

    // Emergency freeze toggle
    fireEvent.click(screen.getByText("Freeze Ingress"));
    await waitFor(() => expect(screen.getByText("INGRESS FROZEN")).toBeInTheDocument());

    // Explicit sign out calls /auth/logout and clears session
    fireEvent.click(screen.getByText("Sign Out"));
    await waitFor(() => expect(screen.getByText("Sign In")).toBeInTheDocument());
    expect(
      fetchMock.mock.calls.some(([u, init]) => String(u).endsWith("/api/v1/auth/logout") && init?.method === "POST")
    ).toBe(true);
  });

  it("displays login failure error on HTTP 401 and surfaces 403 unauthorized error", async () => {
    vi.stubGlobal("fetch", createStandardFetchMock({ loginStatus: 401 }));
    render(<App />);
    await signInThroughUi();
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(/401/));

    vi.stubGlobal("fetch", createStandardFetchMock({ actionsStatus: 403 }));
    render(<App />);
    const emailInputs = screen.getAllByLabelText("Operator Email");
    const passInputs = screen.getAllByLabelText("Operator Password");
    const submitBtns = screen.getAllByText("Sign In");
    fireEvent.change(emailInputs[emailInputs.length - 1], { target: { value: "sec@proofrail.io" } });
    fireEvent.change(passInputs[passInputs.length - 1], { target: { value: "pw" } });
    fireEvent.click(submitBtns[submitBtns.length - 1]);
    await waitFor(() => expect(screen.getAllByRole("alert").some((el) => /403/.test(el.textContent || ""))).toBe(true));
  });

  it("clears in-memory session when token expiry deadline is reached", async () => {
    vi.stubGlobal("fetch", createStandardFetchMock({ expiresInMs: 80 }));

    render(<App />);
    await signInThroughUi();

    await waitFor(() => expect(screen.getByText("Sign Out")).toBeInTheDocument());

    await waitFor(
      () => {
        expect(screen.getByText("Sign In")).toBeInTheDocument();
        expect(screen.getByRole("alert")).toHaveTextContent(/expired/i);
      },
      { timeout: 2000 }
    );
  });
});
