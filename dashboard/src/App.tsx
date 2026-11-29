import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FileCheck2,
  Lock,
  LogOut,
  RefreshCw,
  Shield,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import {
  ApiHttpError,
  ApprovalRequest,
  EvidenceReceiptBundle,
  EvidenceRecord,
  MerkleAnchor,
  PolicyItem,
  ProofrailClient,
  QuarantinedEntity,
  UnifiedAction,
} from "./api/client";

type TabId = "overview" | "approvals" | "quarantine" | "policies" | "evidence";

interface OperatorSession {
  email: string;
  role: string;
  tenantId: string;
  authorizedTenants: string[];
  expiresAt: string | null;
  inMemoryToken: string | null;
}

const STATUS_BADGE: Record<string, string> = {
  SUCCEEDED: "bg-emerald-950 text-emerald-300 border-emerald-700/50",
  QUEUED: "bg-sky-950 text-sky-300 border-sky-700/50",
  PENDING_APPROVAL: "bg-amber-950 text-amber-300 border-amber-700/50",
  PROPOSED: "bg-slate-800 text-slate-300 border-slate-700",
  QUARANTINED: "bg-rose-950 text-rose-300 border-rose-700/60",
  UNKNOWN: "bg-rose-950 text-rose-300 border-rose-700/60",
  FAILED: "bg-red-950 text-red-300 border-red-700/60",
  CANCELLED: "bg-zinc-900 text-zinc-400 border-zinc-700",
};

export default function App() {
  const [session, setSession] = useState<OperatorSession | null>(null);
  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginTenantId, setLoginTenantId] = useState("");

  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [frozen, setFrozen] = useState(false);
  const [actions, setActions] = useState<UnifiedAction[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [quarantined, setQuarantined] = useState<QuarantinedEntity[]>([]);
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [records, setRecords] = useState<EvidenceRecord[]>([]);
  const [anchors, setAnchors] = useState<MerkleAnchor[]>([]);
  const [selectedReceipt, setSelectedReceipt] = useState<EvidenceReceiptBundle | null>(null);

  const [approvalRationale, setApprovalRationale] = useState<Record<string, string>>({});
  const [quarantineNote, setQuarantineNote] = useState<Record<string, string>>({});

  const client = useMemo(
    () =>
      new ProofrailClient("", () => ({
        token: session?.inMemoryToken ?? null,
        tenantId: session?.tenantId ?? "",
      })),
    [session]
  );

  const clearOperatorState = useCallback((expiredMessage?: string) => {
    setSession(null);
    setActions([]);
    setApprovals([]);
    setQuarantined([]);
    setPolicies([]);
    setRecords([]);
    setAnchors([]);
    setSelectedReceipt(null);
    setFrozen(false);
    if (expiredMessage) {
      setNotice(null);
      setError(expiredMessage);
    }
  }, []);

  const handleApiError = useCallback(
    (err: unknown, fallback: string) => {
      if (err instanceof ApiHttpError && err.status === 401) {
        clearOperatorState("Session invalid or expired (HTTP 401). Please sign in again.");
        return;
      }
      setError(err instanceof Error ? err.message : fallback);
    },
    [clearOperatorState]
  );

  const refreshAll = useCallback(async () => {
    if (!session) return;
    if (session.expiresAt && Date.now() >= Date.parse(session.expiresAt)) {
      clearOperatorState("Session expired. Please sign in again.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [actList, appList, quarList, polList, recList, ancList, freezeState] =
        await Promise.all([
          client.listActions(),
          client.listApprovals(),
          client.listQuarantined(),
          client.listPolicies(),
          client.listEvidenceRecords(),
          client.listMerkleAnchors(),
          client.getIngressFreeze(),
        ]);
      setActions(actList);
      setApprovals(appList);
      setQuarantined(quarList);
      setPolicies(polList);
      setRecords(recList);
      setAnchors(ancList);
      setFrozen(freezeState.frozen);
    } catch (err) {
      handleApiError(err, "Failed loading PROOFRAIL state");
    } finally {
      setLoading(false);
    }
  }, [client, session, clearOperatorState, handleApiError]);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const me = await new ProofrailClient("", () => ({ token: null, tenantId: "" })).getMe();
        if (!active || me.principal_type !== "user") return;
        setSession({
          email: me.email || me.principal_id,
          role: me.role || "viewer",
          tenantId: me.primary_tenant_id,
          authorizedTenants: me.authorized_tenants,
          expiresAt: null,
          inMemoryToken: null,
        });
      } catch {
        // No active HttpOnly session cookie present on mount
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (session) {
      void refreshAll();
    }
  }, [session, refreshAll]);

  useEffect(() => {
    if (!session?.expiresAt) return;
    const msRemaining = Date.parse(session.expiresAt) - Date.now();
    if (msRemaining <= 0) {
      clearOperatorState("Session expired. Please sign in again.");
      return;
    }
    const timer = window.setTimeout(() => {
      clearOperatorState("Session expired. Please sign in again.");
    }, msRemaining);
    return () => window.clearTimeout(timer);
  }, [session?.expiresAt, clearOperatorState]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const auth = await client.login(loginEmail.trim(), loginPassword, loginTenantId);
      setLoginPassword("");
      setSession({
        email: auth.email,
        role: auth.role,
        tenantId: auth.tenant_id,
        authorizedTenants: auth.authorized_tenants,
        expiresAt: auth.expires_at,
        inMemoryToken: auth.access_token,
      });
      setNotice(`Authenticated as ${auth.email} (${auth.role})`);
    } catch (err) {
      handleApiError(err, "Login failed");
    }
  };

  const handleLogout = async () => {
    setError(null);
    try {
      await client.logout();
    } catch {
      // Clear local memory session regardless of network outcome
    }
    clearOperatorState();
    setNotice("Signed out cleanly.");
  };

  const handleToggleFreeze = async () => {
    setError(null);
    try {
      const next = await client.setIngressFreeze(
        !frozen,
        !frozen ? "Emergency ingress freeze via Operator Console" : "Resumed by operator"
      );
      setFrozen(next.frozen);
      setNotice(next.frozen ? "Ingress Freeze ENGAGED (HTTP 503)" : "Ingress Freeze LIFTED");
    } catch (err) {
      handleApiError(err, "Freeze toggle failed");
    }
  };

  const handleApprovalDecision = async (approvalId: string, decision: "APPROVE" | "REJECT") => {
    setError(null);
    try {
      await client.decideApproval(
        approvalId,
        decision,
        approvalRationale[approvalId] || `Operator ${decision.toLowerCase()} via console`
      );
      setNotice(`Approval ${approvalId.slice(0, 8)} marked ${decision}`);
      await refreshAll();
    } catch (err) {
      handleApiError(err, "Approval decision failed");
    }
  };

  const handleResolveQuarantine = async (
    quarantineId: string,
    resolution: "OPERATOR_REVERIFY" | "OPERATOR_RECONCILE_MANUAL"
  ) => {
    setError(null);
    try {
      const note =
        quarantineNote[quarantineId] || "Verified external ground truth via operator console";
      const res = await client.resolveQuarantine(quarantineId, resolution, note, "FAILED");
      setNotice(`Quarantine resolved -> action status ${res.action_status}`);
      await refreshAll();
    } catch (err) {
      handleApiError(err, "Quarantine resolution failed");
    }
  };

  const handleInspectReceipt = async (actionId: string) => {
    setError(null);
    try {
      const bundle = await client.getActionReceipt(actionId);
      setSelectedReceipt(bundle);
    } catch (err) {
      handleApiError(err, "Failed loading receipt");
    }
  };

  const handleShredAction = async (actionId: string) => {
    setError(null);
    try {
      await client.shredAction(actionId, "GDPR operator erasure request");
      setNotice(`Stream C payload cryptographically shredded for action ${actionId.slice(0, 8)}`);
      await handleInspectReceipt(actionId);
    } catch (err) {
      handleApiError(err, "Crypto-shredding failed");
    }
  };

  const pendingApprovalCount = approvals.filter((a) => a.status === "PENDING").length;
  const activeQuarantineCount = quarantined.filter((q) => q.status === "ACTIVE").length;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/70 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <Shield className="h-7 w-7 text-cyan-400" />
            <div>
              <h1 className="text-lg font-semibold tracking-tight">
                PROOFRAIL Execution Governance Control Plane
              </h1>
              <p className="text-xs text-slate-400">
                Single-Shot Egress • CEL Policy Gate • HITL Quorum • BLAKE3 Merkle Evidence
              </p>
            </div>
          </div>

          {!session ? (
            <form onSubmit={(e) => void handleLogin(e)} className="flex flex-wrap items-center gap-2">
              <input
                aria-label="Operator Email"
                type="email"
                required
                value={loginEmail}
                onChange={(e) => setLoginEmail(e.target.value)}
                placeholder="operator@company.com"
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
              <input
                aria-label="Operator Password"
                type="password"
                required
                value={loginPassword}
                onChange={(e) => setLoginPassword(e.target.value)}
                placeholder="Password"
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
              <input
                aria-label="Tenant UUID"
                value={loginTenantId}
                onChange={(e) => setLoginTenantId(e.target.value)}
                placeholder="Tenant UUID (optional)"
                className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="submit"
                className="rounded bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
              >
                Sign In
              </button>
            </form>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <div className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-300">
                <span className="font-medium text-cyan-300">{session.email}</span> ({session.role})
              </div>
              {session.authorizedTenants.length > 1 ? (
                <select
                  aria-label="Active Tenant"
                  value={session.tenantId}
                  onChange={(e) =>
                    setSession((prev) => (prev ? { ...prev, tenantId: e.target.value } : prev))
                  }
                  className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200"
                >
                  {session.authorizedTenants.map((tid) => (
                    <option key={tid} value={tid}>
                      {tid}
                    </option>
                  ))}
                </select>
              ) : (
                <span className="font-mono text-xs text-slate-400">{session.tenantId}</span>
              )}
              <button
                type="button"
                onClick={() => void refreshAll()}
                className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1.5 text-xs hover:bg-slate-800"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                Sync
              </button>
              <button
                type="button"
                onClick={() => void handleToggleFreeze()}
                className={`inline-flex items-center gap-1 rounded px-2.5 py-1.5 text-xs font-medium ${
                  frozen
                    ? "bg-rose-600 text-white hover:bg-rose-500"
                    : "border border-slate-700 text-slate-300 hover:bg-slate-800"
                }`}
              >
                <Lock className="h-3.5 w-3.5" />
                {frozen ? "INGRESS FROZEN" : "Freeze Ingress"}
              </button>
              <button
                type="button"
                onClick={() => void handleLogout()}
                className="inline-flex items-center gap-1 rounded border border-slate-700 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                <LogOut className="h-3.5 w-3.5" />
                Sign Out
              </button>
            </div>
          )}
        </div>
      </header>

      <nav className="border-b border-slate-800 bg-slate-900/40">
        <div className="mx-auto flex max-w-7xl gap-1 px-6 py-2">
          {(
            [
              ["overview", "Actions & Telemetry", actions.length],
              ["approvals", "HITL Approvals", pendingApprovalCount],
              ["quarantine", "Quarantine Exit", activeQuarantineCount],
              ["policies", "CEL Policies", policies.length],
              ["evidence", "Evidence & Merkle", records.length],
            ] as const
          ).map(([id, label, count]) => (
            <button
              key={id}
              onClick={() => setActiveTab(id)}
              className={`rounded-md px-3 py-1.5 text-sm font-medium transition ${
                activeTab === id
                  ? "bg-slate-800 text-cyan-300"
                  : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-200"
              }`}
            >
              {label}
              <span className="ml-2 rounded-full bg-slate-950 px-2 py-0.5 text-xs text-slate-300">
                {count}
              </span>
            </button>
          ))}
        </div>
      </nav>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        {error && (
          <div
            role="alert"
            className="flex items-center gap-2 rounded-lg border border-rose-700/60 bg-rose-950/60 px-4 py-3 text-sm text-rose-200"
          >
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
        {notice && (
          <div className="flex items-center gap-2 rounded-lg border border-emerald-700/50 bg-emerald-950/50 px-4 py-3 text-sm text-emerald-200">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{notice}</span>
          </div>
        )}

        <section className="grid grid-cols-1 gap-4 sm:grid-cols-4">
          <StatCard label="Tracked Actions" value={actions.length} icon={<Activity className="h-5 w-5 text-cyan-400" />} />
          <StatCard label="Pending Approvals" value={pendingApprovalCount} icon={<AlertTriangle className="h-5 w-5 text-amber-400" />} />
          <StatCard label="Active Quarantines" value={activeQuarantineCount} icon={<ShieldAlert className="h-5 w-5 text-rose-400" />} />
          <StatCard label="Merkle Anchors" value={anchors.length} icon={<FileCheck2 className="h-5 w-5 text-emerald-400" />} />
        </section>

        {activeTab === "overview" && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/50">
            <div className="border-b border-slate-800 px-5 py-3 font-medium">
              Recent Executed & Governed Actions
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-5 py-3">Action</th>
                    <th className="px-5 py-3">Target</th>
                    <th className="px-5 py-3">Stage</th>
                    <th className="px-5 py-3">Risk</th>
                    <th className="px-5 py-3">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {actions.map((act) => (
                    <tr key={act.id} className="hover:bg-slate-800/30">
                      <td className="px-5 py-3 font-mono text-xs">{act.action_type}</td>
                      <td className="px-5 py-3 text-slate-300">{act.target_system}</td>
                      <td className="px-5 py-3">
                        <span
                          className={`rounded border px-2 py-0.5 text-xs font-medium ${
                            STATUS_BADGE[act.lifecycle_stage] || STATUS_BADGE.PROPOSED
                          }`}
                        >
                          {act.lifecycle_stage}
                        </span>
                      </td>
                      <td className="px-5 py-3">{act.risk_score.toFixed(2)}</td>
                      <td className="px-5 py-3">
                        <button
                          onClick={() => {
                            setActiveTab("evidence");
                            void handleInspectReceipt(act.id);
                          }}
                          className="text-xs text-cyan-400 hover:underline"
                        >
                          Inspect Receipt
                        </button>
                      </td>
                    </tr>
                  ))}
                  {actions.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-5 py-8 text-center text-slate-500">
                        {session
                          ? "No governed actions recorded for active tenant."
                          : "Sign in with operator credentials to inspect governed actions."}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === "approvals" && (
          <div className="space-y-4">
            {approvals.map((app) => (
              <div
                key={app.id}
                className="flex flex-col justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/60 p-5 md:flex-row md:items-center"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-slate-400">{app.id}</span>
                    <span className="rounded bg-amber-950 px-2 py-0.5 text-xs text-amber-300">
                      {app.status} ({app.votes.length}/{app.required_approvals} votes)
                    </span>
                  </div>
                  <p className="mt-1 text-sm text-slate-300">Action: {app.action_id}</p>
                </div>
                {app.status === "PENDING" && (
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      aria-label={`Rationale for ${app.id}`}
                      value={approvalRationale[app.id] || ""}
                      onChange={(e) =>
                        setApprovalRationale((prev) => ({ ...prev, [app.id]: e.target.value }))
                      }
                      placeholder="Decision rationale"
                      className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs"
                    />
                    <button
                      onClick={() => void handleApprovalDecision(app.id, "APPROVE")}
                      className="rounded bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
                    >
                      Approve
                    </button>
                    <button
                      onClick={() => void handleApprovalDecision(app.id, "REJECT")}
                      className="rounded bg-rose-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-600"
                    >
                      Reject
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {activeTab === "quarantine" && (
          <div className="space-y-4">
            {quarantined.map((q) => (
              <div
                key={q.id}
                className="rounded-xl border border-rose-800/40 bg-slate-900/60 p-5 space-y-3"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs text-rose-300">{q.entity_urn}</span>
                  <span className="rounded bg-rose-950 px-2 py-0.5 text-xs text-rose-200">
                    {q.status} — {q.quarantine_reason}
                  </span>
                </div>
                {q.status === "ACTIVE" && (
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      aria-label={`Audit note for ${q.id}`}
                      value={quarantineNote[q.id] || ""}
                      onChange={(e) =>
                        setQuarantineNote((prev) => ({ ...prev, [q.id]: e.target.value }))
                      }
                      placeholder="Mandatory operator reconciliation audit note"
                      className="min-w-72 flex-1 rounded border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs"
                    />
                    <button
                      onClick={() => void handleResolveQuarantine(q.id, "OPERATOR_REVERIFY")}
                      className="rounded bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
                    >
                      Re-Verify Out-of-Band
                    </button>
                    <button
                      onClick={() => void handleResolveQuarantine(q.id, "OPERATOR_RECONCILE_MANUAL")}
                      className="rounded bg-amber-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-500"
                    >
                      Manual Reconcile FAILED
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {activeTab === "policies" && (
          <div className="space-y-3">
            {policies.map((p) => (
              <div key={p.id} className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
                <div className="flex items-center justify-between">
                  <span className="font-medium">{p.name}</span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-cyan-300">
                    {p.latest_version?.effect || "NO_VERSION"}
                  </span>
                </div>
                <p className="mt-1 font-mono text-xs text-slate-400">
                  {p.target_system} / {p.action_type}: {p.latest_version?.cel_expression}
                </p>
              </div>
            ))}
          </div>
        )}

        {activeTab === "evidence" && (
          <div className="space-y-4">
            {selectedReceipt && (
              <div className="rounded-xl border border-cyan-800/50 bg-slate-900/70 p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="font-medium text-cyan-300">
                    Evidence Receipt: {selectedReceipt.action_id}
                  </h2>
                  <button
                    onClick={() => void handleShredAction(selectedReceipt.action_id)}
                    className="inline-flex items-center gap-1 rounded bg-rose-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-600"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Crypto-Shred Stream C
                  </button>
                </div>
                <p className="text-xs text-slate-400">
                  Records: {selectedReceipt.records.length} • Anchors:{" "}
                  {selectedReceipt.merkle_anchors.length} • Crypto Shredded:{" "}
                  {String(selectedReceipt.crypto_shredded)}
                </p>
                <pre className="max-h-72 overflow-auto rounded bg-slate-950 p-3 text-xs text-slate-300">
                  {JSON.stringify(selectedReceipt, null, 2)}
                </pre>
              </div>
            )}
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
              <h3 className="mb-2 text-sm font-medium">Signed Merkle Batch Anchors</h3>
              <div className="space-y-2">
                {anchors.map((a) => (
                  <div key={a.id} className="flex items-center justify-between text-xs text-slate-300">
                    <span className="font-mono">{a.merkle_root}</span>
                    <span>
                      seq {a.start_sequence}..{a.end_sequence} ({a.total_events} events)
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

function StatCard({
  label,
  value,
  icon,
}: {
  label: string;
  value: number;
  icon: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 flex items-center justify-between">
      <div>
        <div className="text-xs text-slate-400">{label}</div>
        <div className="mt-1 text-2xl font-semibold">{value}</div>
      </div>
      {icon}
    </div>
  );
}
