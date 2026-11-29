export interface UnifiedAction {
  id: string;
  tenant_id: string;
  environment_id: string;
  agent_id: string;
  idempotency_key: string;
  operation_id: string;
  action_type: string;
  target_system: string;
  status: string;
  lifecycle_stage: string;
  version: number;
  risk_score: number;
  error_summary?: string | null;
  created_at: string;
  updated_at: string;
  approval_request?: ApprovalRequest | null;
  quarantine?: QuarantinedEntity | null;
}

export interface ApprovalVote {
  id: string;
  user_id: string;
  decision: "APPROVE" | "REJECT";
  rationale?: string | null;
  created_at: string;
}

export interface ApprovalRequest {
  id: string;
  tenant_id: string;
  action_id: string;
  status: string;
  required_approvals: number;
  approver_roles: string[];
  expires_at: string;
  created_at: string;
  votes: ApprovalVote[];
}

export interface QuarantinedEntity {
  id: string;
  tenant_id: string;
  action_id: string;
  entity_urn: string;
  quarantine_reason: string;
  status: string;
  resolution_action?: string | null;
  resolution_audit_note?: string | null;
  quarantined_at: string;
  resolved_at?: string | null;
}

export interface PolicyItem {
  id: string;
  tenant_id: string;
  name: string;
  target_system: string;
  action_type: string;
  is_enabled: boolean;
  latest_version?: {
    version_number: number;
    cel_expression: string;
    effect: string;
    risk_weight: number;
  } | null;
}

export interface EvidenceRecord {
  id: string;
  action_id: string;
  event_type: string;
  sequence_number: number;
  prev_block_hash: string;
  payload_hash: string;
  block_hash: string;
  platform_signature: string;
  created_at: string;
}

export interface MerkleAnchor {
  id: string;
  merkle_root: string;
  start_sequence: number;
  end_sequence: number;
  total_events: number;
  signed_manifest_uri: string;
  anchored_at: string;
}

export interface EvidenceReceiptBundle {
  schema_version: string;
  action_id: string;
  records: EvidenceRecord[];
  merkle_anchors: MerkleAnchor[];
  inclusion_proofs: Record<string, Array<{ sibling_hash: string; position: string }>>;
  crypto_shredded: boolean;
  worm_manifest_uri?: string | null;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_at: string;
  user_id: string;
  email: string;
  role: string;
  tenant_id: string;
  authorized_tenants: string[];
}

export interface PrincipalResponse {
  principal_id: string;
  principal_type: string;
  primary_tenant_id: string;
  authorized_tenants: string[];
  email?: string | null;
  role?: string | null;
}

export class ApiHttpError extends Error {
  constructor(
    public readonly status: number,
    message: string
  ) {
    super(message);
    this.name = "ApiHttpError";
  }
}

export class ProofrailClient {
  constructor(
    private readonly baseUrl: string = "",
    private readonly getAuth: () => { token: string | null; tenantId: string }
  ) {}

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const { token, tenantId } = this.getAuth();
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "X-Requested-With": "fetch",
      ...(init.headers as Record<string, string> | undefined),
    };
    if (token) headers["Authorization"] = `Bearer ${token}`;
    if (tenantId) headers["X-Tenant-ID"] = tenantId;

    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers,
      credentials: "same-origin",
    });
    if (!res.ok) {
      const text = await res.text();
      throw new ApiHttpError(res.status, `HTTP ${res.status}: ${text}`);
    }
    return (await res.json()) as T;
  }

  async login(email: string, password: string, tenantId?: string): Promise<LoginResponse> {
    return this.request("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        email,
        password,
        ...(tenantId && tenantId.trim() ? { tenant_id: tenantId.trim() } : {}),
      }),
    });
  }

  async logout(): Promise<{ status: string; detail: string }> {
    return this.request("/api/v1/auth/logout", {
      method: "POST",
    });
  }

  async getMe(): Promise<PrincipalResponse> {
    return this.request("/api/v1/auth/me");
  }

  async getHealth(): Promise<{ status: string }> {
    return this.request("/healthz");
  }

  async getIngressFreeze(): Promise<{ frozen: boolean; reason?: string | null }> {
    return this.request("/api/v1/system/ingress-freeze");
  }

  async setIngressFreeze(frozen: boolean, reason: string): Promise<{ frozen: boolean; reason?: string | null }> {
    return this.request("/api/v1/system/ingress-freeze", {
      method: "POST",
      body: JSON.stringify({ frozen, reason }),
    });
  }

  async listActions(): Promise<UnifiedAction[]> {
    return this.request("/api/v1/actions");
  }

  async listApprovals(): Promise<ApprovalRequest[]> {
    return this.request("/api/v1/approvals");
  }

  async decideApproval(
    approvalId: string,
    decision: "APPROVE" | "REJECT",
    rationale: string
  ): Promise<ApprovalRequest> {
    return this.request(`/api/v1/approvals/${approvalId}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision, rationale }),
    });
  }

  async listQuarantined(): Promise<QuarantinedEntity[]> {
    return this.request("/api/v1/quarantine");
  }

  async resolveQuarantine(
    quarantineId: string,
    resolutionAction: "OPERATOR_REVERIFY" | "OPERATOR_COMPENSATE" | "OPERATOR_RECONCILE_MANUAL",
    auditNote: string,
    resolvedOutcome: "SUCCEEDED" | "FAILED" = "FAILED"
  ): Promise<{ action_status: string; quarantine: QuarantinedEntity }> {
    return this.request(`/api/v1/quarantine/${quarantineId}/resolve`, {
      method: "POST",
      body: JSON.stringify({
        resolution_action: resolutionAction,
        audit_note: auditNote,
        resolved_outcome: resolvedOutcome,
      }),
    });
  }

  async listPolicies(): Promise<PolicyItem[]> {
    return this.request("/api/v1/policies");
  }

  async listEvidenceRecords(): Promise<EvidenceRecord[]> {
    return this.request("/api/v1/evidence/records");
  }

  async listMerkleAnchors(): Promise<MerkleAnchor[]> {
    return this.request("/api/v1/evidence/merkle-anchors");
  }

  async getActionReceipt(actionId: string): Promise<EvidenceReceiptBundle> {
    return this.request(`/api/v1/evidence/actions/${actionId}/receipt`);
  }

  async shredAction(actionId: string, reason: string): Promise<unknown> {
    return this.request(`/api/v1/evidence/actions/${actionId}/shred`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
  }
}
