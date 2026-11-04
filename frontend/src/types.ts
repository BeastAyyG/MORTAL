/** Types mirroring the MORTAL 2.0 backend API contracts. */

export type Decision = "ALLOW" | "BLOCK" | "HUMAN_APPROVAL";

export interface BlackBoxEvent {
  seq: number;
  event_id: string;
  timestamp: string;
  type: string;
  agent_id?: string;
  task_id?: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  event_hash: string;
}

export interface IncidentSummary {
  incident_id: string;
  event_count: number;
  created_at: string;
}

export interface AnchorRecord {
  anchor_id: string;
  merkle_root: string;
  /** true when this anchor is a real on-chain transaction, false when simulated. */
  simulated: boolean;
  tx_id: string | null;
  anchored_at: string;
}

export interface IncidentBundle {
  incident_id: string;
  events: BlackBoxEvent[];
  merkle_root: string;
  anchor: AnchorRecord | null;
}

export interface VerifyResponse {
  valid: boolean;
  checked_events: number;
  merkle_root_ok: boolean;
  merkle_root: string;
  details: {
    failures: unknown[];
    anchor: AnchorRecord | null;
  };
}

export interface AgentSummary {
  agent_id: string;
  status: string;
  parent_agent_id: string | null;
  depth: number;
}

export interface AgentPermissions {
  tools: string[];
  files: string[];
  vendors: string[];
  wallets: string[];
  max_payment: number;
}

export interface AgentLifecycleDetail {
  agent_id: string;
  status: string;
  parent_agent_id: string | null;
  depth: number;
  permissions: AgentPermissions;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  action_counts: {
    allowed: number;
    blocked: number;
    approval_required: number;
  };
}

export interface TrustDimension {
  score: number | null;
  basis: string;
}

export interface TrustProfileResponse {
  agent_id: string;
  dimensions: {
    quality: TrustDimension;
    compliance: TrustDimension;
    economics: TrustDimension;
    reliability: TrustDimension;
  };
  sample_size: number;
  updated_at: string;
}

export interface PaymentReceipt {
  receipt_id: string;
  quote_id: string;
  amount: number;
  currency: string;
  vendor: string;
  /** Real on-chain tx id, or null when the settlement was simulated. */
  tx_id: string | null;
  /** true = SIMULATED settlement, never presented as on-chain. */
  simulated: boolean;
  timestamp: string;
  note: string;
}
