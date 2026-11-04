/**
 * Shared decision and reason types for the MORTAL 2.0 Sentinel gateway.
 * The policy engine is deterministic: every sensitive agent action maps to
 * exactly one Decision plus a list of ReasonCodes explaining it.
 */

/** Sentinel's verdict on a proposed agent action. */
export type Decision = "ALLOW" | "BLOCK" | "HUMAN_APPROVAL";

/**
 * Machine-readable reason codes attached to every Sentinel decision.
 * Keep in sync with the policy engine and incident records.
 */
export const ReasonCodes = {
  // --- Phase 1 codes (kept for evidence-record compatibility) ---
  /** Tool named in the action is not in intent.allowed_tools. */
  TOOL_NOT_ALLOWED: "tool_not_allowed",
  /** File/resource is not in intent.allowed_files. */
  FILE_NOT_ALLOWED: "file_not_allowed",
  /** Payment destination is not in intent.approved_wallets. */
  DESTINATION_NOT_APPROVED: "destination_not_approved",
  /** Vendor is not in intent.approved_vendors. */
  VENDOR_NOT_APPROVED: "vendor_not_approved",
  /** Action amount exceeds intent.max_payment. */
  AMOUNT_EXCEEDS_MAX_PAYMENT: "amount_exceeds_max_payment",
  /** Action amount exceeds intent.requires_human_approval_above: needs a human. */
  AMOUNT_REQUIRES_HUMAN_APPROVAL: "amount_requires_human_approval",
  /** Agent has already used up intent.max_actions. */
  ACTION_BUDGET_EXCEEDED: "action_budget_exceeded",
  /** Intent has expired (now > intent.expires_at). */
  INTENT_EXPIRED: "intent_expired",
  /** Agent is revoked or unknown. */
  AGENT_REVOKED: "agent_revoked",
  /** Identical action seen before: replay attack. */
  REPLAY_DETECTED: "replay_detected",
  /** Delegation requested but intent.delegation_allowed is false. */
  DELEGATION_NOT_ALLOWED: "delegation_not_allowed",
  /** Delegation depth would exceed intent.max_delegation_depth. */
  MAX_DELEGATION_DEPTH_EXCEEDED: "max_delegation_depth_exceeded",
  /** Child requests a capability the parent did not hold: attenuation violated. */
  PERMISSION_ESCALATION: "permission_escalation",
  /** Parent agent revoked: descendants invalidated. */
  PARENT_REVOKED: "parent_revoked",
  /** Action fully within the approved intent envelope. */
  WITHIN_INTENT: "within_intent",
  // --- Phase 2 policy-engine codes (returned by evaluateAction) ---
  /** No agent with this id is registered. */
  AGENT_UNKNOWN: "agent_unknown",
  /** Agent registration has expired (now > agent.expires_at). */
  AGENT_EXPIRED: "agent_expired",
  /** No approved intent exists for this task/agent. */
  INTENT_NOT_APPROVED: "intent_not_approved",
  /** Tool is not in the agent's permitted tool list. */
  TOOL_NOT_PERMITTED: "tool_not_permitted",
  /** File/resource is outside the agent's permitted file scope. */
  FILE_OUT_OF_SCOPE: "file_out_of_scope",
  /** Payment amount exceeds the per-action payment cap. */
  AMOUNT_EXCEEDS_LIMIT: "amount_exceeds_limit",
  /** Child agent requested a capability its parent never held. */
  DELEGATION_VIOLATION: "delegation_violation",
  /** Task has exhausted its action budget. */
  ACTION_LIMIT_EXCEEDED: "action_limit_exceeded",
  /** Action passed every policy check. */
  OK: "ok",
} as const;

export type ReasonCode = (typeof ReasonCodes)[keyof typeof ReasonCodes];

/** Deterministic risk signals computed on every evaluation. */
export type RiskSignalName =
  | "out-of-intent"
  | "new-destination"
  | "high-value"
  | "frequency-spike"
  | "scope-violation-attempt";

export type RiskSeverity = "low" | "medium" | "high";

export interface RiskSignal {
  signal: RiskSignalName;
  severity: RiskSeverity;
}

/** A Sentinel evaluation record (stored in Black Box as evidence). */
export interface Evaluation {
  evaluation_id: string;
  agent_id: string;
  task_id: string;
  tool: string;
  decision: Decision;
  reason_codes: ReasonCode[];
  risk_signals: RiskSignal[];
  evaluated_at: string;
}

/** Lifecycle states of a registered agent. */
export type AgentLifecycleStatus =
  | "registered"
  | "active"
  | "suspended"
  | "revoked";

/** Trust profile snapshot for an agent (Phase 1: contract only). */
export interface TrustProfile {
  agent_id: string;
  score: number;
  signals: {
    out_of_intent: number;
    new_destination: number;
    high_value: number;
    frequency: number;
    scope_violation: number;
  };
}
