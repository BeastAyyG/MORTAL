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
} as const;

export type ReasonCode = (typeof ReasonCodes)[keyof typeof ReasonCodes];

/** A Sentinel evaluation record (stored in Black Box as evidence). */
export interface Evaluation {
  evaluation_id: string;
  agent_id: string;
  task_id: string;
  tool: string;
  decision: Decision;
  reason_codes: ReasonCode[];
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
