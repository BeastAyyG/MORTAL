/**
 * Intent envelope: the user-approved constraints that bound an agent's
 * authority for a task. The envelope is canonicalized and hashed; the hash
 * is what the user approves and what the Sentinel verifies against.
 */

export interface IntentEnvelope {
  /** Unique id of the task this intent governs. */
  task_id: string;
  /** Agent the intent is granted to. */
  agent_id: string;
  /** Tool names the agent may invoke. */
  allowed_tools: string[];
  /** File/resource paths the agent may touch. */
  allowed_files: string[];
  /** Vendors the agent may pay (x402). */
  approved_vendors: string[];
  /** Wallet addresses the agent may send to. */
  approved_wallets: string[];
  /** Max payment amount per action, in `currency`. */
  max_payment: number;
  /** Currency code (e.g. "HBAR", "USDC"). */
  currency: string;
  /** Max number of sensitive actions under this intent. */
  max_actions: number;
  /** Whether the agent may delegate to child agents. */
  delegation_allowed: boolean;
  /** Max delegation chain depth (0 = no delegation). */
  max_delegation_depth: number;
  /** Payments above this amount require human approval. */
  requires_human_approval_above: number;
  /** ISO 8601 timestamp after which the intent is void. */
  expires_at: string;
}

import { createHash } from "node:crypto";

/**
 * Canonical JSON for hashing: object keys sorted recursively, arrays kept
 * in order, no whitespace. Two envelopes with identical content produce
 * identical bytes regardless of key insertion order.
 */
export function canonicalize(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalize).join(",") + "]";
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(
      ([a], [b]) => (a < b ? -1 : a > b ? 1 : 0),
    );
    return (
      "{" +
      entries.map(([k, v]) => JSON.stringify(k) + ":" + canonicalize(v)).join(",") +
      "}"
    );
  }
  return JSON.stringify(value);
}

/** SHA-256 hex digest of the canonical JSON of an intent envelope. */
export function hashIntent(intent: IntentEnvelope): string {
  return createHash("sha256").update(canonicalize(intent)).digest("hex");
}

/** True when the intent is expired relative to `now` (default: current time). */
export function isIntentExpired(
  intent: Pick<IntentEnvelope, "expires_at">,
  now: Date = new Date(),
): boolean {
  return new Date(intent.expires_at).getTime() <= now.getTime();
}
