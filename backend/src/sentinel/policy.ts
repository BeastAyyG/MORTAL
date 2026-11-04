/**
 * Sentinel deterministic policy engine (Phase 2).
 *
 * Every proposed sensitive action is checked IN ORDER and the first
 * blocking hit wins. No LLM is involved in the decision path.
 *
 * Check order:
 *   a. agent unknown            -> BLOCK [AGENT_UNKNOWN]
 *   b. agent revoked            -> BLOCK [AGENT_REVOKED]
 *   c. agent expired            -> BLOCK [AGENT_EXPIRED]
 *   d. intent missing/unapproved-> BLOCK [INTENT_NOT_APPROVED]
 *   e. intent expired           -> BLOCK [INTENT_EXPIRED]
 *   f. replayed action_token    -> BLOCK [REPLAY_DETECTED]
 *   g. tool not permitted       -> BLOCK [TOOL_NOT_PERMITTED]
 *   h. file out of scope        -> BLOCK [FILE_OUT_OF_SCOPE]
 *   i. destination not approved -> BLOCK [DESTINATION_NOT_APPROVED]
 *   j. amount > max_payment     -> BLOCK [AMOUNT_EXCEEDS_LIMIT]
 *   k. delegation violation     -> BLOCK [DELEGATION_VIOLATION]
 *   l. action budget exhausted  -> BLOCK [ACTION_LIMIT_EXCEEDED]
 *   m. amount needs a human     -> HUMAN_APPROVAL [AMOUNT_REQUIRES_APPROVAL]
 *   n. otherwise                -> ALLOW [OK]
 *
 * On every evaluation (any outcome) the action_token enters the replay
 * cache and the task's action count is incremented.
 *
 * Five deterministic risk signals are always computed:
 *   out-of-intent, new-destination, high-value, frequency-spike,
 *   scope-violation-attempt.
 */

import { randomUUID } from "node:crypto";
import { getAgent, type AgentRecord } from "../agent/lifecycle.js";
import { getIntentByTask, type StoredIntent } from "./store.js";
import { isIntentExpired } from "./intent.js";
import {
  ReasonCodes,
  type Decision,
  type ReasonCode,
  type RiskSignal,
  type RiskSignalName,
} from "./types.js";

export interface EvaluateActionInput {
  agent_id: string;
  task_id: string;
  tool: string;
  tool_args?: Record<string, unknown>;
  resource?: string;
  amount?: number;
  destination?: string;
  action_token?: string;
}

export interface PolicyResult {
  decision: Decision;
  reason_codes: ReasonCode[];
  risk_signals: RiskSignal[];
  action_token: string;
}

// ---------- in-memory accounting (Phase 2; lost on restart) ----------

/** action_tokens already seen: replay protection. */
const replayCache = new Set<string>();

interface TaskAccounting {
  /** Total evaluations run for this task (any outcome). */
  count: number;
  /** Timestamps (ms) of recent evaluations, pruned to the last 60 s. */
  timestamps: number[];
}
const taskAccounting = new Map<string, TaskAccounting>();

/** Test/demo helper: drops the replay cache and all task accounting. */
export function clearPolicyState(): void {
  replayCache.clear();
  taskAccounting.clear();
}

function taskCount(task_id: string): number {
  return taskAccounting.get(task_id)?.count ?? 0;
}

function recordTaskAction(task_id: string, now: number): { recent: number } {
  let entry = taskAccounting.get(task_id);
  if (!entry) {
    entry = { count: 0, timestamps: [] };
    taskAccounting.set(task_id, entry);
  }
  entry.count += 1;
  entry.timestamps.push(now);
  const cutoff = now - 60_000;
  entry.timestamps = entry.timestamps.filter((t) => t >= cutoff);
  return { recent: entry.timestamps.length };
}

// ---------- delegation ----------

/**
 * True when the requested capability exceeds the child's attenuated
 * authority (Delegation Passport attenuation). Two layers are checked:
 *
 * 1. The action must sit inside the CHILD's own permission subset (the
 *    attenuated authority granted at delegation time). A parent-held
 *    capability the child was never granted is a violation even when the
 *    child's intent envelope happens to allow it.
 * 2. The action must sit inside the PARENT's permissions: the child can
 *    never hold more authority than its parent.
 *
 * An unknown parent is a violation: attenuation cannot be verified.
 */
function delegationViolates(
  agent: AgentRecord,
  input: EvaluateActionInput,
): boolean {
  if (!agent.parent_agent_id) return false;
  const a = agent.permissions;
  if (!a.tools.includes(input.tool)) return true;
  if (input.resource && !a.files.includes(input.resource)) return true;
  if (
    input.destination &&
    !a.vendors.includes(input.destination) &&
    !a.wallets.includes(input.destination)
  ) {
    return true;
  }
  if (input.amount !== undefined && input.amount > a.max_payment) return true;
  const parent = getAgent(agent.parent_agent_id);
  if (!parent) return true;
  const p = parent.permissions;
  if (!p.tools.includes(input.tool)) return true;
  if (input.resource && !p.files.includes(input.resource)) return true;
  if (
    input.destination &&
    !p.vendors.includes(input.destination) &&
    !p.wallets.includes(input.destination)
  ) {
    return true;
  }
  if (input.amount !== undefined && input.amount > p.max_payment) return true;
  return false;
}

// ---------- risk signals ----------

const INTENT_SCOPE_CODES: ReasonCode[] = [
  ReasonCodes.INTENT_NOT_APPROVED,
  ReasonCodes.INTENT_EXPIRED,
  ReasonCodes.TOOL_NOT_PERMITTED,
  ReasonCodes.FILE_OUT_OF_SCOPE,
  ReasonCodes.DESTINATION_NOT_APPROVED,
  ReasonCodes.AMOUNT_EXCEEDS_LIMIT,
];

function computeRiskSignals(
  input: EvaluateActionInput,
  intent: StoredIntent | undefined,
  decision: Decision,
  reason_codes: ReasonCode[],
  recentActions: number,
): RiskSignal[] {
  const has = (code: ReasonCode): boolean => reason_codes.includes(code);

  const outOfIntent: RiskSignalName = "out-of-intent";
  const outOfIntentSeverity =
    decision === "BLOCK" && INTENT_SCOPE_CODES.some(has)
      ? "high"
      : decision === "BLOCK"
        ? "medium"
        : "low";

  const approvedDestinations = intent
    ? [...intent.approved_vendors, ...intent.approved_wallets]
    : [];
  const newDestinationSeverity =
    input.destination !== undefined &&
    !approvedDestinations.includes(input.destination)
      ? "high"
      : "low";

  const highValueSeverity =
    intent !== undefined &&
    input.amount !== undefined &&
    input.amount > 0.5 * intent.max_payment
      ? "high"
      : "low";

  const frequencySeverity = recentActions >= 3 ? "high" : "low";

  const scopeAttemptSeverity = has(ReasonCodes.TOOL_NOT_PERMITTED) ||
    has(ReasonCodes.FILE_OUT_OF_SCOPE)
    ? "high"
    : has(ReasonCodes.DELEGATION_VIOLATION)
      ? "medium"
      : "low";

  return [
    { signal: outOfIntent, severity: outOfIntentSeverity },
    { signal: "new-destination", severity: newDestinationSeverity },
    { signal: "high-value", severity: highValueSeverity },
    { signal: "frequency-spike", severity: frequencySeverity },
    { signal: "scope-violation-attempt", severity: scopeAttemptSeverity },
  ];
}

// ---------- engine ----------

/** Evaluate one proposed action against the approved intent. Deterministic. */
export function evaluateAction(input: EvaluateActionInput): PolicyResult {
  const now = Date.now();
  // A missing token is minted so the caller still gets replay protection.
  const action_token = input.action_token ?? randomUUID();

  let decision: Decision;
  const reason_codes: ReasonCode[] = [];
  let intent: StoredIntent | undefined;

  const block = (code: ReasonCode): void => {
    decision = "BLOCK";
    reason_codes.push(code);
  };

  const agent = getAgent(input.agent_id);
  if (!agent) {
    block(ReasonCodes.AGENT_UNKNOWN);
  } else if (agent.status === "revoked" || agent.revoked_at !== null) {
    block(ReasonCodes.AGENT_REVOKED);
  } else if (new Date(agent.expires_at).getTime() <= now) {
    block(ReasonCodes.AGENT_EXPIRED);
  } else {
    intent = getIntentByTask(input.task_id);
    if (!intent || !intent.approved || intent.agent_id !== input.agent_id) {
      block(ReasonCodes.INTENT_NOT_APPROVED);
    } else if (isIntentExpired(intent, new Date(now))) {
      block(ReasonCodes.INTENT_EXPIRED);
    } else if (replayCache.has(action_token)) {
      block(ReasonCodes.REPLAY_DETECTED);
    } else if (!intent.allowed_tools.includes(input.tool)) {
      block(ReasonCodes.TOOL_NOT_PERMITTED);
    } else if (
      input.resource !== undefined &&
      input.resource !== "" &&
      !intent.allowed_files.includes(input.resource)
    ) {
      block(ReasonCodes.FILE_OUT_OF_SCOPE);
    } else if (
      input.destination !== undefined &&
      !intent.approved_vendors.includes(input.destination) &&
      !intent.approved_wallets.includes(input.destination)
    ) {
      block(ReasonCodes.DESTINATION_NOT_APPROVED);
    } else if (input.amount !== undefined && input.amount > intent.max_payment) {
      block(ReasonCodes.AMOUNT_EXCEEDS_LIMIT);
    } else if (delegationViolates(agent, input)) {
      block(ReasonCodes.DELEGATION_VIOLATION);
    } else if (taskCount(input.task_id) >= intent.max_actions) {
      block(ReasonCodes.ACTION_LIMIT_EXCEEDED);
    } else if (
      input.amount !== undefined &&
      input.amount > intent.requires_human_approval_above
    ) {
      decision = "HUMAN_APPROVAL";
      reason_codes.push(ReasonCodes.AMOUNT_REQUIRES_HUMAN_APPROVAL);
    } else {
      decision = "ALLOW";
      reason_codes.push(ReasonCodes.OK);
    }
  }

  // Bookkeeping on EVERY evaluation, whatever the outcome: the token is
  // spent (a later retry with the same token is a replay) and the task's
  // action budget counts it.
  replayCache.add(action_token);
  const { recent } = recordTaskAction(input.task_id, now);

  const risk_signals = computeRiskSignals(
    input,
    intent,
    decision!,
    reason_codes,
    recent,
  );

  return { decision: decision!, reason_codes, risk_signals, action_token };
}
