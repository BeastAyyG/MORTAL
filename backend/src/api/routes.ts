/**
 * MORTAL 2.0 REST API contracts.
 *
 * Phase 2: intents and actions are live (in-memory stores + deterministic
 * policy engine). Phase 3 added revocation and the Black Box. Phase 4 adds
 * delegation with attenuation + depth checks and revocation cascade. Phase 5
 * adds the Sentinel-gated x402 payment flow (simulated settlement, real path
 * env-gated). Phase 6 adds the dashboard read endpoints: black box event
 * feed, incident list, agent list, per-agent lifecycle and trust profiles
 * computed from real recorded events, and payment receipt listing.
 */

import { randomUUID } from "node:crypto";
import { Router, type Request, type Response } from "express";
import type { IntentEnvelope } from "../sentinel/intent.js";
import { evaluateAction } from "../sentinel/policy.js";
import {
  approveIntent,
  getEvaluation,
  getIntent,
  getIntentByAgent,
  saveEvaluation,
  saveIntent,
} from "../sentinel/store.js";
import {
  createAgent,
  getAgent,
  isAgentUsable,
  listAgents,
  revokeAgent as revokeAgentInRegistry,
  type AgentPermissions,
} from "../agent/lifecycle.js";
import {
  createIncident,
  getEvents,
  listIncidents,
  recordEvent,
  verifyEventChain,
  type BlackBoxEvent,
  type RecordEventInput,
} from "../blackbox/recorder.js";
import { merkleRoot } from "../blackbox/merkle.js";
import {
  anchorRoot,
  getAnchorCovering,
  type AnchorRecord,
} from "../blackbox/anchor.js";
import {
  getReceipt,
  listReceipts,
  quotePayment,
  settlePayment,
  type PaymentQuote,
  type PaymentReceipt,
} from "../payments/x402.js";
import type {
  AgentLifecycleStatus,
  Decision,
  ReasonCode,
  RiskSignal,
} from "../sentinel/types.js";

export const router = Router();

// ---------- intents ----------

export interface CreateIntentRequest extends IntentEnvelope {}
export interface CreateIntentResponse {
  intent_id: string;
  intent_hash: string;
}

export interface ApproveIntentResponse {
  intent_id: string;
  status: "approved";
}

// ---------- actions ----------

export interface EvaluateActionRequest {
  agent_id: string;
  task_id: string;
  tool: string;
  tool_args?: Record<string, unknown>;
  resource?: string;
  amount?: number;
  destination?: string;
  action_token?: string;
}
export interface EvaluateActionResponse {
  evaluation_id: string;
  decision: Decision;
  reason_codes: ReasonCode[];
  risk_signals: RiskSignal[];
}

export interface ExecuteActionRequest {
  evaluation_id: string;
  approved_by_human?: boolean;
}
export interface ExecuteActionResponse {
  status: "executed" | "awaiting_human_approval" | "blocked";
  evaluation_id: string;
  decision: Decision;
  simulated?: boolean;
  note?: string;
}

// ---------- agents ----------

export interface DelegateRequest {
  child_agent_id: string;
  permission_subset: AgentPermissions;
  expires_at?: string;
}
export interface DelegateResponse {
  child_agent_id: string;
  parent_agent_id: string;
  depth: number;
}

export interface RevokeAgentResponse {
  agent_id: string;
  status: "revoked";
  revoked_descendants: string[];
}



// ---------- incidents ----------

export interface IncidentResponse {
  incident: {
    incident_id: string;
    agent_id: string;
    task_id: string;
    decision: Decision;
    reason_codes: ReasonCode[];
    evidence_hash: string;
    occurred_at: string;
  };
}

export interface VerifyIncidentResponse {
  valid: boolean;
}

// ---------- black box recording ----------

/**
 * Record a Black Box event without ever breaking the request path.
 * Recording must never throw: if it does, the API keeps serving.
 */
function safeRecord(input: RecordEventInput): BlackBoxEvent | null {
  try {
    return recordEvent(input);
  } catch {
    return null;
  }
}

// ---------- incident bundles ----------

export interface IncidentBundle {
  incident_id: string;
  events: BlackBoxEvent[];
  merkle_root: string;
  /** Latest anchor covering these events, or null when none exists. */
  anchor: AnchorRecord | null;
}

/**
 * Build an evidence bundle for an incident: every event whose payload
 * carries the incident_id, plus the Merkle root over their hashes and the
 * latest anchor covering them.
 */
function buildIncidentBundle(incident_id: string): IncidentBundle | null {
  const bundleEvents = getEvents().filter(
    (e) => (e.payload["incident_id"] as string | undefined) === incident_id,
  );
  if (bundleEvents.length === 0) return null;
  const lastSeq = bundleEvents[bundleEvents.length - 1]!.seq;
  return {
    incident_id,
    events: bundleEvents,
    merkle_root: merkleRoot(bundleEvents.map((e) => e.event_hash)),
    anchor: getAnchorCovering(lastSeq + 1),
  };
}

// ---------- intent validation ----------

const REQUIRED_STRING_FIELDS = [
  "task_id",
  "agent_id",
  "currency",
  "expires_at",
] as const;
const REQUIRED_STRING_ARRAY_FIELDS = [
  "allowed_tools",
  "allowed_files",
  "approved_vendors",
  "approved_wallets",
] as const;
const REQUIRED_NUMBER_FIELDS = [
  "max_payment",
  "max_actions",
  "max_delegation_depth",
  "requires_human_approval_above",
] as const;

function validateIntentEnvelope(body: unknown): {
  ok: true;
  envelope: IntentEnvelope;
} | { ok: false; details: string[] } {
  const details: string[] = [];
  if (typeof body !== "object" || body === null) {
    return { ok: false, details: ["body must be a JSON object"] };
  }
  const b = body as Record<string, unknown>;

  for (const f of REQUIRED_STRING_FIELDS) {
    if (typeof b[f] !== "string" || (b[f] as string).trim() === "") {
      details.push(`${f}: required non-empty string`);
    }
  }
  for (const f of REQUIRED_STRING_ARRAY_FIELDS) {
    if (
      !Array.isArray(b[f]) ||
      !(b[f] as unknown[]).every((v) => typeof v === "string")
    ) {
      details.push(`${f}: required array of strings`);
    }
  }
  for (const f of REQUIRED_NUMBER_FIELDS) {
    if (typeof b[f] !== "number" || !Number.isFinite(b[f])) {
      details.push(`${f}: required finite number`);
    }
  }
  if (typeof b["delegation_allowed"] !== "boolean") {
    details.push("delegation_allowed: required boolean");
  }

  const expiresAt =
    typeof b["expires_at"] === "string" ? Date.parse(b["expires_at"]) : NaN;
  if (Number.isNaN(expiresAt)) {
    details.push("expires_at: must be a valid ISO 8601 timestamp");
  } else if (expiresAt <= Date.now()) {
    details.push("expires_at: must be in the future");
  }

  if (details.length > 0) return { ok: false, details };
  return { ok: true, envelope: b as unknown as IntentEnvelope };
}

// ---------- routes ----------

router.post("/intents", (req: Request, res: Response) => {
  const validation = validateIntentEnvelope(req.body);
  if (!validation.ok) {
    res.status(400).json({ error: "invalid intent envelope", details: validation.details });
    return;
  }
  const stored = saveIntent(validation.envelope);
  safeRecord({
    type: "intent_created",
    agent_id: stored.agent_id,
    task_id: stored.task_id,
    payload: { intent_id: stored.intent_id, intent_hash: stored.intent_hash },
  });
  const response: CreateIntentResponse = {
    intent_id: stored.intent_id,
    intent_hash: stored.intent_hash,
  };
  res.status(201).json(response);
});

router.post("/intents/:id/approve", (req: Request, res: Response) => {
  const id = req.params.id as string;
  const intent = getIntent(id);
  if (!intent) {
    res.status(404).json({ error: `unknown intent: ${id}` });
    return;
  }
  const approved = approveIntent(intent.intent_id);
  safeRecord({
    type: "intent_approved",
    agent_id: approved.agent_id,
    task_id: approved.task_id,
    payload: { intent_id: approved.intent_id },
  });
  const response: ApproveIntentResponse = {
    intent_id: approved.intent_id,
    status: "approved",
  };
  res.json(response);
});

router.post("/actions/evaluate", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Partial<EvaluateActionRequest>;
  const missing: string[] = [];
  if (typeof body.agent_id !== "string" || body.agent_id === "") missing.push("agent_id");
  if (typeof body.task_id !== "string" || body.task_id === "") missing.push("task_id");
  if (typeof body.tool !== "string" || body.tool === "") missing.push("tool");
  if (missing.length > 0) {
    res.status(400).json({ error: "missing required fields", details: missing });
    return;
  }

  const result = evaluateAction({
    agent_id: body.agent_id as string,
    task_id: body.task_id as string,
    tool: body.tool as string,
    tool_args: body.tool_args,
    resource: body.resource,
    amount: body.amount,
    destination: body.destination,
    action_token: body.action_token,
  });

  const evaluation = saveEvaluation({
    evaluation_id: "eval_" + randomUUID(),
    agent_id: body.agent_id as string,
    task_id: body.task_id as string,
    tool: body.tool as string,
    decision: result.decision,
    reason_codes: result.reason_codes,
    risk_signals: result.risk_signals,
    evaluated_at: new Date().toISOString(),
  });

  const response: EvaluateActionResponse = {
    evaluation_id: evaluation.evaluation_id,
    decision: evaluation.decision,
    reason_codes: evaluation.reason_codes,
    risk_signals: evaluation.risk_signals,
  };

  // Every evaluation is recorded. A BLOCKED evaluation auto-creates an
  // incident (inc_<evaluation_id>) grouping its evidence.
  const incident_id =
    evaluation.decision === "BLOCK" ? `inc_${evaluation.evaluation_id}` : undefined;
  if (incident_id) {
    createIncident(incident_id);
  }
  safeRecord({
    type: "action_evaluated",
    agent_id: evaluation.agent_id,
    task_id: evaluation.task_id,
    payload: {
      evaluation_id: evaluation.evaluation_id,
      tool: evaluation.tool,
      decision: evaluation.decision,
      reason_codes: evaluation.reason_codes,
      risk_signals: evaluation.risk_signals,
      ...(incident_id ? { incident_id } : {}),
    },
  });

  res.json(response);
});

router.post("/actions/execute", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Partial<ExecuteActionRequest>;
  if (typeof body.evaluation_id !== "string" || body.evaluation_id === "") {
    res.status(400).json({ error: "evaluation_id is required" });
    return;
  }
  const evaluation = getEvaluation(body.evaluation_id);
  if (!evaluation) {
    res.status(404).json({ error: `unknown evaluation: ${body.evaluation_id}` });
    return;
  }

  // Phase 2 executes nothing real: every execution is SIMULATED and labelled.
  const simulatedExecution = (): ExecuteActionResponse => ({
    status: "executed",
    evaluation_id: evaluation.evaluation_id,
    decision: evaluation.decision,
    simulated: true,
    note: "SIMULATED execution, no real side effects",
  });

  if (evaluation.decision === "BLOCK") {
    safeRecord({
      type: "action_blocked",
      agent_id: evaluation.agent_id,
      task_id: evaluation.task_id,
      payload: {
        evaluation_id: evaluation.evaluation_id,
        decision: evaluation.decision,
        reason_codes: evaluation.reason_codes,
      },
    });
    res.status(403).json({
      status: "blocked",
      evaluation_id: evaluation.evaluation_id,
      decision: evaluation.decision,
      reason_codes: evaluation.reason_codes,
    } satisfies ExecuteActionResponse & { reason_codes: ReasonCode[] });
    return;
  }

  if (evaluation.decision === "HUMAN_APPROVAL") {
    if (body.approved_by_human !== true) {
      safeRecord({
        type: "action_executed",
        agent_id: evaluation.agent_id,
        task_id: evaluation.task_id,
        payload: {
          evaluation_id: evaluation.evaluation_id,
          decision: evaluation.decision,
          status: "awaiting_human_approval",
        },
      });
      res.status(409).json({
        status: "awaiting_human_approval",
        evaluation_id: evaluation.evaluation_id,
        decision: evaluation.decision,
      } satisfies ExecuteActionResponse);
      return;
    }
    safeRecord({
      type: "action_executed",
      agent_id: evaluation.agent_id,
      task_id: evaluation.task_id,
      payload: {
        evaluation_id: evaluation.evaluation_id,
        decision: evaluation.decision,
        status: "executed",
        approved_by_human: true,
        simulated: true,
      },
    });
    res.json(simulatedExecution());
    return;
  }

  safeRecord({
    type: "action_executed",
    agent_id: evaluation.agent_id,
    task_id: evaluation.task_id,
    payload: {
      evaluation_id: evaluation.evaluation_id,
      decision: evaluation.decision,
      status: "executed",
      simulated: true,
    },
  });
  res.json(simulatedExecution());
});

// --- agent lifecycle / delegation (Phase 4) ---
// --- agents (Phase 5: creation endpoint, needed to onboard agents) ---

export interface CreateAgentRequest {
  agent_id: string;
  permissions: AgentPermissions;
  expires_at?: string;
}

export interface CreateAgentResponse {
  agent_id: string;
  status: AgentLifecycleStatus;
}

router.post("/agents", (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Partial<CreateAgentRequest>;
  if (typeof body.agent_id !== "string" || body.agent_id === "") {
    res.status(400).json({ error: "agent_id is required" });
    return;
  }
  const subset = validatePermissionSubset(body.permissions);
  if (!subset.ok) {
    res
      .status(400)
      .json({ error: "invalid permissions", details: subset.details });
    return;
  }
  let expires_at = new Date(Date.now() + 24 * 3600_000).toISOString();
  if (body.expires_at !== undefined) {
    if (
      typeof body.expires_at !== "string" ||
      Number.isNaN(Date.parse(body.expires_at))
    ) {
      res
        .status(400)
        .json({ error: "expires_at must be a valid ISO 8601 timestamp" });
      return;
    }
    expires_at = body.expires_at;
  }
  try {
    const agent = createAgent({
      agent_id: body.agent_id,
      permissions: subset.permissions,
      expires_at,
    });
    safeRecord({
      type: "agent_created",
      agent_id: agent.agent_id,
      payload: {
        agent_id: agent.agent_id,
        permissions: subset.permissions,
      },
    });
    const response: CreateAgentResponse = {
      agent_id: agent.agent_id,
      status: agent.status,
    };
    res.status(201).json(response);
  } catch (err) {
    res.status(409).json({ error: (err as Error).message });
  }
});

// --- agent lifecycle / delegation ---

/**
 * Validate the permission_subset body: must be an object with string arrays
 * for tools/files/vendors/wallets and a finite number for max_payment.
 */
function validatePermissionSubset(body: unknown): {
  ok: true;
  permissions: AgentPermissions;
} | { ok: false; details: string[] } {
  const details: string[] = [];
  if (typeof body !== "object" || body === null) {
    return { ok: false, details: ["permission_subset must be a JSON object"] };
  }
  const b = body as Record<string, unknown>;
  for (const f of ["tools", "files", "vendors", "wallets"] as const) {
    if (
      !Array.isArray(b[f]) ||
      !(b[f] as unknown[]).every((v) => typeof v === "string")
    ) {
      details.push(`${f}: required array of strings`);
    }
  }
  if (typeof b["max_payment"] !== "number" || !Number.isFinite(b["max_payment"])) {
    details.push("max_payment: required finite number");
  }
  if (details.length > 0) return { ok: false, details };
  return {
    ok: true,
    permissions: {
      tools: [...(b["tools"] as string[])],
      files: [...(b["files"] as string[])],
      vendors: [...(b["vendors"] as string[])],
      wallets: [...(b["wallets"] as string[])],
      max_payment: b["max_payment"] as number,
    },
  };
}

/**
 * Check that every entry in the subset sits inside the parent's authority.
 * Returns one human-readable detail line per excess item.
 */
function subsetExcesses(
  parent: AgentPermissions,
  subset: AgentPermissions,
): string[] {
  const excess: string[] = [];
  for (const t of subset.tools) {
    if (!parent.tools.includes(t)) excess.push(`tool "${t}" not held by parent`);
  }
  for (const f of subset.files) {
    if (!parent.files.includes(f)) excess.push(`file "${f}" not held by parent`);
  }
  for (const v of subset.vendors) {
    if (!parent.vendors.includes(v))
      excess.push(`vendor "${v}" not held by parent`);
  }
  for (const w of subset.wallets) {
    if (!parent.wallets.includes(w))
      excess.push(`wallet "${w}" not held by parent`);
  }
  if (subset.max_payment > parent.max_payment) {
    excess.push(
      `max_payment ${subset.max_payment} exceeds parent's ${parent.max_payment}`,
    );
  }
  return excess;
}

// --- agent lifecycle / delegation ---

router.post("/agents/:id/delegate", (req: Request, res: Response) => {
  const parent_id = req.params.id as string;
  const parent = getAgent(parent_id);
  if (!parent) {
    res.status(404).json({ error: `unknown agent: ${parent_id}` });
    return;
  }
  if (!isAgentUsable(parent_id)) {
    res.status(403).json({ error: `parent agent not usable: ${parent_id}` });
    return;
  }

  const body = (req.body ?? {}) as Partial<DelegateRequest>;
  if (typeof body.child_agent_id !== "string" || body.child_agent_id === "") {
    res.status(400).json({ error: "child_agent_id is required" });
    return;
  }

  const subset = validatePermissionSubset(body.permission_subset);
  if (!subset.ok) {
    res.status(400).json({ error: "invalid permission_subset", details: subset.details });
    return;
  }

  const excesses = subsetExcesses(parent.permissions, subset.permissions);
  if (excesses.length > 0) {
    res
      .status(400)
      .json({ error: "permission_subset exceeds parent authority", details: excesses });
    return;
  }

  // Delegation depth is bounded by the intent governing the parent agent.
  const intent = getIntentByAgent(parent_id);
  if (!intent) {
    res
      .status(400)
      .json({ error: `no intent governs parent agent ${parent_id}: cannot verify delegation depth` });
    return;
  }
  const childDepth = parent.depth + 1;
  if (childDepth > intent.max_delegation_depth) {
    res.status(400).json({
      error: "max_delegation_depth exceeded",
      details: [
        `child depth ${childDepth} exceeds intent max_delegation_depth ${intent.max_delegation_depth}`,
      ],
    });
    return;
  }

  let expires_at = parent.expires_at;
  if (body.expires_at !== undefined) {
    if (typeof body.expires_at !== "string" || Number.isNaN(Date.parse(body.expires_at))) {
      res.status(400).json({ error: "expires_at must be a valid ISO 8601 timestamp" });
      return;
    }
    expires_at = body.expires_at;
  }

  try {
    const child = createAgent({
      agent_id: body.child_agent_id,
      parent_agent_id: parent_id,
      parent_task_id: intent.task_id,
      depth: childDepth,
      permissions: subset.permissions,
      expires_at,
    });
    safeRecord({
      type: "delegation_created",
      agent_id: child.agent_id,
      task_id: intent.task_id,
      payload: {
        child_agent_id: child.agent_id,
        parent_agent_id: parent_id,
        depth: child.depth,
        permission_subset: subset.permissions,
      },
    });
    const response: DelegateResponse = {
      child_agent_id: child.agent_id,
      parent_agent_id: parent_id,
      depth: child.depth,
    };
    res.status(201).json(response);
  } catch (err) {
    res.status(409).json({ error: (err as Error).message });
  }
});

router.post("/agents/:id/revoke", (req: Request, res: Response) => {
  const agent_id = req.params.id as string;
  try {
    const revoked = revokeAgentInRegistry(agent_id);
    const revoked_at = getAgent(agent_id)?.revoked_at ?? new Date().toISOString();
    // One Black Box event per revoked agent: the target and every
    // descendant invalidated by the cascade.
    for (const id of revoked) {
      safeRecord({
        type: "agent_revoked",
        agent_id: id,
        payload: {
          agent_id: id,
          revoked_at,
          revoked_by: agent_id,
          cascade: id !== agent_id,
        },
      });
    }
    const response: RevokeAgentResponse = {
      agent_id,
      status: "revoked",
      revoked_descendants: revoked.filter((id) => id !== agent_id),
    };
    res.json(response);
  } catch (err) {
    res.status(404).json({ error: (err as Error).message });
  }
});

// ---------- incidents (Phase 3 evidence bundles) ----------

router.get("/incidents/:id", (req: Request, res: Response) => {
  const bundle = buildIncidentBundle(req.params.id as string);
  if (!bundle) {
    res.status(404).json({ error: `unknown incident: ${req.params.id}` });
    return;
  }
  res.json({ incident: bundle });
});

router.get("/incidents/:id/verify", (req: Request, res: Response) => {
  const bundle = buildIncidentBundle(req.params.id as string);
  if (!bundle) {
    res.status(404).json({ error: `unknown incident: ${req.params.id}` });
    return;
  }
  const chainCheck = verifyEventChain(bundle.events);
  const recomputedRoot = merkleRoot(bundle.events.map((e) => e.event_hash));
  const rootOk = recomputedRoot === bundle.merkle_root;
  res.json({
    valid: chainCheck.valid && rootOk,
    checked_events: chainCheck.checked_events,
    merkle_root_ok: rootOk,
    merkle_root: bundle.merkle_root,
    details: {
      failures: chainCheck.failures,
      anchor: bundle.anchor,
    },
  });
});

// ---------- payments (Phase 5: x402 flow, Sentinel-gated) ----------

export interface PayVendorRequest {
  agent_id: string;
  task_id: string;
  tool?: string;
  vendor: string;
  amount: number;
  currency?: string;
  destination?: string;
  action_token?: string;
  approved_by_human?: boolean;
}

export interface PayVendorResponse {
  status: "settled" | "blocked" | "awaiting_human_approval";
  receipt?: PaymentReceipt;
  quote?: PaymentQuote;
  decision?: Decision;
  reason_codes?: ReasonCode[];
}

export interface GetReceiptResponse {
  receipt: PaymentReceipt;
}

router.post("/payments/pay", async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Partial<PayVendorRequest>;
  const missing: string[] = [];
  if (typeof body.agent_id !== "string" || body.agent_id === "")
    missing.push("agent_id");
  if (typeof body.task_id !== "string" || body.task_id === "")
    missing.push("task_id");
  if (typeof body.vendor !== "string" || body.vendor === "")
    missing.push("vendor");
  if (typeof body.amount !== "number" || !Number.isFinite(body.amount))
    missing.push("amount");
  if (missing.length > 0) {
    res
      .status(400)
      .json({ error: "missing required fields", details: missing });
    return;
  }

  const agent_id = body.agent_id as string;
  const task_id = body.task_id as string;
  const vendor = body.vendor as string;
  const amount = body.amount as number;
  const currency =
    typeof body.currency === "string" && body.currency !== ""
      ? body.currency
      : "INR";
  const tool =
    typeof body.tool === "string" && body.tool !== "" ? body.tool : "pay_vendor";
  const destination =
    typeof body.destination === "string" && body.destination !== ""
      ? body.destination
      : vendor;

  // (a) Sentinel gate: the payment proposal is evaluated BEFORE any
  // settlement. evaluateAction also consumes the action_token and records
  // the task's action count.
  const result = evaluateAction({
    agent_id,
    task_id,
    tool,
    tool_args: { vendor, currency },
    amount,
    destination,
    action_token: body.action_token,
  });

  const eventBase = { agent_id, task_id };

  if (result.decision === "BLOCK") {
    safeRecord({
      type: "payment_blocked",
      ...eventBase,
      payload: {
        decision: result.decision,
        reason_codes: result.reason_codes,
        risk_signals: result.risk_signals,
        tool,
        vendor,
        amount,
        currency,
        destination,
      },
    });
    res.status(403).json({
      status: "blocked",
      decision: result.decision,
      reason_codes: result.reason_codes,
    } satisfies PayVendorResponse);
    return;
  }

  if (result.decision === "HUMAN_APPROVAL" && body.approved_by_human !== true) {
    safeRecord({
      type: "payment_evaluated",
      ...eventBase,
      payload: {
        status: "awaiting_human_approval",
        decision: result.decision,
        reason_codes: result.reason_codes,
        risk_signals: result.risk_signals,
        tool,
        vendor,
        amount,
        currency,
        destination,
      },
    });
    res.status(409).json({
      status: "awaiting_human_approval",
      decision: result.decision,
      reason_codes: result.reason_codes,
    } satisfies PayVendorResponse);
    return;
  }

  // (b) ALLOW (or human-approved HUMAN_APPROVAL): quote, settle, record.
  const quote = quotePayment({ amount, currency, vendor, recipient: destination });
  let receipt: PaymentReceipt;
  try {
    receipt = await settlePayment({
      quote_id: quote.quote_id,
      agent_id,
      task_id,
    });
  } catch (err) {
    res.status(500).json({ error: (err as Error).message });
    return;
  }

  // The simulated flag is recorded prominently: it is what distinguishes a
  // demo settlement from an on-chain transaction in the evidence log.
  safeRecord({
    type: "payment_settled",
    ...eventBase,
    payload: {
      quote,
      receipt,
      simulated: receipt.simulated,
      approved_by_human: body.approved_by_human === true,
    },
  });

  res.json({
    status: "settled",
    quote,
    receipt,
  } satisfies PayVendorResponse);
});

router.get("/payments/receipts/:id", (req: Request, res: Response) => {
  const receipt = getReceipt(req.params.id as string);
  if (!receipt) {
    res.status(404).json({ error: `unknown receipt: ${req.params.id}` });
    return;
  }
  res.json({ receipt } satisfies GetReceiptResponse);
});

// ---------- black box anchoring (Phase 3) ----------

router.post("/blackbox/anchor", async (_req: Request, res: Response) => {
  const chain = getEvents();
  const root = merkleRoot(chain.map((e) => e.event_hash));
  const anchor = await anchorRoot(root, chain.length);
  res.status(201).json({ anchor });
});

// ---------- dashboard read endpoints (Phase 6) ----------

/** Clamp a numeric query param to [1, max], defaulting to fallback. */
function parseLimit(raw: unknown, fallback: number, max: number): number {
  const n = typeof raw === "string" ? Number.parseInt(raw, 10) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(1, Math.floor(n)), max);
}

router.get("/blackbox/events", (req: Request, res: Response) => {
  const limit = parseLimit(req.query["limit"], 50, 500);
  const events = getEvents().slice(-limit).reverse(); // most recent first
  res.json({ events });
});

export interface IncidentSummary {
  incident_id: string;
  event_count: number;
  created_at: string;
}

router.get("/incidents", (_req: Request, res: Response) => {
  const allEvents = getEvents();
  const incidents: IncidentSummary[] = listIncidents().map((record) => ({
    incident_id: record.incident_id,
    event_count: allEvents.filter(
      (e) => (e.payload["incident_id"] as string | undefined) === record.incident_id,
    ).length,
    created_at: record.created_at,
  }));
  res.json({ incidents });
});

router.get("/agents", (_req: Request, res: Response) => {
  const agents = listAgents().map((a) => ({
    agent_id: a.agent_id,
    status: a.status,
    parent_agent_id: a.parent_agent_id,
    depth: a.depth,
  }));
  res.json({ agents });
});

// ---------- trust profile (Phase 6) ----------
// Trust scores are computed ONLY from events the Black Box actually
// recorded for the agent. Formulas are deliberately simple and each
// dimension reports its basis so the number is auditable:
//   quality     = 100 * successful_executions / total_executions
//                 (an "action_executed" with status "executed" counts as
//                 successful; blocked or awaiting-approval counts as not)
//   compliance  = 100 * ALLOW_evaluations / all_evaluations
//                 (share of proposed actions that fit inside the intent)
//   economics   = 100 * settled_payments / (settled + blocked_payments),
//                 with the settled count and total amount in the basis
//   reliability = 100 * successful_executions / (successful + blocked)
//                 (blocked executions and denied gateway calls count as
//                 failures; replay attempts also count against reliability)
// Any dimension with no relevant events returns score:null.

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

function buildTrustProfile(agent_id: string): TrustProfileResponse {
  const agentEvents = getEvents().filter((e) => e.agent_id === agent_id);
  const pct = (ok: number, total: number): number =>
    Math.round((100 * ok) / total);

  // --- compliance: share of evaluated proposals inside the intent ---
  const evaluations = agentEvents.filter((e) => e.type === "action_evaluated");
  const allowed = evaluations.filter(
    (e) => e.payload["decision"] === "ALLOW",
  ).length;
  const blockedEvals = evaluations.filter(
    (e) => e.payload["decision"] === "BLOCK",
  ).length;
  const compliance: TrustDimension =
    evaluations.length === 0
      ? { score: null, basis: "no data yet" }
      : {
          score: pct(allowed, evaluations.length),
          basis: `${allowed} of ${evaluations.length} evaluated proposals allowed (${blockedEvals} blocked)`,
        };

  // --- quality + reliability: what happened at execution time ---
  const executedOk = agentEvents.filter(
    (e) =>
      e.type === "action_executed" && e.payload["status"] === "executed",
  ).length;
  const executedOther = agentEvents.filter(
    (e) =>
      e.type === "action_executed" && e.payload["status"] !== "executed",
  ).length;
  const blockedExec = agentEvents.filter(
    (e) => e.type === "action_blocked",
  ).length;
  const failures = executedOther + blockedExec;
  const quality: TrustDimension =
    executedOk + failures === 0
      ? { score: null, basis: "no data yet" }
      : {
          score: pct(executedOk, executedOk + failures),
          basis: `${executedOk} of ${executedOk + failures} execution attempts succeeded (${blockedExec} blocked, ${executedOther} not executed)`,
        };
  // Reliability tracks the same executions plus gateway-denied proposals,
  // because a denied or replayed call is a failed attempt to act.
  const deniedProposals = blockedEvals;
  const reliability: TrustDimension =
    executedOk + failures + deniedProposals === 0
      ? { score: null, basis: "no data yet" }
      : {
          score: pct(executedOk, executedOk + failures + deniedProposals),
          basis: `${executedOk} successful of ${executedOk + failures + deniedProposals} attempts (${deniedProposals} proposals denied, ${failures} executions failed)`,
        };

  // --- economics: settled payments vs blocked payment attempts ---
  const settled = agentEvents.filter((e) => e.type === "payment_settled");
  const blockedPayments = agentEvents.filter(
    (e) => e.type === "payment_blocked",
  ).length;
  const settledTotal = settled.reduce((sum, e) => {
    const receipt = e.payload["receipt"] as
      | { amount?: unknown; currency?: unknown }
      | undefined;
    return typeof receipt?.amount === "number" ? sum + receipt.amount : sum;
  }, 0);
  const settledCurrency = (() => {
    const receipt = settled[0]?.payload["receipt"] as
      | { currency?: unknown }
      | undefined;
    return typeof receipt?.currency === "string" ? receipt.currency : "";
  })();
  const economics: TrustDimension =
    settled.length + blockedPayments === 0
      ? { score: null, basis: "no data yet" }
      : {
          score: pct(settled.length, settled.length + blockedPayments),
          basis: `${settled.length} settled totalling ${settledTotal} ${settledCurrency}, ${blockedPayments} blocked`,
        };

  return {
    agent_id,
    dimensions: { quality, compliance, economics, reliability },
    sample_size: agentEvents.length,
    updated_at: new Date().toISOString(),
  };
}

router.get("/payments/receipts", (req: Request, res: Response) => {
  const limit = parseLimit(req.query["limit"], 20, 200);
  res.json({ receipts: listReceipts(limit) });
});

router.get("/agents/:id/trust", (req: Request, res: Response) => {
  const agent_id = req.params.id as string;
  if (!getAgent(agent_id)) {
    res.status(404).json({ error: `unknown agent: ${agent_id}` });
    return;
  }
  res.json(buildTrustProfile(agent_id));
});

router.get("/agents/:id/lifecycle", (req: Request, res: Response) => {
  const agent_id = req.params.id as string;
  const agent = getAgent(agent_id);
  if (!agent) {
    res.status(404).json({ error: `unknown agent: ${agent_id}` });
    return;
  }
  const decisions = getEvents()
    .filter((e) => e.type === "action_evaluated" && e.agent_id === agent_id)
    .map((e) => e.payload["decision"] as Decision | undefined);
  res.json({
    agent_id: agent.agent_id,
    status: agent.status,
    parent_agent_id: agent.parent_agent_id,
    depth: agent.depth,
    permissions: agent.permissions,
    created_at: agent.created_at,
    expires_at: agent.expires_at,
    revoked_at: agent.revoked_at,
    action_counts: {
      allowed: decisions.filter((d) => d === "ALLOW").length,
      blocked: decisions.filter((d) => d === "BLOCK").length,
      approval_required: decisions.filter((d) => d === "HUMAN_APPROVAL").length,
    },
  });
});
