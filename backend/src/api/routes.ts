/**
 * MORTAL 2.0 REST API contracts.
 *
 * Phase 2: intents and actions are live (in-memory stores + deterministic
 * policy engine). Agent lifecycle, delegation, incidents and trust remain
 * 501 stubs for later phases.
 */

import { randomUUID } from "node:crypto";
import { Router, type Request, type Response } from "express";
import type { IntentEnvelope } from "../sentinel/intent.js";
import { evaluateAction } from "../sentinel/policy.js";
import {
  approveIntent,
  getEvaluation,
  getIntent,
  saveEvaluation,
  saveIntent,
} from "../sentinel/store.js";
import { revokeAgent as revokeAgentInRegistry } from "../agent/lifecycle.js";
import {
  createIncident,
  getEvents,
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
import type {
  AgentLifecycleStatus,
  Decision,
  ReasonCode,
  RiskSignal,
  TrustProfile,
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
  permission_subset: Record<string, unknown>;
}
export interface DelegateResponse {
  child_agent_id: string;
}

export interface RevokeAgentResponse {
  agent_id: string;
  status: "revoked";
}

export interface TrustResponse {
  trust_profile: TrustProfile;
}

export interface LifecycleResponse {
  lifecycle: {
    agent_id: string;
    status: AgentLifecycleStatus;
    parent_agent_id: string | null;
    intent_id: string | null;
    created_at: string;
    updated_at: string;
  };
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

// ---------- 501 helper ----------

function notImplemented(_req: Request, res: Response): void {
  res.status(501).json({ error: "not implemented yet" });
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

// --- later phases: agent lifecycle / delegation / trust ---

router.post("/agents/:id/delegate", notImplemented);

router.post("/agents/:id/revoke", (req: Request, res: Response) => {
  const agent_id = req.params.id as string;
  try {
    const agent = revokeAgentInRegistry(agent_id);
    safeRecord({
      type: "agent_revoked",
      agent_id,
      payload: { agent_id, revoked_at: agent.revoked_at },
    });
    const response: RevokeAgentResponse = { agent_id, status: "revoked" };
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

// ---------- black box anchoring (Phase 3) ----------

router.post("/blackbox/anchor", async (_req: Request, res: Response) => {
  const chain = getEvents();
  const root = merkleRoot(chain.map((e) => e.event_hash));
  const anchor = await anchorRoot(root, chain.length);
  res.status(201).json({ anchor });
});

router.get("/agents/:id/trust", notImplemented);

router.get("/agents/:id/lifecycle", notImplemented);
