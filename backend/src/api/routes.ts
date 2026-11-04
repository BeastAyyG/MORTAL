/**
 * MORTAL 2.0 REST API contracts.
 *
 * Phase 1: routes are wired and type-checked, but every handler returns
 * 501 "not implemented in Phase 1". Real policy, recording and payment
 * logic lands in Phase 2 (Sentinel engine) and Phase 3 (Black Box / x402).
 */

import { Router, type Request, type Response } from "express";
import type { IntentEnvelope } from "../sentinel/intent.js";
import type {
  AgentLifecycleStatus,
  Decision,
  ReasonCode,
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
  tool_args: Record<string, unknown>;
  resource?: string;
  amount?: number;
  destination?: string;
}
export interface EvaluateActionResponse {
  decision: Decision;
  reason_codes: ReasonCode[];
}

export interface ExecuteActionRequest {
  evaluation_id: string;
}
export interface ExecuteActionResponse {
  status: "executed" | "pending_approval" | "rejected";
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
  res.status(501).json({ error: "not implemented in Phase 1" });
}

// ---------- routes ----------

router.post("/intents", notImplemented);

router.post("/intents/:id/approve", notImplemented);

router.post("/actions/evaluate", notImplemented);

router.post("/actions/execute", notImplemented);

router.post("/agents/:id/delegate", notImplemented);

router.post("/agents/:id/revoke", notImplemented);

router.get("/incidents/:id", notImplemented);

router.get("/incidents/:id/verify", notImplemented);

router.get("/agents/:id/trust", notImplemented);

router.get("/agents/:id/lifecycle", notImplemented);
