/**
 * In-memory stores for the Sentinel gateway (Phase 2):
 * approved intent envelopes and policy evaluation records.
 * All state is lost on restart; a persistent store replaces this later.
 */

import { hashIntent, type IntentEnvelope } from "./intent.js";
import type { Evaluation } from "./types.js";

// ---------- intents ----------

export interface StoredIntent extends IntentEnvelope {
  intent_id: string;
  intent_hash: string;
  approved: boolean;
  created_at: string;
  approved_at: string | null;
}

const intentsById = new Map<string, StoredIntent>();
const intentIdByTask = new Map<string, string>();

/**
 * Persist an intent envelope. The intent_id is derived from the intent hash
 * prefix (deterministic: identical envelopes map to the same id) and the
 * intent starts UNAPPROVED: nothing may ALLOW until approveIntent runs.
 */
export function saveIntent(envelope: IntentEnvelope): StoredIntent {
  const intent_hash = hashIntent(envelope);
  const intent_id = "int_" + intent_hash.slice(0, 16);
  const record: StoredIntent = {
    ...envelope,
    intent_id,
    intent_hash,
    approved: false,
    created_at: new Date().toISOString(),
    approved_at: null,
  };
  intentsById.set(intent_id, record);
  intentIdByTask.set(envelope.task_id, intent_id);
  return record;
}

/** Fetch a stored intent by id, or undefined when unknown. */
export function getIntent(intent_id: string): StoredIntent | undefined {
  return intentsById.get(intent_id);
}

/** Fetch the stored intent governing a task, or undefined when none. */
export function getIntentByTask(task_id: string): StoredIntent | undefined {
  const id = intentIdByTask.get(task_id);
  return id ? intentsById.get(id) : undefined;
}

/**
 * Fetch the stored intent granted to an agent (first match in insertion
 * order), or undefined when the agent has no intent. Used by the delegation
 * endpoint to enforce the intent's max_delegation_depth.
 */
export function getIntentByAgent(agent_id: string): StoredIntent | undefined {
  for (const intent of intentsById.values()) {
    if (intent.agent_id === agent_id) return intent;
  }
  return undefined;
}

/** Mark an intent approved. Throws when the id is unknown. */
export function approveIntent(intent_id: string): StoredIntent {
  const intent = intentsById.get(intent_id);
  if (!intent) {
    throw new Error(`unknown intent: ${intent_id}`);
  }
  intent.approved = true;
  intent.approved_at = new Date().toISOString();
  return intent;
}

/** Test/demo helper: drops all stored intents. */
export function clearIntents(): void {
  intentsById.clear();
  intentIdByTask.clear();
}

// ---------- evaluations ----------

const evaluations = new Map<string, Evaluation>();

/** Persist a policy evaluation record. */
export function saveEvaluation(evaluation: Evaluation): Evaluation {
  evaluations.set(evaluation.evaluation_id, evaluation);
  return evaluation;
}

/** Fetch an evaluation by id, or undefined when unknown. */
export function getEvaluation(evaluation_id: string): Evaluation | undefined {
  return evaluations.get(evaluation_id);
}

/** Test/demo helper: drops all stored evaluations. */
export function clearEvaluations(): void {
  evaluations.clear();
}
