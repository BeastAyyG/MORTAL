/**
 * Black Box: append-only evidence recorder (Phase 3).
 *
 * Every event carries:
 *   seq        - monotonically increasing position in the chain
 *   event_id   - random unique id
 *   timestamp  - ISO 8601 time of recording
 *   type       - e.g. "intent_created", "action_evaluated", "action_executed",
 *                "action_blocked", "intent_approved", "agent_revoked"
 *   agent_id / task_id - optional, for filtering
 *   payload    - arbitrary event data
 *   prev_hash  - hash of the previous event ("GENESIS" for the first event)
 *   event_hash - SHA-256 of the canonical JSON of the event WITHOUT event_hash,
 *                INCLUDING prev_hash
 *
 * LIMITATION (Phase 3): the log is an in-memory array per process. A restart
 * wipes it. A persistent, tamper-evident store is on the roadmap.
 */

import { createHash, randomUUID } from "node:crypto";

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

export interface RecordEventInput {
  type: string;
  agent_id?: string;
  task_id?: string;
  payload?: Record<string, unknown>;
}

/** Canonical JSON: object keys sorted recursively, no whitespace. */
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalize(v)).join(",") + "]";
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return (
    "{" +
    entries.map(([k, v]) => JSON.stringify(k) + ":" + canonicalize(v)).join(",") +
    "}"
  );
}

export type HashableEvent = Omit<BlackBoxEvent, "event_hash">;

/** SHA-256 over the canonical JSON of the event (without event_hash). */
export function computeEventHash(event: HashableEvent): string {
  return createHash("sha256").update(canonicalize(event)).digest("hex");
}

const GENESIS_PREV_HASH = "GENESIS";
const events: BlackBoxEvent[] = [];

/** Record one event, appending it to the hash chain. */
export function recordEvent(input: RecordEventInput): BlackBoxEvent {
  const prev_hash = events.length === 0 ? GENESIS_PREV_HASH : events[events.length - 1]!.event_hash;
  const eventWithoutHash: HashableEvent = {
    seq: events.length,
    event_id: "evt_" + randomUUID(),
    timestamp: new Date().toISOString(),
    type: input.type,
    agent_id: input.agent_id,
    task_id: input.task_id,
    payload: input.payload ?? {},
    prev_hash,
  };
  const event: BlackBoxEvent = {
    ...eventWithoutHash,
    event_hash: computeEventHash(eventWithoutHash),
  };
  events.push(event);
  return event;
}

/** All recorded events, oldest first. */
export function getEvents(): BlackBoxEvent[] {
  return [...events];
}

/** Look up one event by id. */
export function getEventById(event_id: string): BlackBoxEvent | undefined {
  return events.find((e) => e.event_id === event_id);
}

/** Test/reset helper: clears the in-memory chain. */
export function clearEvents(): void {
  events.length = 0;
}

// ---------- incident grouping ----------

export interface IncidentRecord {
  incident_id: string;
  created_at: string;
  /** Optional anchor covering this incident; set when an anchor is published. */
  latest_anchor_id: string | null;
}

const incidents = new Map<string, IncidentRecord>();

/** Create (or fetch) an incident grouping. Idempotent. */
export function createIncident(incident_id: string): IncidentRecord {
  const existing = incidents.get(incident_id);
  if (existing) return existing;
  const record: IncidentRecord = {
    incident_id,
    created_at: new Date().toISOString(),
    latest_anchor_id: null,
  };
  incidents.set(incident_id, record);
  return record;
}

/** Test/reset helper. */
export function clearIncidents(): void {
  incidents.clear();
}

/** All incident groupings, oldest first. */
export function listIncidents(): IncidentRecord[] {
  return [...incidents.values()];
}

// ---------- chain verification ----------

export interface ChainFailure {
  seq: number;
  event_id: string;
  reason: string;
}

export interface ChainVerification {
  valid: boolean;
  checked_events: number;
  failures: ChainFailure[];
}

/**
 * Recompute every event_hash from scratch and check the prev_hash links.
 * Works on any event array (a bundle, a tampered copy, the live chain).
 */
export function verifyEventChain(chain: BlackBoxEvent[]): ChainVerification {
  const failures: ChainFailure[] = [];
  const sorted = [...chain].sort((a, b) => a.seq - b.seq);
  for (let i = 0; i < sorted.length; i++) {
    const event = sorted[i]!;
    const { event_hash: _ignored, ...rest } = event;
    void _ignored;
    const recomputed = computeEventHash(rest as HashableEvent);
    if (recomputed !== event.event_hash) {
      failures.push({
        seq: event.seq,
        event_id: event.event_id,
        reason: `event_hash mismatch: stored ${event.event_hash.slice(0, 12)}... != recomputed ${recomputed.slice(0, 12)}...`,
      });
    }
    if (i === 0) {
      // First event in the bundle: if it is the chain genesis its prev_hash
      // must be GENESIS; otherwise it must link to the real previous event.
      if (event.seq === 0) {
        if (event.prev_hash !== GENESIS_PREV_HASH) {
          failures.push({
            seq: event.seq,
            event_id: event.event_id,
            reason: `genesis prev_hash must be "${GENESIS_PREV_HASH}"`,
          });
        }
      } else {
        const prev = events[event.seq - 1];
        if (!prev) {
          failures.push({
            seq: event.seq,
            event_id: event.event_id,
            reason: `cannot resolve previous event at seq ${event.seq - 1}`,
          });
        } else if (event.prev_hash !== prev.event_hash) {
          failures.push({
            seq: event.seq,
            event_id: event.event_id,
            reason: `prev_hash does not match hash of event at seq ${event.seq - 1}`,
          });
        }
      }
    } else {
      const prev = sorted[i - 1]!;
      if (event.prev_hash !== prev.event_hash) {
        failures.push({
          seq: event.seq,
          event_id: event.event_id,
          reason: `prev_hash does not match hash of previous bundle event (seq ${prev.seq})`,
        });
      }
    }
  }
  return {
    valid: failures.length === 0,
    checked_events: sorted.length,
    failures,
  };
}
