/**
 * Agent lifecycle registry (Phase 2).
 *
 * In-memory store: agent_id -> AgentRecord. Tracks registration, expiry,
 * revocation and the Delegation Passport parent link. A persistent registry
 * replaces this in a later phase; all state is lost on restart.
 */

import type { AgentLifecycleStatus } from "../sentinel/types.js";

/** Authority granted to an agent at registration / delegation time. */
export interface AgentPermissions {
  /** Tool names this agent may request. */
  tools: string[];
  /** File/resource paths this agent may touch. */
  files: string[];
  /** Vendors this agent may pay. */
  vendors: string[];
  /** Wallet addresses this agent may send to. */
  wallets: string[];
  /** Max payment amount per action. */
  max_payment: number;
}

export interface AgentRecord {
  agent_id: string;
  status: AgentLifecycleStatus;
  parent_agent_id: string | null;
  parent_task_id: string | null;
  /** Delegation depth: 0 for root agents, parent.depth + 1 for children. */
  depth: number;
  permissions: AgentPermissions;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface CreateAgentParams {
  agent_id: string;
  parent_agent_id?: string;
  parent_task_id?: string;
  /** Explicit depth; defaults to parent.depth + 1 (or 0 when no parent). */
  depth?: number;
  permissions: AgentPermissions;
  expires_at: string;
}

const agents = new Map<string, AgentRecord>();

/** Register a new agent. Status starts "active". Throws on duplicate id. */
export function createAgent(params: CreateAgentParams): AgentRecord {
  if (agents.has(params.agent_id)) {
    throw new Error(`agent already registered: ${params.agent_id}`);
  }
  const parent =
    params.parent_agent_id !== undefined
      ? agents.get(params.parent_agent_id)
      : undefined;
  const record: AgentRecord = {
    agent_id: params.agent_id,
    status: "active",
    parent_agent_id: params.parent_agent_id ?? null,
    parent_task_id: params.parent_task_id ?? null,
    depth: params.depth ?? (parent ? parent.depth + 1 : 0),
    permissions: {
      tools: [...params.permissions.tools],
      files: [...params.permissions.files],
      vendors: [...params.permissions.vendors],
      wallets: [...params.permissions.wallets],
      max_payment: params.permissions.max_payment,
    },
    created_at: new Date().toISOString(),
    expires_at: params.expires_at,
    revoked_at: null,
  };
  agents.set(params.agent_id, record);
  return record;
}

/** Fetch an agent by id, or undefined when unknown. */
export function getAgent(agent_id: string): AgentRecord | undefined {
  return agents.get(agent_id);
}

/** All registered agents, in registration (insertion) order. */
export function listAgents(): AgentRecord[] {
  return [...agents.values()];
}

/**
 * Revoke an agent AND every descendant (children, grandchildren, ...) in one
 * cascade. Descendants are found by walking each record's parent chain up to
 * the revoked agent; cycles are guarded by a visited set.
 *
 * Returns the revoked agent ids, target first, then descendants in registry
 * (insertion) order. Re-revoking an already revoked agent keeps its original
 * revoked_at.
 */
export function revokeAgent(agent_id: string): string[] {
  const agent = agents.get(agent_id);
  if (!agent) {
    throw new Error(`unknown agent: ${agent_id}`);
  }

  const isDescendantOf = (id: string): boolean => {
    let current = agents.get(id);
    const seen = new Set<string>([id]);
    while (current && current.parent_agent_id !== null) {
      const parentId = current.parent_agent_id;
      if (parentId === agent_id) return true;
      if (seen.has(parentId)) break; // cycle guard
      seen.add(parentId);
      current = agents.get(parentId);
    }
    return false;
  };

  const now = new Date().toISOString();
  const revoked: string[] = [];
  const revokeOne = (record: AgentRecord): void => {
    record.status = "revoked";
    if (record.revoked_at === null) record.revoked_at = now;
    revoked.push(record.agent_id);
  };

  revokeOne(agent);
  for (const record of agents.values()) {
    if (record.agent_id !== agent_id && isDescendantOf(record.agent_id)) {
      revokeOne(record);
    }
  }
  return revoked;
}

/**
 * Usable = registered, status "active", not expired, not revoked.
 * Unknown agents are not usable.
 */
export function isAgentUsable(agent_id: string): boolean {
  const agent = agents.get(agent_id);
  if (!agent) return false;
  if (agent.status !== "active") return false;
  if (agent.revoked_at !== null) return false;
  return new Date(agent.expires_at).getTime() > Date.now();
}

/** Test/demo helper: drops the whole registry. */
export function clearAgents(): void {
  agents.clear();
}
