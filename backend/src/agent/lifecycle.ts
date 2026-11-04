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
  permissions: AgentPermissions;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface CreateAgentParams {
  agent_id: string;
  parent_agent_id?: string;
  parent_task_id?: string;
  permissions: AgentPermissions;
  expires_at: string;
}

const agents = new Map<string, AgentRecord>();

/** Register a new agent. Status starts "active". Throws on duplicate id. */
export function createAgent(params: CreateAgentParams): AgentRecord {
  if (agents.has(params.agent_id)) {
    throw new Error(`agent already registered: ${params.agent_id}`);
  }
  const record: AgentRecord = {
    agent_id: params.agent_id,
    status: "active",
    parent_agent_id: params.parent_agent_id ?? null,
    parent_task_id: params.parent_task_id ?? null,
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

/**
 * Revoke an agent: status -> "revoked", records revoked_at.
 * (Parent revocation invalidating descendants lands in Phase 3.)
 */
export function revokeAgent(agent_id: string): AgentRecord {
  const agent = agents.get(agent_id);
  if (!agent) {
    throw new Error(`unknown agent: ${agent_id}`);
  }
  agent.status = "revoked";
  agent.revoked_at = new Date().toISOString();
  return agent;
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
