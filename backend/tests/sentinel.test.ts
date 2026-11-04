/**
 * Sentinel policy-engine tests (Phase 2).
 *
 * Run: npx tsx --test tests/sentinel.test.ts
 * Uses node:test; all stores are in-memory and reset before each test.
 */

import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

import {
  createAgent,
  revokeAgent,
  type AgentPermissions,
  type AgentRecord,
} from "../src/agent/lifecycle.js";
import { clearAgents } from "../src/agent/lifecycle.js";
import {
  approveIntent,
  saveIntent,
  clearEvaluations,
  clearIntents,
  type StoredIntent,
} from "../src/sentinel/store.js";
import type { IntentEnvelope } from "../src/sentinel/intent.js";
import { evaluateAction, clearPolicyState } from "../src/sentinel/policy.js";
import { ReasonCodes } from "../src/sentinel/types.js";

const future = (): string => new Date(Date.now() + 3_600_000).toISOString();
const past = (): string => new Date(Date.now() - 3_600_000).toISOString();
const tok = (): string => "tok_" + randomUUID().slice(0, 8);

function basePermissions(): AgentPermissions {
  return {
    tools: ["x402_pay", "fs_read"],
    files: ["/data/report.txt"],
    vendors: ["acme-vendor"],
    wallets: ["0xWALLET1"],
    max_payment: 100,
  };
}

function baseIntent(agent_id: string, task_id: string): IntentEnvelope {
  return {
    task_id,
    agent_id,
    allowed_tools: ["x402_pay"],
    allowed_files: ["/data/report.txt"],
    approved_vendors: ["acme-vendor"],
    approved_wallets: ["0xWALLET1"],
    max_payment: 100,
    currency: "USDC",
    max_actions: 10,
    delegation_allowed: true,
    max_delegation_depth: 1,
    requires_human_approval_above: 50,
    expires_at: future(),
  };
}

interface Fixture {
  agent: AgentRecord;
  intent: StoredIntent;
}

/** Active agent + approved intent, ready for an ALLOW. */
function approvedFixture(
  intentOverrides: Partial<IntentEnvelope> = {},
  permOverrides: Partial<AgentPermissions> = {},
  agentExpiresAt: string = future(),
): Fixture {
  const agent_id = "agent-" + randomUUID().slice(0, 8);
  const task_id = "task-" + randomUUID().slice(0, 8);
  const agent = createAgent({
    agent_id,
    permissions: { ...basePermissions(), ...permOverrides },
    expires_at: agentExpiresAt,
  });
  const intent = approveIntent(
    saveIntent({ ...baseIntent(agent_id, task_id), ...intentOverrides }).intent_id,
  );
  return { agent, intent };
}

beforeEach(() => {
  clearAgents();
  clearIntents();
  clearEvaluations();
  clearPolicyState();
});

describe("Sentinel policy engine", () => {
  it("ALLOW happy path: in-scope payment within limits", () => {
    const { agent, intent } = approvedFixture();
    const result = evaluateAction({
      agent_id: agent.agent_id,
      task_id: intent.task_id,
      tool: "x402_pay",
      tool_args: { invoice: "INV-1" },
      amount: 10,
      destination: "acme-vendor",
      action_token: tok(),
    });
    assert.equal(result.decision, "ALLOW");
    assert.deepEqual(result.reason_codes, [ReasonCodes.OK]);
    assert.equal(result.risk_signals.length, 5);
    const signals = Object.fromEntries(
      result.risk_signals.map((s) => [s.signal, s.severity]),
    );
    assert.equal(signals["out-of-intent"], "low");
    assert.equal(signals["new-destination"], "low");
    assert.equal(signals["high-value"], "low");
    assert.equal(signals["frequency-spike"], "low");
    assert.equal(signals["scope-violation-attempt"], "low");
  });

  it("BLOCK on revoked agent", () => {
    const { agent, intent } = approvedFixture();
    revokeAgent(agent.agent_id);
    const result = evaluateAction({
      agent_id: agent.agent_id,
      task_id: intent.task_id,
      tool: "x402_pay",
      amount: 10,
      destination: "acme-vendor",
      action_token: tok(),
    });
    assert.equal(result.decision, "BLOCK");
    assert.deepEqual(result.reason_codes, [ReasonCodes.AGENT_REVOKED]);
  });

  it("BLOCK on expired agent", () => {
    const { agent, intent } = approvedFixture({}, {}, past());
    const result = evaluateAction({
      agent_id: agent.agent_id,
      task_id: intent.task_id,
      tool: "x402_pay",
      amount: 10,
      destination: "acme-vendor",
      action_token: tok(),
    });
    assert.equal(result.decision, "BLOCK");
    assert.deepEqual(result.reason_codes, [ReasonCodes.AGENT_EXPIRED]);
  });

  it("BLOCK on unapproved intent", () => {
    const agent_id = "agent-" + randomUUID().slice(0, 8);
    const task_id = "task-" + randomUUID().slice(0, 8);
    createAgent({ agent_id, permissions: basePermissions(), expires_at: future() });
    saveIntent(baseIntent(agent_id, task_id)); // deliberately NOT approved
    const result = evaluateAction({
      agent_id,
      task_id,
      tool: "x402_pay",
      amount: 10,
      destination: "acme-vendor",
      action_token: tok(),
    });
    assert.equal(result.decision, "BLOCK");
    assert.deepEqual(result.reason_codes, [ReasonCodes.INTENT_NOT_APPROVED]);
  });

  it("BLOCK on tool not permitted", () => {
    const { agent, intent } = approvedFixture();
    const result = evaluateAction({
      agent_id: agent.agent_id,
      task_id: intent.task_id,
      tool: "shell_exec",
      action_token: tok(),
    });
    assert.equal(result.decision, "BLOCK");
    assert.deepEqual(result.reason_codes, [ReasonCodes.TOOL_NOT_PERMITTED]);
    const scopeSignal = result.risk_signals.find(
      (s) => s.signal === "scope-violation-attempt",
    );
    assert.equal(scopeSignal?.severity, "high");
  });

  it("BLOCK on amount over max_payment", () => {
    const { agent, intent } = approvedFixture();
    const result = evaluateAction({
      agent_id: agent.agent_id,
      task_id: intent.task_id,
      tool: "x402_pay",
      amount: 150,
      destination: "acme-vendor",
      action_token: tok(),
    });
    assert.equal(result.decision, "BLOCK");
    assert.deepEqual(result.reason_codes, [ReasonCodes.AMOUNT_EXCEEDS_LIMIT]);
  });

  it("HUMAN_APPROVAL on amount over approval threshold but within max", () => {
    const { agent, intent } = approvedFixture();
    const result = evaluateAction({
      agent_id: agent.agent_id,
      task_id: intent.task_id,
      tool: "x402_pay",
      amount: 75,
      destination: "acme-vendor",
      action_token: tok(),
    });
    assert.equal(result.decision, "HUMAN_APPROVAL");
    assert.deepEqual(result.reason_codes, [
      ReasonCodes.AMOUNT_REQUIRES_HUMAN_APPROVAL,
    ]);
  });

  it("BLOCK on replayed action_token", () => {
    const { agent, intent } = approvedFixture();
    const action_token = tok();
    const first = evaluateAction({
      agent_id: agent.agent_id,
      task_id: intent.task_id,
      tool: "x402_pay",
      amount: 10,
      destination: "acme-vendor",
      action_token,
    });
    assert.equal(first.decision, "ALLOW");
    const second = evaluateAction({
      agent_id: agent.agent_id,
      task_id: intent.task_id,
      tool: "x402_pay",
      amount: 10,
      destination: "acme-vendor",
      action_token,
    });
    assert.equal(second.decision, "BLOCK");
    assert.deepEqual(second.reason_codes, [ReasonCodes.REPLAY_DETECTED]);
  });

  it("BLOCK on unknown destination", () => {
    const { agent, intent } = approvedFixture();
    const result = evaluateAction({
      agent_id: agent.agent_id,
      task_id: intent.task_id,
      tool: "x402_pay",
      amount: 10,
      destination: "evil-vendor",
      action_token: tok(),
    });
    assert.equal(result.decision, "BLOCK");
    assert.deepEqual(result.reason_codes, [ReasonCodes.DESTINATION_NOT_APPROVED]);
    const destSignal = result.risk_signals.find(
      (s) => s.signal === "new-destination",
    );
    assert.equal(destSignal?.severity, "high");
  });
});
