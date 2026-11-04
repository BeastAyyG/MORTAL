/**
 * Delegation attenuation + revocation cascade tests (Phase 4).
 *
 * Run: npx tsx --test tests/delegation.test.ts
 * Uses node:test; the Express router is mounted on an ephemeral port and
 * all stores are in-memory, reset before each test.
 */

import { describe, it, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import type { Server } from "node:http";
import express from "express";

import { router as apiRouter } from "../src/api/routes.js";
import {
  createAgent,
  clearAgents,
  getAgent,
  isAgentUsable,
  type AgentPermissions,
} from "../src/agent/lifecycle.js";
import {
  approveIntent,
  clearEvaluations,
  clearIntents,
  saveIntent,
} from "../src/sentinel/store.js";
import type { IntentEnvelope } from "../src/sentinel/intent.js";
import { clearPolicyState, evaluateAction } from "../src/sentinel/policy.js";
import { clearEvents, getEvents } from "../src/blackbox/recorder.js";
import { ReasonCodes } from "../src/sentinel/types.js";

const future = (): string => new Date(Date.now() + 3_600_000).toISOString();
const tok = (): string => "tok_" + randomUUID().slice(0, 8);

function parentPermissions(): AgentPermissions {
  return {
    tools: ["x402_pay", "fs_read"],
    files: ["/data/report.txt"],
    vendors: ["acme-vendor"],
    wallets: ["0xWALLET1"],
    max_payment: 100,
  };
}

function intentFor(
  agent_id: string,
  task_id: string,
  overrides: Partial<IntentEnvelope> = {},
): IntentEnvelope {
  return {
    task_id,
    agent_id,
    allowed_tools: ["x402_pay", "fs_read"],
    allowed_files: ["/data/report.txt"],
    approved_vendors: ["acme-vendor"],
    approved_wallets: ["0xWALLET1"],
    max_payment: 100,
    currency: "USDC",
    max_actions: 50,
    delegation_allowed: true,
    max_delegation_depth: 2,
    requires_human_approval_above: 90,
    expires_at: future(),
    ...overrides,
  };
}

let base = "";
let server: Server;

before(async () => {
  const app = express();
  app.use(express.json());
  app.use("/api", apiRouter);
  await new Promise<void>((resolve) => {
    server = app.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  base = `http://127.0.0.1:${port}`;
});

after(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(() => {
  clearAgents();
  clearIntents();
  clearEvaluations();
  clearPolicyState();
  clearEvents();
});

interface SetupParent {
  agent_id: string;
  task_id: string;
}

/** Active parent agent + approved intent governing it. */
function setupParent(maxDepth = 2): SetupParent {
  const agent_id = "parent-" + randomUUID().slice(0, 8);
  const task_id = "task-" + randomUUID().slice(0, 8);
  createAgent({ agent_id, permissions: parentPermissions(), expires_at: future() });
  approveIntent(
    saveIntent(intentFor(agent_id, task_id, { max_delegation_depth: maxDepth }))
      .intent_id,
  );
  return { agent_id, task_id };
}

async function postDelegate(
  parent_id: string,
  child_id: string,
  subset: AgentPermissions,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${base}/api/agents/${parent_id}/delegate`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ child_agent_id: child_id, permission_subset: subset }),
  });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

async function postRevoke(
  agent_id: string,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${base}/api/agents/${agent_id}/revoke`, { method: "POST" });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

function childId(): string {
  return "child-" + randomUUID().slice(0, 8);
}

describe("Delegation endpoint (Phase 4)", () => {
  it("(a) delegate with a valid subset succeeds", async () => {
    const { agent_id: parent_id } = setupParent();
    const cid = childId();
    const subset: AgentPermissions = {
      tools: ["x402_pay"],
      files: [],
      vendors: ["acme-vendor"],
      wallets: [],
      max_payment: 40,
    };
    const { status, body } = await postDelegate(parent_id, cid, subset);
    assert.equal(status, 201);
    assert.equal(body["child_agent_id"], cid);
    assert.equal(body["parent_agent_id"], parent_id);
    assert.equal(body["depth"], 1);

    const record = getAgent(cid);
    assert.ok(record);
    assert.equal(record.parent_agent_id, parent_id);
    assert.equal(record.depth, 1);
    assert.deepEqual(record.permissions, subset);

    const created = getEvents().find(
      (e) =>
        e.type === "delegation_created" &&
        e.payload["child_agent_id"] === cid,
    );
    assert.ok(created, "delegation_created Black Box event recorded");
  });

  it("(b) delegate requesting a tool the parent lacks is rejected", async () => {
    const { agent_id: parent_id } = setupParent();
    const subset: AgentPermissions = {
      ...parentPermissions(),
      tools: ["x402_pay", "shell_exec"], // shell_exec is not in the parent's tools
    };
    const { status, body } = await postDelegate(parent_id, childId(), subset);
    assert.equal(status, 400);
    assert.equal(body["error"], "permission_subset exceeds parent authority");
    assert.ok(
      ((body["details"] as string[]) ?? []).some((d) => d.includes("shell_exec")),
    );
  });

  it("(c) delegate with max_payment above the parent's is rejected", async () => {
    const { agent_id: parent_id } = setupParent();
    const subset: AgentPermissions = { ...parentPermissions(), max_payment: 150 };
    const { status, body } = await postDelegate(parent_id, childId(), subset);
    assert.equal(status, 400);
    assert.equal(body["error"], "permission_subset exceeds parent authority");
    assert.ok(
      ((body["details"] as string[]) ?? []).some((d) => d.includes("max_payment")),
    );
  });

  it("(d) child evaluating a parent-only payment capability is BLOCKED", async () => {
    const { agent_id: parent_id } = setupParent();
    const cid = childId();
    // Child is granted x402_pay but only up to 40; parent may spend 100.
    const { status } = await postDelegate(parent_id, cid, {
      tools: ["x402_pay"],
      files: [],
      vendors: ["acme-vendor"],
      wallets: [],
      max_payment: 40,
    });
    assert.equal(status, 201);

    // The child's own intent envelope would allow 75; the Delegation
    // Passport (attenuated agent permissions) must still block it.
    const childTask = "task-" + randomUUID().slice(0, 8);
    approveIntent(saveIntent(intentFor(cid, childTask)).intent_id);
    const result = evaluateAction({
      agent_id: cid,
      task_id: childTask,
      tool: "x402_pay",
      amount: 75, // within parent's 100, above child's 40
      destination: "acme-vendor",
      action_token: tok(),
    });
    assert.equal(result.decision, "BLOCK");
    assert.deepEqual(result.reason_codes, [ReasonCodes.DELEGATION_VIOLATION]);
  });

  it("(e) revoking a parent cascades to child and grandchild", async () => {
    const { agent_id: parent_id } = setupParent();
    const cid = childId();
    const gid = "grandchild-" + randomUUID().slice(0, 8);

    const d1 = await postDelegate(parent_id, cid, parentPermissions());
    assert.equal(d1.status, 201);

    // Intent governing the child so it may delegate the grandchild.
    const childTask = "task-" + randomUUID().slice(0, 8);
    approveIntent(saveIntent(intentFor(cid, childTask)).intent_id);
    const d2 = await postDelegate(cid, gid, parentPermissions());
    assert.equal(d2.status, 201);
    assert.equal(getAgent(gid)?.depth, 2);

    const { status, body } = await postRevoke(parent_id);
    assert.equal(status, 200);
    assert.equal(body["agent_id"], parent_id);
    assert.equal(body["status"], "revoked");
    const descendants = body["revoked_descendants"] as string[];
    assert.ok(descendants.includes(cid), "child revoked by cascade");
    assert.ok(descendants.includes(gid), "grandchild revoked by cascade");

    assert.equal(isAgentUsable(cid), false);
    assert.equal(isAgentUsable(gid), false);

    // Revoked descendants can no longer act: AGENT_REVOKED, not intent errors.
    for (const id of [cid, gid]) {
      const result = evaluateAction({
        agent_id: id,
        task_id: childTask,
        tool: "x402_pay",
        amount: 10,
        destination: "acme-vendor",
        action_token: tok(),
      });
      assert.equal(result.decision, "BLOCK");
      assert.deepEqual(result.reason_codes, [ReasonCodes.AGENT_REVOKED]);
    }

    // One agent_revoked event per revoked agent.
    const revokedEvents = getEvents().filter((e) => e.type === "agent_revoked");
    for (const id of [parent_id, cid, gid]) {
      assert.ok(
        revokedEvents.some((e) => e.payload["agent_id"] === id),
        `agent_revoked event recorded for ${id}`,
      );
    }
  });

  it("(f) delegation deeper than the intent's max_delegation_depth is rejected", async () => {
    const { agent_id: parent_id } = setupParent(1); // max depth 1
    const cid = childId();
    const d1 = await postDelegate(parent_id, cid, parentPermissions());
    assert.equal(d1.status, 201); // depth 1 is within the limit

    const childTask = "task-" + randomUUID().slice(0, 8);
    approveIntent(saveIntent(intentFor(cid, childTask, { max_delegation_depth: 1 })).intent_id);
    const { status, body } = await postDelegate(
      cid,
      "grandchild-" + randomUUID().slice(0, 8),
      parentPermissions(),
    );
    assert.equal(status, 400); // depth 2 exceeds the limit of 1
    assert.equal(body["error"], "max_delegation_depth exceeded");
  });

  it("delegate on an unknown parent is 404, on a revoked parent is 403", async () => {
    const { status: s404 } = await postDelegate(
      "nope-" + randomUUID().slice(0, 8),
      childId(),
      parentPermissions(),
    );
    assert.equal(s404, 404);

    const { agent_id: parent_id } = setupParent();
    const revoked = await postRevoke(parent_id);
    assert.equal(revoked.status, 200);
    const { status: s403, body } = await postDelegate(
      parent_id,
      childId(),
      parentPermissions(),
    );
    assert.equal(s403, 403);
    assert.ok(String(body["error"]).includes("not usable"));
  });
});
