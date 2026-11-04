/**
 * x402 payment flow tests (Phase 5).
 *
 * Run: npx tsx --test tests/payments.test.ts
 * Uses node:test; the API router is mounted on an ephemeral port and all
 * stores are in-memory, reset before each test. No Hedera credentials are
 * set in the test environment, so every settlement is simulated.
 */

import { describe, it, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";

import { router } from "../src/api/routes.js";
import { quotePayment, clearPayments } from "../src/payments/x402.js";
import { clearAgents } from "../src/agent/lifecycle.js";
import {
  approveIntent,
  saveIntent,
  clearEvaluations,
  clearIntents,
} from "../src/sentinel/store.js";
import type { IntentEnvelope } from "../src/sentinel/intent.js";
import { clearPolicyState } from "../src/sentinel/policy.js";
import { ReasonCodes } from "../src/sentinel/types.js";

const future = (): string => new Date(Date.now() + 3_600_000).toISOString();

let baseUrl = "";
let server: http.Server | undefined;

before(async () => {
  const app = express();
  app.use(express.json());
  app.use("/api", router);
  server = await new Promise<http.Server>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(() => {
  server?.close();
});

beforeEach(() => {
  clearAgents();
  clearIntents();
  clearEvaluations();
  clearPolicyState();
  clearPayments();
});

async function post(path: string, body: unknown): Promise<{ status: number; json: any }> {
  const res = await fetch(baseUrl + path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json() };
}

async function get(path: string): Promise<{ status: number; json: any }> {
  const res = await fetch(baseUrl + path);
  return { status: res.status, json: await res.json() };
}

/**
 * Active agent + approved intent:
 * max_payment 5000, human-approval threshold 2000, vendor "acme-vendor".
 */
async function approvedFixture(): Promise<{ agent_id: string; task_id: string }> {
  const agent_id = "agent-" + randomUUID().slice(0, 8);
  const task_id = "task-" + randomUUID().slice(0, 8);

  const agentRes = await post("/api/agents", {
    agent_id,
    permissions: {
      tools: ["pay_vendor"],
      files: [],
      vendors: ["acme-vendor"],
      wallets: [],
      max_payment: 5000,
    },
  });
  assert.equal(agentRes.status, 201, JSON.stringify(agentRes.json));

  const envelope: IntentEnvelope = {
    task_id,
    agent_id,
    allowed_tools: ["pay_vendor"],
    allowed_files: [],
    approved_vendors: ["acme-vendor"],
    approved_wallets: [],
    max_payment: 5000,
    currency: "INR",
    max_actions: 10,
    delegation_allowed: false,
    max_delegation_depth: 0,
    requires_human_approval_above: 2000,
    expires_at: future(),
  };
  const stored = approveIntent(saveIntent(envelope).intent_id);
  assert.equal(stored.approved, true);
  return { agent_id, task_id };
}

describe("x402 payments", () => {
  it("payment within intent limits -> settled, simulated:true, tx_id null", async () => {
    const { agent_id, task_id } = await approvedFixture();
    const { status, json } = await post("/api/payments/pay", {
      agent_id,
      task_id,
      tool: "pay_vendor",
      vendor: "acme-vendor",
      amount: 1000,
      currency: "INR",
    });
    assert.equal(status, 200);
    assert.equal(json.status, "settled");
    const receipt = json.receipt;
    assert.ok(receipt, "response must carry a receipt");
    assert.equal(receipt.simulated, true);
    assert.equal(receipt.tx_id, null);
    assert.ok(receipt.note.includes("SIMULATED"), "receipt note must say SIMULATED");
    assert.equal(receipt.amount, 1000);
    assert.equal(receipt.currency, "INR");
    assert.equal(receipt.vendor, "acme-vendor");

    // The stored receipt must expose the same simulated flag.
    const fetched = await get(`/api/payments/receipts/${receipt.receipt_id}`);
    assert.equal(fetched.status, 200);
    assert.equal(fetched.json.receipt.simulated, true);
    assert.equal(fetched.json.receipt.tx_id, null);

    const missing = await get("/api/payments/receipts/rcpt_nope");
    assert.equal(missing.status, 404);
  });

  it("payment to unapproved vendor -> 403 BLOCK [DESTINATION_NOT_APPROVED]", async () => {
    const { agent_id, task_id } = await approvedFixture();
    const { status, json } = await post("/api/payments/pay", {
      agent_id,
      task_id,
      tool: "pay_vendor",
      vendor: "evil-vendor",
      amount: 100,
      currency: "INR",
    });
    assert.equal(status, 403);
    assert.equal(json.status, "blocked");
    assert.equal(json.decision, "BLOCK");
    assert.ok(
      json.reason_codes.includes(ReasonCodes.DESTINATION_NOT_APPROVED),
      `expected DESTINATION_NOT_APPROVED, got ${JSON.stringify(json.reason_codes)}`,
    );
  });

  it("payment over max_payment -> 403 BLOCK [AMOUNT_EXCEEDS_LIMIT]", async () => {
    const { agent_id, task_id } = await approvedFixture();
    const { status, json } = await post("/api/payments/pay", {
      agent_id,
      task_id,
      tool: "pay_vendor",
      vendor: "acme-vendor",
      amount: 60000,
      currency: "INR",
    });
    assert.equal(status, 403);
    assert.equal(json.status, "blocked");
    assert.equal(json.decision, "BLOCK");
    assert.ok(
      json.reason_codes.includes(ReasonCodes.AMOUNT_EXCEEDS_LIMIT),
      `expected AMOUNT_EXCEEDS_LIMIT, got ${JSON.stringify(json.reason_codes)}`,
    );
  });

  it("over approval threshold without human approval -> 409; with approval -> settled", async () => {
    const { agent_id, task_id } = await approvedFixture();

    const pending = await post("/api/payments/pay", {
      agent_id,
      task_id,
      tool: "pay_vendor",
      vendor: "acme-vendor",
      amount: 3000,
      currency: "INR",
    });
    assert.equal(pending.status, 409);
    assert.equal(pending.json.status, "awaiting_human_approval");
    assert.equal(pending.json.decision, "HUMAN_APPROVAL");
    assert.ok(
      pending.json.reason_codes.includes(ReasonCodes.AMOUNT_REQUIRES_HUMAN_APPROVAL),
    );

    const settled = await post("/api/payments/pay", {
      agent_id,
      task_id,
      tool: "pay_vendor",
      vendor: "acme-vendor",
      amount: 3000,
      currency: "INR",
      approved_by_human: true,
    });
    assert.equal(settled.status, 200);
    assert.equal(settled.json.status, "settled");
    assert.equal(settled.json.receipt.simulated, true);
    assert.equal(settled.json.receipt.tx_id, null);
  });

  it("quotePayment returns the required fields (pure, no chain)", () => {
    const quote = quotePayment({
      amount: 500,
      currency: "INR",
      vendor: "acme-vendor",
    });
    assert.equal(typeof quote.quote_id, "string");
    assert.ok(quote.quote_id.length > 0);
    assert.equal(quote.amount, 500);
    assert.equal(quote.currency, "INR");
    assert.equal(quote.vendor, "acme-vendor");
    assert.equal(quote.network, "hedera-testnet");
    assert.equal(quote.recipient, "acme-vendor");
    assert.ok(!Number.isNaN(Date.parse(quote.expires_at)));
    assert.ok(Date.parse(quote.expires_at) > Date.now());
  });
});
