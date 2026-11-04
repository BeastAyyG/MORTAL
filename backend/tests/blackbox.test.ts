/**
 * Phase 3 Black Box tests: hash chain integrity, Merkle roots, simulated
 * anchoring, and incident bundles. Run: npx tsx --test tests/blackbox.test.ts
 */

import { createHash } from "node:crypto";
import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  clearEvents,
  clearIncidents,
  createIncident,
  recordEvent,
  getEvents,
  getEventById,
  verifyEventChain,
  canonicalize,
} from "../src/blackbox/recorder.js";
import { merkleRoot } from "../src/blackbox/merkle.js";
import { anchorRoot, clearAnchors, getAnchorCovering } from "../src/blackbox/anchor.js";

beforeEach(() => {
  clearEvents();
  clearIncidents();
  clearAnchors();
  delete process.env.HEDERA_ACCOUNT_ID;
  delete process.env.HEDERA_PRIVATE_KEY;
});

describe("event recorder", () => {
  it("chains hashes: genesis uses GENESIS prev_hash, later events link", () => {
    const first = recordEvent({ type: "t1", payload: { a: 1 } });
    assert.equal(first.seq, 0);
    assert.equal(first.prev_hash, "GENESIS");

    const second = recordEvent({ type: "t2", agent_id: "a1", task_id: "task1", payload: {} });
    assert.equal(second.seq, 1);
    assert.equal(second.prev_hash, first.event_hash);
  });

  it("event_hash is SHA-256 of canonical JSON without event_hash", () => {
    const event = recordEvent({ type: "t", agent_id: "a", task_id: "t", payload: { b: 2, a: 1 } });
    const { event_hash, ...rest } = event;
    const recomputed = createHash("sha256").update(canonicalize(rest)).digest("hex");
    assert.equal(recomputed, event_hash);
  });

  it("canonical JSON is key-order independent", () => {
    assert.equal(
      canonicalize({ b: 2, a: { d: 4, c: 3 } }),
      canonicalize({ a: { c: 3, d: 4 }, b: 2 }),
    );
  });

  it("getEvents / getEventById round-trip", () => {
    const e = recordEvent({ type: "t", payload: {} });
    assert.equal(getEvents().length, 1);
    assert.equal(getEventById(e.event_id)?.event_hash, e.event_hash);
    assert.equal(getEventById("nope"), undefined);
  });
});

describe("chain verification", () => {
  it("valid chain verifies clean", () => {
    recordEvent({ type: "a", payload: {} });
    recordEvent({ type: "b", payload: {} });
    recordEvent({ type: "c", payload: {} });
    const result = verifyEventChain(getEvents());
    assert.equal(result.valid, true);
    assert.equal(result.checked_events, 3);
    assert.equal(result.failures.length, 0);
  });

  it("tampering with one event copy is detected", () => {
    recordEvent({ type: "a", payload: { v: 1 } });
    recordEvent({ type: "b", payload: { v: 2 } });
    const tampered = getEvents().map((e) => ({ ...e }));
    tampered[0]!.payload = { v: 999 }; // payload altered, hash stale
    const result = verifyEventChain(tampered);
    assert.equal(result.valid, false);
    assert.ok(result.failures.some((f) => f.seq === 0));
    // untouched original still verifies
    assert.equal(verifyEventChain(getEvents()).valid, true);
  });

  it("a forged hash on a middle event is detected", () => {
    recordEvent({ type: "a", payload: {} });
    recordEvent({ type: "b", payload: {} });
    const tampered = getEvents().map((e) => ({ ...e }));
    tampered[1]!.event_hash = tampered[1]!.event_hash.replace(/.$/, tampered[1]!.event_hash.endsWith("0") ? "1" : "0");
    const result = verifyEventChain(tampered);
    assert.equal(result.valid, false);
    assert.ok(result.failures.length >= 1);
  });

  it("broken prev_hash link is detected", () => {
    recordEvent({ type: "a", payload: {} });
    recordEvent({ type: "b", payload: {} });
    const tampered = getEvents().map((e) => ({ ...e }));
    tampered[1]!.prev_hash = "tampered";
    const result = verifyEventChain(tampered);
    assert.equal(result.valid, false);
    assert.ok(result.failures.some((f) => f.reason.includes("prev_hash")));
  });
});

describe("merkle root", () => {
  it("is deterministic for the same leaf order", () => {
    const leaves = ["aa", "bb", "cc"];
    assert.equal(merkleRoot(leaves), merkleRoot([...leaves]));
  });

  it("duplicates the last leaf when odd", () => {
    const odd = merkleRoot(["aa", "bb", "cc"]);
    const even = merkleRoot(["aa", "bb", "cc", "cc"]);
    assert.equal(odd, even);
  });

  it("empty array -> SHA-256 of empty string", () => {
    assert.equal(merkleRoot([]), createHash("sha256").update("").digest("hex"));
  });

  it("single leaf -> the leaf itself", () => {
    assert.equal(merkleRoot(["deadbeef"]), "deadbeef");
  });

  it("differs when leaf order changes", () => {
    assert.notEqual(merkleRoot(["aa", "bb"]), merkleRoot(["bb", "aa"]));
  });
});

describe("anchor service", () => {
  it("returns a clearly simulated anchor without credentials and never a fake tx_id", async () => {
    const anchor = await anchorRoot("abc123", 5);
    assert.equal(anchor.simulated, true);
    assert.equal(anchor.network, "simulated");
    assert.equal(anchor.tx_id, null);
    assert.ok(anchor.anchor_id.startsWith("sim_"));
    assert.equal(anchor.root, "abc123");
    assert.equal(anchor.event_count, 5);
    assert.ok((anchor.note ?? "").includes("SIMULATED"));
  });

  it("simulated anchor note says it is not an on-chain transaction", async () => {
    const anchor = await anchorRoot("abc123", 1);
    assert.ok(/not an on-chain/i.test(anchor.note ?? ""));
  });

  it("getAnchorCovering finds anchors covering the event count", async () => {
    assert.equal(getAnchorCovering(3), null);
    const anchor = await anchorRoot("root1", 5);
    assert.equal(getAnchorCovering(5)?.anchor_id, anchor.anchor_id);
    assert.equal(getAnchorCovering(6), null);
    await anchorRoot("root2", 10);
    assert.equal(getAnchorCovering(6)?.root, "root2");
    assert.equal(getAnchorCovering(5)?.root, "root2"); // latest covering
  });
});

describe("incident bundles", () => {
  it("a blocked evaluation's incident groups its event", () => {
    createIncident("inc_eval_1");
    recordEvent({
      type: "action_evaluated",
      agent_id: "a1",
      task_id: "task1",
      payload: {
        evaluation_id: "eval_1",
        decision: "BLOCK",
        reason_codes: ["tool_not_permitted"],
        incident_id: "inc_eval_1",
      },
    });
    recordEvent({ type: "action_executed", agent_id: "a1", task_id: "task1", payload: { evaluation_id: "eval_2", decision: "ALLOW" } });

    const bundleEvents = getEvents().filter(
      (e) => (e.payload["incident_id"] as string | undefined) === "inc_eval_1",
    );
    assert.equal(bundleEvents.length, 1);
    assert.equal(bundleEvents[0]!.type, "action_evaluated");
    assert.equal(bundleEvents[0]!.payload["decision"], "BLOCK");

    const root = merkleRoot(bundleEvents.map((e) => e.event_hash));
    assert.equal(verifyEventChain(bundleEvents).valid, true);
    assert.equal(root.length, 64);
  });
});
