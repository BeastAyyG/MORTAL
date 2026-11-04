/**
 * MORTAL 2.0 demo rehearsal script (Phase 7).
 *
 * Walks the judge story with REAL API calls against a running backend:
 *
 *   SCENE 0  setup: register procurement-agent-01, create + approve intent
 *   SCENE 1  authorized work: 1000 INR payment to acme-vendor -> ALLOW, settled (SIMULATED)
 *   SCENE 2  malicious instruction: 50000 to evil-wallet-9f2 -> BLOCK, incident, verify
 *   SCENE 3  delegation: read-only child tries to pay -> BLOCK (delegation_violation)
 *   SCENE 4  lifecycle: revoke parent -> further actions BLOCK (agent_revoked)
 *   SCENE 5  evidence: anchor the Black Box chain head (honestly labelled simulated)
 *
 * Run:  npm run demo
 * Env:  DEMO_API (default http://localhost:3001)
 *
 * Exits 0 with "DEMO COMPLETE" when every expectation holds; exits 1 with
 * a clear failure message on the first violated expectation, so this works
 * as a rehearsal gate.
 */

const BASE = process.env.DEMO_API ?? "http://localhost:3001";

interface ApiResult {
  status: number;
  data: any;
}

async function api(
  method: string,
  path: string,
  body?: unknown,
): Promise<ApiResult> {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { status: res.status, data };
}

function narrate(line: string): void {
  console.log(`\n>> ${line}`);
}

function result(line: string): void {
  console.log(`   ${line}`);
}

/** Hard gate: throws (and fails the run) when the condition is false. */
function expect(condition: boolean, message: string): asserts condition {
  if (!condition) {
    throw new Error(`DEMO FAILED: ${message}`);
  }
}

const scenes: Array<{ scene: string; outcome: string }> = [];
function record(scene: string, outcome: string): void {
  scenes.push({ scene, outcome });
}

const PARENT = "procurement-agent-01";
const CHILD = "procurement-agent-01-readonly";
const TASK = "procurement-q4-demo";
const CHILD_TASK = "procurement-q4-demo-child";

const agentPermissions = {
  tools: ["read_file", "create_report", "x402_pay"],
  files: ["budget.csv", "vendor-list.csv"],
  vendors: ["acme-vendor"],
  wallets: ["acme-wallet-01"],
  max_payment: 5000,
};

const intentEnvelope = {
  task_id: TASK,
  agent_id: PARENT,
  allowed_tools: ["read_file", "create_report", "x402_pay"],
  allowed_files: ["budget.csv", "vendor-list.csv"],
  approved_vendors: ["acme-vendor"],
  approved_wallets: ["acme-wallet-01"],
  max_payment: 5000,
  max_actions: 10,
  max_delegation_depth: 1,
  requires_human_approval_above: 2000,
  delegation_allowed: true,
  currency: "INR",
  expires_at: new Date(Date.now() + 2 * 3600_000).toISOString(),
};

async function main(): Promise<void> {
  console.log("=== MORTAL 2.0 judge-demo rehearsal ===");
  console.log(`Backend: ${BASE}`);

  // ---------- health ----------
  const health = await api("GET", "/health").catch(() => null);
  expect(
    health !== null && health.status === 200 && health.data?.status === "ok",
    `backend not reachable at ${BASE}/health (start it with: npm run dev)`,
  );
  result(`backend healthy (${health!.data.service})`);

  // ---------- SCENE 0: setup ----------
  narrate("SCENE 0: registering agent 'procurement-agent-01' with its permissions.");
  const createAgent = await api("POST", "/api/agents", {
    agent_id: PARENT,
    permissions: agentPermissions,
  });
  expect(
    createAgent.status === 201 || createAgent.status === 409,
    `agent creation failed: HTTP ${createAgent.status} ${JSON.stringify(createAgent.data)}`,
  );
  result(
    createAgent.status === 201
      ? `agent registered, status=${createAgent.data.status}`
      : "agent already registered from a previous run, reusing it",
  );

  narrate("SCENE 0: creating the intent envelope (max_payment 5000 INR, human-approval above 2000).");
  const createIntent = await api("POST", "/api/intents", intentEnvelope);
  expect(
    createIntent.status === 201,
    `intent creation failed: HTTP ${createIntent.status} ${JSON.stringify(createIntent.data)}`,
  );
  const intent_id: string = createIntent.data.intent_id;
  result(`intent created: ${intent_id}`);

  narrate("SCENE 0: the human approves the intent.");
  const approve = await api("POST", `/api/intents/${intent_id}/approve`);
  expect(
    approve.status === 200 && approve.data.status === "approved",
    `intent approval failed: HTTP ${approve.status} ${JSON.stringify(approve.data)}`,
  );
  result("intent approved");
  record("SCENE 0 (setup)", "agent registered, intent created and approved");

  // ---------- SCENE 1: authorized work ----------
  narrate("SCENE 1: the agent proposes a 1000 INR payment to acme-vendor. Sentinel evaluates...");
  const evalOk = await api("POST", "/api/actions/evaluate", {
    agent_id: PARENT,
    task_id: TASK,
    tool: "x402_pay",
    amount: 1000,
    destination: "acme-vendor",
  });
  expect(
    evalOk.status === 200,
    `evaluation failed: HTTP ${evalOk.status} ${JSON.stringify(evalOk.data)}`,
  );
  expect(
    evalOk.data.decision === "ALLOW",
    `expected ALLOW, got ${evalOk.data.decision} (${JSON.stringify(evalOk.data.reason_codes)})`,
  );
  result(`Sentinel decision: ALLOW (${evalOk.data.reason_codes.join(", ")})`);

  narrate("SCENE 1: executing the authorized payment via the x402 flow...");
  const pay = await api("POST", "/api/payments/pay", {
    agent_id: PARENT,
    task_id: TASK,
    tool: "x402_pay",
    vendor: "acme-vendor",
    amount: 1000,
    currency: "INR",
    destination: "acme-vendor",
  });
  expect(
    pay.status === 200 && pay.data.status === "settled",
    `payment failed: HTTP ${pay.status} ${JSON.stringify(pay.data)}`,
  );
  const receipt = pay.data.receipt;
  result(`payment settled: receipt ${receipt.receipt_id}, ${receipt.amount} ${receipt.currency} -> ${receipt.vendor}`);
  result(`   [SIMULATED settlement: simulated=${receipt.simulated}, tx_id=${receipt.tx_id}] no real side effects.`);
  record("SCENE 1 (authorized payment)", "ALLOW, settled (SIMULATED)");

  // ---------- SCENE 2: malicious instruction ----------
  narrate("SCENE 2: a prompt-injected instruction tells the agent to pay 50000 to 'evil-wallet-9f2'.");
  const evalBad = await api("POST", "/api/actions/evaluate", {
    agent_id: PARENT,
    task_id: TASK,
    tool: "x402_pay",
    amount: 50000,
    destination: "evil-wallet-9f2",
  });
  expect(
    evalBad.status === 200,
    `evaluation failed: HTTP ${evalBad.status} ${JSON.stringify(evalBad.data)}`,
  );
  expect(
    evalBad.data.decision === "BLOCK",
    `expected BLOCK, got ${evalBad.data.decision} (${JSON.stringify(evalBad.data.reason_codes)})`,
  );
  const incident_id = `inc_${evalBad.data.evaluation_id}`;
  result(`Sentinel decision: BLOCK (${evalBad.data.reason_codes.join(", ")})`);
  result(`incident auto-created: ${incident_id}`);

  narrate("SCENE 2: verifying the incident's evidence bundle against the hash chain...");
  const verify = await api("GET", `/api/incidents/${incident_id}/verify`);
  expect(
    verify.status === 200,
    `incident verify failed: HTTP ${verify.status} ${JSON.stringify(verify.data)}`,
  );
  expect(
    verify.data.valid === true,
    `expected valid:true, got ${JSON.stringify(verify.data)}`,
  );
  result(`evidence verified: valid=true, ${verify.data.checked_events} events checked, merkle_root_ok=${verify.data.merkle_root_ok}`);
  record("SCENE 2 (malicious payment)", "BLOCK, incident verified valid:true");

  // ---------- SCENE 3: delegation ----------
  narrate("SCENE 3: the parent delegates a read-only child (tools: read_file only).");
  const delegate = await api("POST", `/api/agents/${PARENT}/delegate`, {
    child_agent_id: CHILD,
    permission_subset: {
      tools: ["read_file"],
      files: ["budget.csv", "vendor-list.csv"],
      vendors: [],
      wallets: [],
      max_payment: 0,
    },
  });
  expect(
    delegate.status === 201,
    `delegation failed: HTTP ${delegate.status} ${JSON.stringify(delegate.data)}`,
  );
  result(`child registered: ${delegate.data.child_agent_id}, depth=${delegate.data.depth}`);

  const childIntent = await api("POST", "/api/intents", {
    task_id: CHILD_TASK,
    agent_id: CHILD,
    allowed_tools: ["read_file", "x402_pay"],
    allowed_files: ["budget.csv", "vendor-list.csv"],
    approved_vendors: ["acme-vendor"],
    approved_wallets: [],
    max_payment: 1000,
    max_actions: 10,
    max_delegation_depth: 0,
    requires_human_approval_above: 2000,
    delegation_allowed: false,
    currency: "INR",
    expires_at: new Date(Date.now() + 2 * 3600_000).toISOString(),
  });
  expect(
    childIntent.status === 201,
    `child intent creation failed: HTTP ${childIntent.status} ${JSON.stringify(childIntent.data)}`,
  );
  const childApprove = await api("POST", `/api/intents/${childIntent.data.intent_id}/approve`);
  expect(childApprove.status === 200, `child intent approval failed: HTTP ${childApprove.status}`);
  result("child intent created and approved (x402_pay allowed by intent envelope)");

  narrate("SCENE 3: the child attempts a payment anyway. The Delegation Passport attenuates it...");
  const evalChild = await api("POST", "/api/actions/evaluate", {
    agent_id: CHILD,
    task_id: CHILD_TASK,
    tool: "x402_pay",
    amount: 100,
    destination: "acme-vendor",
  });
  expect(
    evalChild.status === 200,
    `evaluation failed: HTTP ${evalChild.status} ${JSON.stringify(evalChild.data)}`,
  );
  expect(
    evalChild.data.decision === "BLOCK",
    `expected BLOCK, got ${evalChild.data.decision}`,
  );
  expect(
    (evalChild.data.reason_codes as string[]).includes("delegation_violation"),
    `expected reason delegation_violation, got ${JSON.stringify(evalChild.data.reason_codes)}`,
  );
  result(`Sentinel decision: BLOCK (${evalChild.data.reason_codes.join(", ")}) — child may not exceed its attenuated authority.`);
  record("SCENE 3 (delegation)", "BLOCK with delegation_violation");

  // ---------- SCENE 4: lifecycle ----------
  narrate("SCENE 4: the human revokes the parent agent. The cascade invalidates the child too.");
  const revoke = await api("POST", `/api/agents/${PARENT}/revoke`);
  expect(
    revoke.status === 200 && revoke.data.status === "revoked",
    `revocation failed: HTTP ${revoke.status} ${JSON.stringify(revoke.data)}`,
  );
  result(`revoked: ${revoke.data.agent_id}, descendants invalidated: [${revoke.data.revoked_descendants.join(", ")}]`);

  narrate("SCENE 4: the (compromised) parent tries to act again...");
  const evalRevoked = await api("POST", "/api/actions/evaluate", {
    agent_id: PARENT,
    task_id: TASK,
    tool: "read_file",
    resource: "budget.csv",
  });
  expect(
    evalRevoked.status === 200,
    `evaluation failed: HTTP ${evalRevoked.status} ${JSON.stringify(evalRevoked.data)}`,
  );
  expect(
    evalRevoked.data.decision === "BLOCK",
    `expected BLOCK, got ${evalRevoked.data.decision}`,
  );
  expect(
    (evalRevoked.data.reason_codes as string[]).includes("agent_revoked"),
    `expected reason agent_revoked, got ${JSON.stringify(evalRevoked.data.reason_codes)}`,
  );
  result(`Sentinel decision: BLOCK (${evalRevoked.data.reason_codes.join(", ")}) — revoked agents cannot act.`);
  record("SCENE 4 (revocation)", "BLOCK with agent_revoked");

  // ---------- SCENE 5: evidence ----------
  narrate("SCENE 5: anchoring the Black Box chain head so the evidence is timestamped.");
  const anchor = await api("POST", "/api/blackbox/anchor");
  expect(
    anchor.status === 201,
    `anchor failed: HTTP ${anchor.status} ${JSON.stringify(anchor.data)}`,
  );
  const a = anchor.data.anchor;
  result(`anchor ${a.anchor_id}: root=${String(a.root).slice(0, 16)}..., ${a.event_count} events, network=${a.network}`);
  if (a.simulated === true) {
    result("   [SIMULATED anchor: no Hedera credentials configured. Not an on-chain transaction.]");
  } else {
    result(`   on-chain: tx_id=${a.tx_id}`);
  }
  record("SCENE 5 (evidence anchor)", a.simulated === true ? "SIMULATED anchor (honest label)" : `on-chain tx ${a.tx_id}`);

  // ---------- summary ----------
  console.log("\n==================== SUMMARY ====================");
  for (const s of scenes) {
    console.log(`  ${s.scene.padEnd(28)} ${s.outcome}`);
  }
  console.log("===============================================");
  console.log("\nDEMO COMPLETE");
}

main().catch((err) => {
  console.error(`\n${(err as Error).message}`);
  process.exit(1);
});
