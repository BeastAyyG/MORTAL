# MORTAL 2.0

**Accountability infrastructure for autonomous AI agents.** Built for ETHGlobal Mumbai 2026.

Knowing an agent's identity is not enough. MORTAL checks whether each sensitive action an agent proposes is authorized, explainable, and backed by verifiable evidence, before it executes.

## How it works

1. A user approves a task with constraints: the **intent envelope** (allowed tools, files, vendors, payment limits, delegation depth, expiry). The envelope is canonicalized and hashed.
2. Every sensitive action the agent proposes goes through the **Sentinel gateway** BEFORE execution. Sentinel applies deterministic policy and returns **ALLOW**, **BLOCK**, or **HUMAN_APPROVAL**. No LLM sits in the decision path.
3. The **Black Box** records each decision in an append-only, SHA-256 hash-chained event log. Merkle roots can be anchored to Hedera.
4. The **Delegation Passport** guarantees a child agent never holds more authority than its parent. Revoking a parent cascades to all descendants.

## The demo story

One agent. One malicious instruction. One prevented loss.

1. A procurement agent with a 5,000 INR limit completes an authorized 1,000 INR vendor payment. Sentinel allows it; the payment settles; Black Box logs the evidence.
2. A malicious instruction tells the agent to send 50,000 INR to a new wallet. Sentinel blocks it before execution. An incident bundle is created; its evidence hash verifies.
3. A read-only child agent attempts a payment. Blocked: delegation violation.
4. The parent agent is revoked. Its next action is blocked; the revocation cascades to the child.

Run it yourself against a live backend:

```bash
cd backend
npm run demo
```

The script narrates each scene and exits non-zero if any expectation fails.

## Layout

- `backend/` — Node.js + TypeScript + Express API
  - `src/sentinel/` — intent envelope schema, deterministic policy engine, replay cache
  - `src/blackbox/` — event recorder, hash chain, Merkle tree, Hedera anchor service
  - `src/agent/` — agent registry, lifecycle, revocation cascade
  - `src/payments/` — x402-style payment flow (Hedera path env-gated)
  - `src/api/` — REST routes
  - `scripts/demo.ts` — judge-demo rehearsal
- `frontend/` — React + Vite dashboard: live action feed, incident timeline with evidence verification, agent lifecycle card, trust dimensions, payments panel

## Running it

Backend (listens on :3001):

```bash
cd backend
npm install
npm run dev
```

Frontend (Vite dev server):

```bash
cd frontend
npm install
npm run dev
```

Point the frontend at a non-default backend with `VITE_API_URL`.

## Honest scope: what is real vs simulated

**Real and working:** the Sentinel policy engine (14 ordered checks, 5 deterministic risk signals, replay protection), the hash-chained Black Box with tamper-evident verification, delegation attenuation with revocation cascade, the REST API, the dashboard fed by live runtime data, and the full test suite (38 tests).

**Simulated and clearly labelled:** payment settlement and evidence anchoring run against a SIMULATED backend unless Hedera testnet credentials (`HEDERA_ACCOUNT_ID`, `HEDERA_PRIVATE_KEY`) are configured. With credentials set, the code takes a real path: a tinybar transfer with the payment reference in the memo, and a Hedera Consensus Service message carrying the Merkle root. Without them, every receipt and anchor carries `simulated: true`, a null transaction id, and an explicit "not an on-chain transaction" note, in both the API and the UI. Nothing simulated is ever presented as on-chain.

**Roadmap (not built):** Shadow Run plan simulation, ENS-based agent identity (local registry used), ML risk engine, insurance marketplace, multi-chain support. Storage is in-memory; a production deployment needs a real database.

## API quick reference

| Method | Endpoint | Purpose |
|---|---|---|
| POST | /api/intents | Create an intent envelope |
| POST | /api/intents/:id/approve | Approve an intent |
| POST | /api/actions/evaluate | Get a Sentinel decision |
| POST | /api/actions/execute | Execute an allowed action |
| POST | /api/agents | Register an agent |
| POST | /api/agents/:id/delegate | Create an attenuated child agent |
| POST | /api/agents/:id/revoke | Revoke an agent (cascades) |
| GET | /api/incidents | List incidents |
| GET | /api/incidents/:id | Incident evidence bundle |
| GET | /api/incidents/:id/verify | Recompute and verify the evidence chain |
| POST | /api/payments/pay | Sentinel-gated payment |
| GET | /api/agents/:id/lifecycle | Agent status and action counts |
| GET | /api/agents/:id/trust | Trust dimensions from recorded events |
