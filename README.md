# MORTAL 2.0

Accountability layer for autonomous AI agents (ETHGlobal Mumbai hackathon project).

Core loop: user approves an **intent envelope** (constraints) -> every sensitive
agent action goes through the **Sentinel** gateway BEFORE execution
(ALLOW / BLOCK / HUMAN_APPROVAL) -> **Black Box** records hash-chained evidence.

## Layout

- `backend/` — Node.js + TypeScript + Express API (Sentinel, Black Box, agent lifecycle, x402 payments)
- `frontend/` — React + Vite dashboard (live feed, incident timeline, lifecycle card)

## Running it

Start the backend (listens on :3001 by default):

```bash
cd backend
npm install
npm run dev
```

Start the frontend (Vite dev server):

```bash
cd frontend
npm install
npm run dev
```

Run the judge-demo rehearsal against a running backend (prints a narrated
walkthrough of all six scenes and exits non-zero if any expectation fails):

```bash
cd backend
npm run demo
# or: DEMO_API=http://localhost:3001 npx tsx scripts/demo.ts
```

The payment settlement and the evidence anchor are SIMULATED unless Hedera
credentials (`HEDERA_ACCOUNT_ID`, `HEDERA_PRIVATE_KEY`) are configured, and
the script labels them as such in its output.

## Phase 1 status

Scaffold + contracts only. All API routes return 501 until Phase 2 (Sentinel engine)
and Phase 3 (Black Box / x402) land.
