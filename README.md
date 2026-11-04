# MORTAL 2.0

Accountability layer for autonomous AI agents (ETHGlobal Mumbai hackathon project).

Core loop: user approves an **intent envelope** (constraints) -> every sensitive
agent action goes through the **Sentinel** gateway BEFORE execution
(ALLOW / BLOCK / HUMAN_APPROVAL) -> **Black Box** records hash-chained evidence.

## Layout

- `backend/` — Node.js + TypeScript + Express API (Sentinel, Black Box, agent lifecycle, x402 payments)
- `frontend/` — React + Vite dashboard (live feed, incident timeline, lifecycle card)

## Phase 1 status

Scaffold + contracts only. All API routes return 501 until Phase 2 (Sentinel engine)
and Phase 3 (Black Box / x402) land.
