import express from "express";
import { router as apiRouter } from "./api/routes.js";
import {
  createAgent,
  getAgent,
  revokeAgent,
} from "./agent/lifecycle.js";

/**
 * Phase 2 demo seed: the agent registry is in-memory and per-process, so the
 * server seeds two demo agents at boot. A persistent registry with real
 * onboarding replaces this in a later phase.
 */
function seedDemoAgents(): void {
  if (!getAgent("demo-agent")) {
    createAgent({
      agent_id: "demo-agent",
      permissions: {
        tools: ["x402_pay", "fs_read", "fs_write"],
        files: ["/data/report.txt"],
        vendors: ["acme-vendor"],
        wallets: ["0xDEMO_WALLET_1"],
        max_payment: 100,
      },
      expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
    });
  }
  if (!getAgent("demo-agent-revoked")) {
    createAgent({
      agent_id: "demo-agent-revoked",
      permissions: {
        tools: ["x402_pay"],
        files: [],
        vendors: ["acme-vendor"],
        wallets: [],
        max_payment: 10,
      },
      expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
    });
    revokeAgent("demo-agent-revoked");
  }
}
seedDemoAgents();

const app = express();
const PORT = Number(process.env.PORT ?? 3001);

app.use(express.json());

app.get("/health", (_req, res) => {
  res.json({ status: "ok", service: "mortal-backend", phase: 4 });
});

app.use("/api", apiRouter);

app.listen(PORT, () => {
  console.log(`mortal-backend listening on port ${PORT}`);
});
