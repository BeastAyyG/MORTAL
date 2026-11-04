/**
 * MORTAL 2.0 dashboard: accountability infrastructure at a glance.
 * Live action feed, incident timeline with evidence verification, agent
 * lifecycle + trust, and payments with honest simulated/on-chain labelling.
 */

import { LiveFeed } from "./components/LiveFeed";
import { IncidentTimeline } from "./components/IncidentTimeline";
import { AgentLifecycle } from "./components/AgentLifecycle";
import { Payments } from "./components/Payments";
import "./dashboard.css";

export default function App() {
  return (
    <div className="app">
      <header className="app-header">
        <h1>MORTAL 2.0 — Accountability Infrastructure</h1>
        <p className="subtitle">
          Sentinel gateway · Black Box evidence chain · Delegation Passport · x402 payments
        </p>
      </header>
      <main className="grid">
        <LiveFeed />
        <IncidentTimeline />
        <AgentLifecycle />
        <Payments />
      </main>
    </div>
  );
}
