/**
 * Incident Timeline: lists incident bundles (each created when Sentinel
 * BLOCKs a proposal), shows the bundle's events with truncated evidence
 * hashes, and offers a Verify button that re-runs the hash-chain check.
 */

import { useEffect, useState } from "react";
import { api } from "../api";
import type { IncidentBundle, IncidentSummary, VerifyResponse } from "../types";

export function IncidentTimeline() {
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [selected, setSelected] = useState<IncidentBundle | null>(null);
  const [verify, setVerify] = useState<VerifyResponse | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const { incidents } = await api.incidents();
        if (!cancelled) {
          setIncidents(incidents);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) setError((err as Error).message);
      }
    };
    void load();
    const timer = setInterval(load, 5000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  const select = async (id: string) => {
    try {
      const { incident } = await api.incident(id);
      setSelected(incident);
      setVerify(null);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const runVerify = async () => {
    if (!selected) return;
    setVerifying(true);
    try {
      const result = await api.verifyIncident(selected.incident_id);
      setVerify(result);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <section className="panel">
      <h2>Incident Timeline</h2>
      {error && <div className="error">Error: {error}</div>}
      {incidents.length === 0 && !error && (
        <div className="muted">No incidents recorded.</div>
      )}
      <ul className="incident-list">
        {incidents.map((i) => (
          <li
            key={i.incident_id}
            className={selected?.incident_id === i.incident_id ? "selected" : ""}
            onClick={() => void select(i.incident_id)}
          >
            <code>{i.incident_id}</code>
            <span className="muted">
              {i.event_count} events · {new Date(i.created_at).toLocaleString()}
            </span>
          </li>
        ))}
      </ul>
      {selected && (
        <div className="incident-detail">
          <h3>
            <code>{selected.incident_id}</code>
          </h3>
          <div className="muted">
            Merkle root: <code>{selected.merkle_root.slice(0, 24)}...</code>
            {selected.anchor && (
              <>
                {" · "}anchor:{" "}
                {selected.anchor.simulated ? (
                  <span className="chip chip-sim">SIMULATED</span>
                ) : (
                  <code>{selected.anchor.tx_id ?? "on-chain"}</code>
                )}
              </>
            )}
          </div>
          <table className="events-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Event</th>
                <th>Agent</th>
                <th>Evidence hash</th>
              </tr>
            </thead>
            <tbody>
              {selected.events.map((e) => (
                <tr key={e.event_id}>
                  <td>{new Date(e.timestamp).toLocaleTimeString()}</td>
                  <td>{e.type}</td>
                  <td>{e.agent_id ?? "system"}</td>
                  <td>
                    <code>{e.event_hash.slice(0, 12)}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <button className="btn" onClick={() => void runVerify()} disabled={verifying}>
            {verifying ? "Verifying..." : "Verify evidence chain"}
          </button>
          {verify && (
            <div className={verify.valid ? "verify-ok" : "verify-bad"}>
              {verify.valid ? "VALID" : "INVALID"} — {verify.checked_events}{" "}
              events checked, Merkle root{" "}
              {verify.merkle_root_ok ? "matches" : "MISMATCH"}.
            </div>
          )}
        </div>
      )}
    </section>
  );
}
