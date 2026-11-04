/**
 * Live Action Feed: polls the Black Box event log every 3 seconds and shows
 * the newest events at the top. Each row carries a colored Sentinel decision
 * chip; expanding a row reveals reason codes, risk signals and hashes.
 */

import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { BlackBoxEvent, Decision } from "../types";

function decisionOf(event: BlackBoxEvent): Decision | null {
  const d = event.payload["decision"];
  return d === "ALLOW" || d === "BLOCK" || d === "HUMAN_APPROVAL" ? d : null;
}

function chipClass(decision: Decision): string {
  switch (decision) {
    case "ALLOW":
      return "chip chip-allow";
    case "BLOCK":
      return "chip chip-block";
    case "HUMAN_APPROVAL":
      return "chip chip-approval";
  }
}

function chipLabel(decision: Decision): string {
  return decision === "HUMAN_APPROVAL" ? "APPROVAL REQUIRED" : decision;
}

export function LiveFeed() {
  const [events, setEvents] = useState<BlackBoxEvent[]>([]);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const feedRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;
    const poll = async () => {
      try {
        const { events } = await api.events(30);
        if (!cancelled) {
          setEvents(events);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) setError((err as Error).message);
      }
    };
    void poll();
    const timer = setInterval(poll, 3000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  // Auto-scroll to the newest (top) on each poll.
  useEffect(() => {
    feedRef.current?.scrollTo({ top: 0 });
  }, [events]);

  return (
    <section className="panel">
      <h2>Live Action Feed</h2>
      <div className="feed" ref={feedRef}>
        {error && <div className="error">Feed error: {error}</div>}
        {events.length === 0 && !error && (
          <div className="muted">No Black Box events yet.</div>
        )}
        {events.map((e) => {
          const decision = decisionOf(e);
          const open = expanded === e.event_id;
          const reasonCodes = (e.payload["reason_codes"] as string[]) ?? [];
          const riskSignals = (e.payload["risk_signals"] as { signal: string; severity: string }[]) ?? [];
          return (
            <div
              key={e.event_id}
              className="feed-row"
              onClick={() => setExpanded(open ? null : e.event_id)}
            >
              <span className="feed-time">
                {new Date(e.timestamp).toLocaleTimeString()}
              </span>
              <span className="feed-agent" title={e.agent_id ?? "system"}>
                {e.agent_id ?? "system"}
              </span>
              <span className="feed-type">{e.type}</span>
              {decision ? (
                <span className={chipClass(decision)}>{chipLabel(decision)}</span>
              ) : (
                <span className="chip chip-info">{e.type.split("_")[0].toUpperCase()}</span>
              )}
              {open && (
                <div className="feed-detail" onClick={(ev) => ev.stopPropagation()}>
                  {reasonCodes.length > 0 && (
                    <div>
                      <strong>Reason codes:</strong>{" "}
                      <code>{reasonCodes.join(", ")}</code>
                    </div>
                  )}
                  {riskSignals.length > 0 && (
                    <div>
                      <strong>Risk signals:</strong>{" "}
                      <code>
                        {riskSignals.map((s) => `${s.signal}(${s.severity})`).join(", ")}
                      </code>
                    </div>
                  )}
                  <div>
                    <strong>Tool:</strong>{" "}
                    <code>{String(e.payload["tool"] ?? "n/a")}</code>
                    {" · "}
                    <strong>Evaluation:</strong>{" "}
                    <code>{String(e.payload["evaluation_id"] ?? "n/a")}</code>
                  </div>
                  <div>
                    <strong>Hash:</strong>{" "}
                    <code>{e.event_hash.slice(0, 24)}...</code>
                    {" · "}
                    <strong>Prev:</strong>{" "}
                    <code>{e.prev_hash.slice(0, 24)}...</code>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
