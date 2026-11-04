/**
 * Agent Lifecycle: pick an agent, see its status, delegation depth, granted
 * permissions, expiry/revocation, per-decision action counts from the
 * Black Box, and the four trust-dimension tiles computed from real events.
 */

import { useEffect, useState } from "react";
import { api } from "../api";
import type {
  AgentLifecycleDetail,
  AgentSummary,
  TrustDimension,
  TrustProfileResponse,
} from "../types";

function TrustTile({ name, dim }: { name: string; dim: TrustDimension }) {
  return (
    <div className="trust-tile">
      <div className="trust-name">{name}</div>
      <div className={dim.score === null ? "trust-score na" : "trust-score"}>
        {dim.score === null ? "n/a" : dim.score}
      </div>
      <div className="trust-basis">{dim.basis}</div>
    </div>
  );
}

export function AgentLifecycle() {
  const [agents, setAgents] = useState<AgentSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [detail, setDetail] = useState<AgentLifecycleDetail | null>(null);
  const [trust, setTrust] = useState<TrustProfileResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const { agents } = await api.agents();
        if (!cancelled) {
          setAgents(agents);
          setSelectedId((cur) => cur || agents[0]?.agent_id || "");
          setError(null);
        }
      } catch (err) {
        if (!cancelled) setError((err as Error).message);
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    let cancelled = false;
    const load = async () => {
      try {
        const [d, t] = await Promise.all([
          api.lifecycle(selectedId),
          api.trust(selectedId),
        ]);
        if (!cancelled) {
          setDetail(d);
          setTrust(t);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) setError((err as Error).message);
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  return (
    <section className="panel">
      <h2>Agent Lifecycle</h2>
      {error && <div className="error">Error: {error}</div>}
      <label className="selector-label">
        Agent{" "}
        <select
          value={selectedId}
          onChange={(e) => setSelectedId(e.target.value)}
          disabled={agents.length === 0}
        >
          {agents.map((a) => (
            <option key={a.agent_id} value={a.agent_id}>
              {a.agent_id} ({a.status})
            </option>
          ))}
        </select>
      </label>
      {detail && (
        <div className="lifecycle-grid">
          <div>
            <strong>Status</strong>
            <div>
              <span className={`chip ${detail.status === "active" ? "chip-allow" : detail.status === "revoked" ? "chip-block" : "chip-info"}`}>
                {detail.status.toUpperCase()}
              </span>
            </div>
          </div>
          <div>
            <strong>Parent / depth</strong>
            <div className="muted">
              {detail.parent_agent_id ?? "root"} · depth {detail.depth}
            </div>
          </div>
          <div>
            <strong>Expiry</strong>
            <div className="muted">{new Date(detail.expires_at).toLocaleString()}</div>
          </div>
          <div>
            <strong>Revoked</strong>
            <div className="muted">
              {detail.revoked_at
                ? new Date(detail.revoked_at).toLocaleString()
                : "no"}
            </div>
          </div>
          <div>
            <strong>Actions: allowed</strong>
            <div className="count allow">{detail.action_counts.allowed}</div>
          </div>
          <div>
            <strong>Actions: blocked</strong>
            <div className="count block">{detail.action_counts.blocked}</div>
          </div>
          <div>
            <strong>Actions: approval required</strong>
            <div className="count approval">{detail.action_counts.approval_required}</div>
          </div>
        </div>
      )}
      {detail && (
        <div className="permissions">
          <strong>Permissions</strong>
          <div className="perm-grid">
            <div>
              Tools: <code>{detail.permissions.tools.join(", ") || "none"}</code>
            </div>
            <div>
              Files: <code>{detail.permissions.files.join(", ") || "none"}</code>
            </div>
            <div>
              Vendors: <code>{detail.permissions.vendors.join(", ") || "none"}</code>
            </div>
            <div>
              Wallets: <code>{detail.permissions.wallets.join(", ") || "none"}</code>
            </div>
            <div>
              Max payment: <code>{detail.permissions.max_payment}</code>
            </div>
          </div>
        </div>
      )}
      {trust && (
        <div>
          <h3>Trust dimensions <span className="muted">(from real recorded events, n={trust.sample_size})</span></h3>
          <div className="trust-tiles">
            <TrustTile name="Quality" dim={trust.dimensions.quality} />
            <TrustTile name="Compliance" dim={trust.dimensions.compliance} />
            <TrustTile name="Economics" dim={trust.dimensions.economics} />
            <TrustTile name="Reliability" dim={trust.dimensions.reliability} />
          </div>
        </div>
      )}
    </section>
  );
}
