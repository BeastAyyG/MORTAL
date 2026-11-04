/** Thin typed client for the MORTAL 2.0 backend API. */

import { API_BASE } from "./config";
import type {
  AgentLifecycleDetail,
  AgentSummary,
  BlackBoxEvent,
  IncidentBundle,
  IncidentSummary,
  PaymentReceipt,
  TrustProfileResponse,
  VerifyResponse,
} from "./types";

async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`);
  if (!res.ok) {
    throw new Error(`GET ${path} -> ${res.status}`);
  }
  return (await res.json()) as T;
}

export const api = {
  events: (limit = 30) =>
    get<{ events: BlackBoxEvent[] }>(`/api/blackbox/events?limit=${limit}`),
  incidents: () => get<{ incidents: IncidentSummary[] }>("/api/incidents"),
  incident: (id: string) =>
    get<{ incident: IncidentBundle }>(`/api/incidents/${encodeURIComponent(id)}`),
  verifyIncident: (id: string) =>
    get<VerifyResponse>(
      `/api/incidents/${encodeURIComponent(id)}/verify`,
    ),
  agents: () => get<{ agents: AgentSummary[] }>("/api/agents"),
  lifecycle: (id: string) =>
    get<AgentLifecycleDetail>(
      `/api/agents/${encodeURIComponent(id)}/lifecycle`,
    ),
  trust: (id: string) =>
    get<TrustProfileResponse>(`/api/agents/${encodeURIComponent(id)}/trust`),
  receipts: (limit = 20) =>
    get<{ receipts: PaymentReceipt[] }>(`/api/payments/receipts?limit=${limit}`),
};
