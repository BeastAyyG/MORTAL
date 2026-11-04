/**
 * Payments: recent x402 receipts. HONESTY RULE: a receipt with
 * simulated:true is a demo settlement, not an on-chain transaction, and
 * carries a prominent SIMULATED badge. Only a real receipt shows a tx_id.
 */

import { useEffect, useState } from "react";
import { api } from "../api";
import type { PaymentReceipt } from "../types";

export function Payments() {
  const [receipts, setReceipts] = useState<PaymentReceipt[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const { receipts } = await api.receipts(20);
        if (!cancelled) {
          setReceipts(receipts);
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

  return (
    <section className="panel">
      <h2>Payments</h2>
      {error && <div className="error">Error: {error}</div>}
      {receipts.length === 0 && !error && (
        <div className="muted">No payment receipts yet.</div>
      )}
      <div className="receipts">
        {receipts.map((r) => (
          <div key={r.receipt_id} className="receipt">
            <div className="receipt-head">
              <span className="receipt-amount">
                {r.amount} {r.currency}
              </span>
              <span className="receipt-vendor">{r.vendor}</span>
              {r.simulated ? (
                <span className="chip chip-sim">SIMULATED</span>
              ) : (
                <span className="chip chip-allow">ON-CHAIN</span>
              )}
            </div>
            <div className="muted">
              {new Date(r.timestamp).toLocaleString()} ·{" "}
              <code>{r.receipt_id}</code>
            </div>
            {!r.simulated && r.tx_id && (
              <div>
                tx_id: <code>{r.tx_id}</code>
              </div>
            )}
            <div className="muted receipt-note">{r.note}</div>
          </div>
        ))}
      </div>
    </section>
  );
}
