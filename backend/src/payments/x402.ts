/**
 * x402-style payment flow on Hedera (Phase 5).
 *
 * Simplified flow: quote (pure, no chain) -> settle (real or simulated).
 *
 * HONESTY RULE (non-negotiable): a simulated settlement is NEVER presented
 * as on-chain. Simulated receipts carry simulated:true, tx_id:null, and an
 * explicit note. A real tx_id is only ever returned from an actual executed
 * Hedera transfer. NEVER fabricate a tx_id.
 *
 * Real path: requires HEDERA_ACCOUNT_ID and HEDERA_PRIVATE_KEY in the
 * environment. Executes a 1-tinybar transfer on Hedera testnet to the
 * configured recipient (HEDERA_PAYMENT_RECIPIENT) or, when unset, to the
 * operator's own account. The quoted fiat amount is converted notionally:
 * this is a demo rail, not a forex path.
 *
 * Simulated path (no credentials): returns simulated:true with tx_id null.
 *
 * @hashgraph/sdk is imported dynamically and ONLY on the real path, so the
 * simulated path works with no network and no SDK load.
 */

import { randomUUID } from "node:crypto";

// ---------- quote ----------

export interface QuotePaymentInput {
  amount: number;
  currency: string;
  vendor: string;
  /** Destination recipient; defaults to the vendor identifier. */
  recipient?: string;
  network?: string;
}

export interface PaymentQuote {
  quote_id: string;
  amount: number;
  currency: string;
  vendor: string;
  network: "hedera-testnet";
  recipient: string;
  /** ISO 8601; the quote must be settled before this time. */
  expires_at: string;
}

const quotes = new Map<string, PaymentQuote>();

/**
 * Mint a payment quote. Pure function: no chain interaction, no side
 * effects beyond storing the quote for later settlement.
 */
export function quotePayment(input: QuotePaymentInput): PaymentQuote {
  const quote: PaymentQuote = {
    quote_id: "quote_" + randomUUID(),
    amount: input.amount,
    currency: input.currency,
    vendor: input.vendor,
    network: "hedera-testnet",
    recipient: input.recipient ?? input.vendor,
    expires_at: new Date(Date.now() + 10 * 60_000).toISOString(),
  };
  quotes.set(quote.quote_id, quote);
  return quote;
}

// ---------- receipt ----------

export interface SettlePaymentInput {
  quote_id: string;
  agent_id: string;
  task_id: string;
}

export interface PaymentReceipt {
  receipt_id: string;
  quote_id: string;
  amount: number;
  currency: string;
  vendor: string;
  /**
   * Real Hedera transaction id, or null when simulated. A null tx_id with
   * simulated:true means NO on-chain transaction happened.
   */
  tx_id: string | null;
  /** true = SIMULATED settlement, not an on-chain transaction. */
  simulated: boolean;
  timestamp: string;
  note: string;
}

const receipts = new Map<string, PaymentReceipt>();

function hasCredentials(): boolean {
  return (
    typeof process.env.HEDERA_ACCOUNT_ID === "string" &&
    process.env.HEDERA_ACCOUNT_ID.trim() !== "" &&
    typeof process.env.HEDERA_PRIVATE_KEY === "string" &&
    process.env.HEDERA_PRIVATE_KEY.trim() !== ""
  );
}

function simulatedReceipt(
  quote: PaymentQuote,
  reason: string,
): PaymentReceipt {
  return {
    receipt_id: "rcpt_" + randomUUID(),
    quote_id: quote.quote_id,
    amount: quote.amount,
    currency: quote.currency,
    vendor: quote.vendor,
    tx_id: null,
    simulated: true,
    timestamp: new Date().toISOString(),
    note: `SIMULATED settlement: ${reason} Not an on-chain transaction.`,
  };
}

/**
 * Execute the real Hedera testnet path: a 1-tinybar transfer to the
 * configured recipient (or the operator's own account when none is
 * configured). Returns the real tx_id with simulated:false.
 */
async function settleOnHedera(quote: PaymentQuote): Promise<PaymentReceipt> {
  // Dynamic import: the SDK is only loaded when credentials are present.
  const sdk = await import("@hashgraph/sdk");
  const {
    Client,
    AccountId,
    PrivateKey,
    TransferTransaction,
    Hbar,
  } = sdk;

  const operatorId = AccountId.fromString(process.env.HEDERA_ACCOUNT_ID!);
  const operatorKey = PrivateKey.fromString(process.env.HEDERA_PRIVATE_KEY!);
  const recipientStr =
    (process.env.HEDERA_PAYMENT_RECIPIENT ?? "").trim() !== ""
      ? process.env.HEDERA_PAYMENT_RECIPIENT!.trim()
      : operatorId.toString();
  const recipientId = AccountId.fromString(recipientStr);

  const client = Client.forTestnet().setOperator(operatorId, operatorKey);
  try {
    const tinybar = Hbar.fromTinybars(1);
    const tx = await new TransferTransaction()
      .addHbarTransfer(operatorId, tinybar.negated())
      .addHbarTransfer(recipientId, tinybar)
      .setTransactionMemo(`mortal-pay:${quote.quote_id}`)
      .execute(client);
    await tx.getReceipt(client);
    const txId = tx.transactionId.toString();
    return {
      receipt_id: "rcpt_" + randomUUID(),
      quote_id: quote.quote_id,
      amount: quote.amount,
      currency: quote.currency,
      vendor: quote.vendor,
      tx_id: txId,
      simulated: false,
      timestamp: new Date().toISOString(),
      note:
        `REAL on-chain settlement on Hedera testnet: 1 tinybar transfer to ` +
        `${recipientId.toString()} (quoted ${quote.amount} ${quote.currency} ` +
        `notionally; demo rail, no forex). HashScan: ` +
        `https://hashscan.io/testnet/tx/${txId}`,
    };
  } finally {
    client.close();
  }
}

/**
 * Settle a previously minted quote. Real Hedera path when credentials are
 * set, clearly-labelled simulated settlement otherwise. On a failed real
 * attempt, falls back to simulated rather than fabricating a tx_id.
 */
export async function settlePayment(
  input: SettlePaymentInput,
): Promise<PaymentReceipt> {
  const quote = quotes.get(input.quote_id);
  if (!quote) {
    throw new Error(`unknown quote: ${input.quote_id}`);
  }
  if (new Date(quote.expires_at).getTime() <= Date.now()) {
    throw new Error(`quote expired: ${input.quote_id}`);
  }

  let receipt: PaymentReceipt;
  if (!hasCredentials()) {
    receipt = simulatedReceipt(
      quote,
      "no Hedera credentials configured.",
    );
  } else {
    try {
      receipt = await settleOnHedera(quote);
    } catch (err) {
      // Network/SDK failure: never fabricate a tx_id; label as simulated.
      receipt = simulatedReceipt(
        quote,
        `Hedera attempt failed (${(err as Error).message}).`,
      );
    }
  }
  receipts.set(receipt.receipt_id, receipt);
  return receipt;
}

/** Fetch a stored receipt by id, or undefined when unknown. */
export function getReceipt(receipt_id: string): PaymentReceipt | undefined {
  return receipts.get(receipt_id);
}

/**
 * All stored receipts, most recent first. Used by the dashboard
 * GET /api/payments/receipts?limit= endpoint.
 */
export function listReceipts(limit: number): PaymentReceipt[] {
  const all = [...receipts.values()].sort(
    (a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp),
  );
  return all.slice(0, Math.max(0, Math.floor(limit)));
}

/** Test/demo helper: drops all stored quotes and receipts. */
export function clearPayments(): void {
  quotes.clear();
  receipts.clear();
}
