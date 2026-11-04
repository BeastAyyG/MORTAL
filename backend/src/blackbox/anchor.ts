/**
 * Hedera anchoring for Black Box Merkle roots (Phase 3).
 *
 * Real path: requires HEDERA_ACCOUNT_ID and HEDERA_PRIVATE_KEY in the
 * environment. Submits the Merkle root as a Hedera Consensus Service (HCS)
 * message on a topic created once (topic id cached in memory). If topic
 * creation fails, falls back to a 0-tinybar transfer to self with the root
 * in the transaction memo.
 *
 * Simulated path (no credentials): returns simulated:true with tx_id null.
 * A simulated anchor is NEVER given a fabricated tx_id.
 *
 * @hashgraph/sdk is imported dynamically and ONLY on the real path, so the
 * simulated path works with no network and no SDK load.
 */

export interface AnchorRecord {
  anchor_id: string;
  root: string;
  /** Number of events the root covers (chain head position at anchor time). */
  event_count: number;
  network: "hedera-testnet" | "simulated";
  /** Real Hedera transaction id, or null when simulated. */
  tx_id: string | null;
  simulated: boolean;
  timestamp: string;
  note?: string;
}

const anchors: AnchorRecord[] = [];
let cachedTopicId: string | null = null;

function hasCredentials(): boolean {
  return (
    typeof process.env.HEDERA_ACCOUNT_ID === "string" &&
    process.env.HEDERA_ACCOUNT_ID.trim() !== "" &&
    typeof process.env.HEDERA_PRIVATE_KEY === "string" &&
    process.env.HEDERA_PRIVATE_KEY.trim() !== ""
  );
}

async function anchorOnHedera(root: string, eventCount: number): Promise<AnchorRecord> {
  // Dynamic import: the SDK is only loaded when credentials are present.
  const sdk = await import("@hashgraph/sdk");
  const { Client, AccountId, PrivateKey, TopicCreateTransaction, TopicMessageSubmitTransaction, TransferTransaction, Hbar } = sdk;

  const accountId = AccountId.fromString(process.env.HEDERA_ACCOUNT_ID!);
  const privateKey = PrivateKey.fromString(process.env.HEDERA_PRIVATE_KEY!);
  const client = Client.forTestnet().setOperator(accountId, privateKey);
  const timestamp = new Date().toISOString();

  try {
    if (!cachedTopicId) {
      const createTx = await new TopicCreateTransaction()
        .setTopicMemo("MORTAL 2.0 Black Box anchor topic")
        .execute(client);
      const createReceipt = await createTx.getReceipt(client);
      cachedTopicId = createReceipt.topicId!.toString();
    }

    const submitTx = await new TopicMessageSubmitTransaction()
      .setTopicId(cachedTopicId)
      .setMessage(`mortal-anchor:${eventCount}:${root}`)
      .execute(client);
    const submitReceipt = await submitTx.getReceipt(client);
    void submitReceipt;
    const txId = submitTx.transactionId.toString();

    const record: AnchorRecord = {
      anchor_id: `hcs_${txId.replace(/[^a-zA-Z0-9]/g, "_")}`,
      root,
      event_count: eventCount,
      network: "hedera-testnet",
      tx_id: txId,
      simulated: false,
      timestamp,
      note: `HCS message on topic ${cachedTopicId} (hedera testnet)`,
    };
    anchors.push(record);
    return record;
  } catch (topicErr) {
    // Fallback: 0-tinybar transfer to self with the root in the memo.
    const transferTx = await new TransferTransaction()
      .addHbarTransfer(accountId, new Hbar(0))
      .setTransactionMemo(`mortal-anchor:${eventCount}:${root}`)
      .execute(client);
    await transferTx.getReceipt(client);
    const txId = transferTx.transactionId.toString();
    const record: AnchorRecord = {
      anchor_id: `memo_${txId.replace(/[^a-zA-Z0-9]/g, "_")}`,
      root,
      event_count: eventCount,
      network: "hedera-testnet",
      tx_id: txId,
      simulated: false,
      timestamp,
      note: `0-tinybar self-transfer with root in memo (HCS topic failed: ${(topicErr as Error).message})`,
    };
    anchors.push(record);
    return record;
  } finally {
    client.close();
  }
}

export function simulatedAnchor(root: string, eventCount: number): AnchorRecord {
  const timestamp = new Date().toISOString();
  const record: AnchorRecord = {
    anchor_id: `sim_${Date.now()}`,
    root,
    event_count: eventCount,
    network: "simulated",
    tx_id: null,
    simulated: true,
    timestamp,
    note: "SIMULATED anchor: no Hedera credentials configured. Not an on-chain transaction.",
  };
  anchors.push(record);
  return record;
}

/**
 * Anchor a Merkle root. Real Hedera path when credentials are set,
 * clearly-labelled simulated anchor otherwise.
 */
export async function anchorRoot(root: string, eventCount: number): Promise<AnchorRecord> {
  if (!hasCredentials()) {
    return simulatedAnchor(root, eventCount);
  }
  try {
    return await anchorOnHedera(root, eventCount);
  } catch (err) {
    // Network/SDK failure: never fabricate a tx_id; fall back to simulated.
    const record = simulatedAnchor(root, eventCount);
    record.note = `SIMULATED anchor (Hedera attempt failed: ${(err as Error).message}). Not an on-chain transaction.`;
    return record;
  }
}

/** All anchors published by this process, oldest first. */
export function getAnchors(): AnchorRecord[] {
  return [...anchors];
}

/** Latest anchor, or undefined if none. */
export function getLatestAnchor(): AnchorRecord | undefined {
  return anchors[anchors.length - 1];
}

/**
 * Latest anchor that covers at least `eventCount` events
 * (anchor.event_count >= eventCount), or null.
 */
export function getAnchorCovering(eventCount: number): AnchorRecord | null {
  for (let i = anchors.length - 1; i >= 0; i--) {
    if (anchors[i]!.event_count >= eventCount) return anchors[i]!;
  }
  return null;
}

/** Look up one anchor by id. */
export function getAnchorById(anchor_id: string): AnchorRecord | undefined {
  return anchors.find((a) => a.anchor_id === anchor_id);
}

/** Test/reset helper: clears anchors and the cached topic id. */
export function clearAnchors(): void {
  anchors.length = 0;
  cachedTopicId = null;
}
