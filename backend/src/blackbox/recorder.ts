// Black Box: append-only evidence recorder (Phase 3).
// Each event is hashed with the previous entry's hash (SHA-256 chain);
// periodic Merkle roots are anchored to Hedera.

export async function recordEvent(): Promise<never> {
  throw new Error("not implemented in Phase 1");
}
