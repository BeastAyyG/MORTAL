/**
 * Merkle tree over Black Box event hashes (Phase 3).
 *
 * build: binary tree; when a level has an odd number of nodes the last node
 * is duplicated. Parent = SHA-256(left_hex + right_hex).
 * merkleRoot([]) = SHA-256 of the empty string.
 */

import { createHash } from "node:crypto";

function hashPair(left: string, right: string): string {
  return createHash("sha256").update(left + right, "utf8").digest("hex");
}

/** Deterministic Merkle root over an array of hex event hashes. */
export function merkleRoot(hashes: string[]): string {
  if (hashes.length === 0) {
    return createHash("sha256").update("").digest("hex");
  }
  let level = [...hashes];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = i + 1 < level.length ? level[i + 1]! : left; // duplicate last if odd
      next.push(hashPair(left, right));
    }
    level = next;
  }
  return level[0]!;
}

/** Test/reset-safe: recomputes the same root for the same input ordering. */
export function merkleRootOfEvents(eventHashes: string[]): string {
  return merkleRoot(eventHashes);
}
