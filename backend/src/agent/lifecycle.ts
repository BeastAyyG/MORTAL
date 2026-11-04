// Agent runtime stub: delegation manager and lifecycle (Phase 2/3).
// Delegation Passport: a child never holds more authority than its parent;
// revoking a parent invalidates descendants.

export async function registerAgent(): Promise<never> {
  throw new Error("not implemented in Phase 1");
}
