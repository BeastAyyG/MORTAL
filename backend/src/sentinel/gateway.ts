// Sentinel gateway middleware and policy engine entry point (Phase 2).
// Every sensitive agent action is evaluated against the approved intent
// envelope here BEFORE execution. Deterministic: no LLM in the decision path.

export async function evaluateAction(): Promise<never> {
  throw new Error("not implemented in Phase 1");
}
