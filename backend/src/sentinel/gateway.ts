// Sentinel gateway: entry point for action evaluation.
// The deterministic policy engine lives in ./policy.js; this module keeps
// the Phase 1 gateway import path stable.

export { evaluateAction, clearPolicyState } from "./policy.js";
export type { EvaluateActionInput, PolicyResult } from "./policy.js";
