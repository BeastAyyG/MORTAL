/**
 * API base URL for the MORTAL 2.0 backend (Sentinel + Black Box).
 * Override at build time with VITE_API_URL, e.g.
 *   VITE_API_URL=http://100.81.213.122:3001 npm run build
 */
export const API_BASE: string =
  import.meta.env.VITE_API_URL ?? "http://localhost:3001";
