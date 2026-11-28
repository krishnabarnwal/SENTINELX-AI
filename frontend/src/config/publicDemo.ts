/**
 * SentinelX AI — Public Demo Configuration Flag
 *
 * When VITE_PUBLIC_DEMO is true (set during public Vercel/cloud builds):
 * - Application is strictly locked to synthetic demonstration mode
 * - All outbound network calls to backend / localhost are intercepted & prevented
 * - Live scanning and XML upload actions are safely disabled
 * - Prominent UI banner indicates public demo sandbox status
 *
 * When VITE_PUBLIC_DEMO is absent/false (local development / authorized lab run):
 * - Full live Nmap scanning, MongoDB persistence, and Gemini AI analysis are enabled.
 */
export const IS_PUBLIC_DEMO: boolean =
  import.meta.env.VITE_PUBLIC_DEMO === 'true' ||
  import.meta.env.VITE_PUBLIC_DEMO === true;
