// Run the full browser interaction suite against the deployed SATARK site.
// Direct API contract/rate-limit tests are skipped in live mode; UI requests use
// synthetic inputs and the suite's isolated route fixtures.
process.env.SATARK_WEB_URL ||= 'https://satark-rose.vercel.app';
process.env.SATARK_LIVE_SMOKE = '1';
await import('./browser-smoke.mjs');
