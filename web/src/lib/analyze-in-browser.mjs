// The message, link and QR checks run here, in the visitor's browser. Nothing is sent to SATARK or anyone else.
// (/api/analyze remains for people who call the service from their own code; the website no longer uses it.)
export const MAX_INPUT_CHARS = 12_000;
export const MAX_SENDER_CHARS = 40;

export async function analyzeInBrowser(input, { sender = '' } = {}) {
  const text = String(input ?? '').trim();
  if (!text) throw new Error('Enter a URL or suspicious message.');
  if (text.length > MAX_INPUT_CHARS) throw new Error('Input must be 12,000 characters or fewer.');
  const from = String(sender ?? '').trim();
  if (from.length > MAX_SENDER_CHARS) throw new Error('Sender must be 40 characters or fewer.');
  // Loaded on first use so the page itself stays light (the learned models are about 3 MB).
  const { analyzeLocally } = await import('./local-analysis.mjs');
  return analyzeLocally(text, { sender: from });
}
