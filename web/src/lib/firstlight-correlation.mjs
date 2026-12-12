/** Deterministic cross-engine indicator correlation for FIRSTLIGHT web workspace. */

const IPV4_RE = /(?<![.\d])((?:\d{1,3}\.){3}\d{1,3})(?![.\d])/g;
const SHA256_RE = /\b([0-9a-fA-F]{64})\b/g;
const URL_HOST_RE = /https?:\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(?:\/[^\s]*)?/gi;

function isValidIpv4(value) {
  const parts = value.split('.').map(Number);
  return parts.length === 4 && parts.every(n => Number.isInteger(n) && n >= 0 && n <= 255);
}

function extractIndicators(item) {
  const found = new Map();
  const summary = String(item?.summary || '');
  const details = item?.details && typeof item.details === 'object' ? item.details : {};
  const parts = [summary];
  for (const val of Object.values(details)) {
    if (typeof val === 'string' || typeof val === 'number') parts.push(String(val));
  }
  const blob = parts.join(' ');

  for (const match of blob.matchAll(IPV4_RE)) {
    if (isValidIpv4(match[1])) found.set(`ipv4:${match[1]}`, { type: 'ipv4', value: match[1] });
  }
  for (const match of blob.matchAll(SHA256_RE)) {
    const val = match[1].toLowerCase();
    found.set(`sha256:${val}`, { type: 'sha256', value: val });
  }
  for (const match of blob.matchAll(URL_HOST_RE)) {
    const clean = match[1].toLowerCase().replace(/^\.+|\.+$/g, '').replace(/^www\./, '');
    if (clean) found.set(`domain:${clean}`, { type: 'domain', value: clean });
  }
  for (const key of ['domain', 'host', 'hostname']) {
    const val = details[key];
    if (typeof val === 'string' && val.includes('.') && !val.trim().includes(' ')) {
      const clean = val.trim().toLowerCase().replace(/^www\./, '');
      found.set(`domain:${clean}`, { type: 'domain', value: clean });
    }
  }
  for (const key of ['user', 'username', 'account']) {
    const val = details[key];
    if (typeof val === 'string' && val.trim()) {
      const clean = val.trim().toLowerCase();
      found.set(`account:${clean}`, { type: 'account', value: clean });
    }
  }
  if (typeof details.agent_id === 'string' && details.agent_id.trim()) {
    const clean = details.agent_id.trim();
    found.set(`agent:${clean}`, { type: 'agent', value: clean });
  }
  return [...found.values()];
}

export function correlateEvidence(evidence) {
  if (!Array.isArray(evidence)) return [];
  const trusted = evidence.filter(item => item && typeof item === 'object' && item.tampered !== true);
  const buckets = new Map();

  for (const item of trusted) {
    const id = String(item.id || '');
    if (!id) continue;
    const source = String(item.source || 'unknown');
    for (const ind of extractIndicators(item)) {
      const key = `${ind.type}:${ind.value}`;
      let entry = buckets.get(key);
      if (!entry) {
        entry = { indicator_type: ind.type, indicator_value: ind.value, evidence_ids: [], sources: [] };
        buckets.set(key, entry);
      }
      if (!entry.evidence_ids.includes(id)) entry.evidence_ids.push(id);
      if (!entry.sources.includes(source)) entry.sources.push(source);
    }
  }

  return [...buckets.values()]
    .filter(entry => entry.evidence_ids.length >= 2)
    .sort((a, b) => b.evidence_ids.length - a.evidence_ids.length || a.indicator_value.localeCompare(b.indicator_value))
    .slice(0, 100)
    .map(entry => ({
      ...entry,
      cross_source: entry.sources.length > 1,
      reason: `Shared ${entry.indicator_type} '${entry.indicator_value}' observed across ${entry.evidence_ids.length} verified evidence items (${entry.sources.join(', ')}).`,
    }));
}
