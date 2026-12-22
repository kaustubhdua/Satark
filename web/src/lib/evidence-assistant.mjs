/**
 * SATARK evidence assistant: a local, source-linked investigation workflow.
 *
 *   ingest -> understand -> index -> ask / summarise -> structured report -> human approval -> evaluation
 *
 * Nothing here sends evidence anywhere and no generative model is used. Every statement the assistant makes about
 * the evidence is an exact quotation (a "citation" = document id + character range), or a value (amount, link,
 * phone number...) lifted from a quoted sentence. That makes every claim checkable and the whole workflow testable.
 * Guidance that is NOT drawn from the evidence is labelled as guidance and carries no citation.
 */

export const LIMITS = Object.freeze({
  maxDocuments: 40,
  maxDocumentChars: 400_000,
  maxTotalChars: 2_000_000,
  maxSentenceChars: 600,
  maxChunkChars: 450,
  maxQuestionChars: 300,
});

// ---------------------------------------------------------------------------------------------------------------
// Text helpers
// ---------------------------------------------------------------------------------------------------------------

const STOPWORDS = new Set(('a an the and or but if then of to in on at by for from with about as is are was were be been being do does did ' +
  'it its this that these those i you he she we they them his her our your their my me what which who whom whose when where why how ' +
  'there here any all some can could should would will shall may might must not no yes than so such also into over under after before ' +
  'tell show give list find say said please').split(/\s+/));

const SYNONYMS = {
  money: ['rs', 'rupee', 'amount', 'inr', '₹', 'paid', 'transfer', 'payment', 'deposit', 'lost'],
  amount: ['rs', 'rupee', 'inr', '₹', 'paid', 'transfer', 'payment', 'deposit'],
  pay: ['paid', 'transfer', 'sent', 'payment', 'deposit', 'send'],
  paid: ['pay', 'transfer', 'sent', 'payment', 'deposit'],
  lost: ['paid', 'transfer', 'debit', 'sent', 'rs', '₹'],
  call: ['phone', 'caller', 'called', 'number', 'mobile'],
  phone: ['call', 'caller', 'mobile', 'number'],
  link: ['url', 'http', 'https', 'website', 'click', 'site'],
  website: ['link', 'url', 'site', 'http'],
  scammer: ['caller', 'sender', 'fraudster', 'suspect', 'impersonat'],
  claim: ['pretend', 'impersonat', 'said', 'identif', 'introduc', 'officer', 'inspector', 'branch', 'department', 'manager', 'executive'],
  pretend: ['claim', 'impersonat', 'posed', 'officer', 'inspector', 'branch', 'department', 'manager', 'executive', 'representative'],
  caller: ['call', 'phone', 'sender'],
  threaten: ['arrest', 'block', 'freeze', 'legal', 'warrant', 'suspend'],
  ask: ['request', 'demand', 'told', 'asked'],
  install: ['download', 'apk', 'app', 'anydesk', 'teamviewer'],
};

const stem = (word) => {
  if (word.length > 5 && word.endsWith('ing')) return word.slice(0, -3);
  if (word.length > 4 && word.endsWith('ed')) return word.slice(0, -2);
  if (word.length > 4 && word.endsWith('es')) return word.slice(0, -2);
  if (word.length > 3 && word.endsWith('s') && !word.endsWith('ss')) return word.slice(0, -1);
  return word;
};

export function tokenize(text) {
  const words = String(text ?? '').normalize('NFKC').toLowerCase().match(/[\p{L}\p{N}₹]+/gu) || [];
  return words.map(stem);
}

const contentTokens = (text) => tokenize(text).filter((token) => token.length > 1 && !STOPWORDS.has(token));

const clean = (text) => String(text ?? '').replace(/\u0000/g, '').replace(/\r\n?/g, '\n');

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function canonicalJson(value) {
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map((key) => JSON.stringify(key) + ':' + canonicalJson(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}

export const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/** Sentence-like units with character offsets into `text`. Each line is its own unit boundary. */
export function splitSentences(text) {
  // Mask dots that do not end a sentence (decimals, abbreviations, domains) with a same-length placeholder.
  const masked = text
    .replace(/\b(Rs|No|Mr|Mrs|Ms|Dr|vs|St|approx|ref|Ref)\.(?=\s)/g, (m) => m.slice(0, -1) + '\u0001')
    .replace(/\.(?=\S)/g, '\u0001');
  const out = [];
  const pattern = /[^\n]+/g;
  let line;
  while ((line = pattern.exec(masked))) {
    const lineStart = line.index;
    const body = line[0];
    // Equivalent to /[^.!?]+(?:[.!?]+(?=\s|$)|$)/g, but linear: that regex retries from every start of a long
    // run of ordinary characters when the run is followed by "!x", which is quadratic on a hostile one-line file.
    const n = body.length;
    const isStop = (c) => c === '.' || c === '!' || c === '?';
    const pieces = [];
    for (let i = 0; i < n;) {
      if (isStop(body[i])) { i += 1; continue; }
      let j = i; while (j < n && !isStop(body[j])) j += 1;
      let k = j; while (k < n && isStop(body[k])) k += 1;
      const end = j === n ? n : (k === n || /\s/.test(body[k]) ? k : -1);
      if (end < 0) { i = k; continue; }
      pieces.push({ index: i, raw: body.slice(i, end) });
      i = end;
    }
    for (const m of pieces) {
      const raw = m.raw;
      const lead = raw.length - raw.trimStart().length;
      const trimmed = raw.trim();
      if (trimmed.length < 3) continue;
      let start = lineStart + m.index + lead;
      let end = start + trimmed.length;
      // Over-long units (logs, minified text) are cut so a citation stays short and readable.
      while (end - start > LIMITS.maxSentenceChars) {
        out.push({ start, end: start + LIMITS.maxSentenceChars });
        start += LIMITS.maxSentenceChars;
      }
      if (end - start >= 3) out.push({ start, end });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// Entities
// ---------------------------------------------------------------------------------------------------------------

const ENTITY_PATTERNS = {
  url: /https?:\/\/[^\s<>"')\]]+/gi,
  email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g,
  upi: /(?<![A-Za-z0-9._%+-])[a-z0-9._-]{2,}@[a-z]{2,15}\b(?!\.[A-Za-z])/gi,
  phone: /(?<![\d.])(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)|(?<![\d.])\+\d{1,3}[\s-]?\d{6,12}(?!\d)/g,
  ip: /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/g,
  amount: /(?:₹|Rs\.?|INR)\s?\d[\d,]{0,30}(?:\.\d{1,12})?(?:\s?(?:lakh|crore))?|\b\d[\d,]{0,30}(?:\.\d{1,12})?\s?(?:rupees|lakh|crore)\b/gi,
  date: /\b\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?\b|\b\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}(?:,?\s+\d{1,2}:\d{2}(?::\d{2})?\s?(?:am|pm)?)?|\b\d{1,2}\s(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?,?\s\d{4}(?:,?\s+\d{1,2}:\d{2}\s?(?:am|pm)?)?|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?\s\d{1,2},?\s\d{4}(?:,?\s+\d{1,2}:\d{2}\s?(?:am|pm)?)?/gi,
};
export const ENTITY_TYPES = Object.keys(ENTITY_PATTERNS);

// Government and bank identifiers that should be masked before a report is shared.
const SENSITIVE_PATTERNS = {
  aadhaar: /(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)/g,
  pan: /\b[A-Z]{5}\d{4}[A-Z]\b/g,
  card: /(?<!\d)(?:\d[ -]?){15}\d(?!\d)/g,
};

/** Entities found in a text span: [{ type, value, start, end }] with offsets relative to the span. */
export function findEntities(text, types = ENTITY_TYPES) {
  const out = [];
  const taken = [];
  const overlaps = (s, e) => taken.some(([ts, te]) => s < te && e > ts);
  for (const type of types) {
    const pattern = new RegExp(ENTITY_PATTERNS[type].source, ENTITY_PATTERNS[type].flags);
    let m;
    while ((m = pattern.exec(text))) {
      let value = m[0];
      if (type === 'url') { let cut = value.length; while (cut > 0 && '.,;:!?'.includes(value[cut - 1])) cut -= 1; value = value.slice(0, cut); }
      const start = m.index; const end = start + value.length;
      if (type === 'upi' && /@[^@]*\./.test(text.slice(start, end + 3))) continue;
      if (type === 'phone' && overlaps(start, end) && taken.some(([ts, te, tt]) => tt === 'amount' || tt === 'date')) continue;
      if (type !== 'url' && (type === 'email' || type === 'upi' || type === 'phone' || type === 'ip')
          && taken.some(([ts, te, tt]) => tt === 'url' && start >= ts && end <= te)) continue;
      out.push({ type, value: value.trim(), start, end });
      taken.push([start, end, type]);
    }
  }
  return out.sort((a, b) => a.start - b.start);
}

/** Identity of an entity for de-duplication: phone numbers compare by their last ten digits. */
export function entityKey(e) {
  if (e.type === 'phone') return 'phone:' + e.value.replace(/\D/g, '').slice(-10);
  if (e.type === 'url' || e.type === 'email' || e.type === 'upi') return e.type + ':' + e.value.toLowerCase();
  return e.type + ':' + e.value.toLowerCase().replace(/[\s,]/g, '');
}

export function maskSensitive(text) {
  let result = String(text);
  const found = [];
  for (const [kind, source] of Object.entries(SENSITIVE_PATTERNS)) {
    result = result.replace(new RegExp(source.source, source.flags), (m) => {
      const digits = m.replace(/\D/g, '');
      if (kind === 'card' && !luhn(digits)) return m;
      found.push(kind);
      return kind === 'pan' ? m.slice(0, 2) + '•••••' + m.slice(-2) : '•••• •••• ' + digits.slice(-4);
    });
  }
  return { text: result, found: [...new Set(found)] };
}

function luhn(digits) {
  if (digits.length < 13) return false;
  let sum = 0; let alt = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = Number(digits[i]);
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n; alt = !alt;
  }
  return sum % 10 === 0;
}

const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

/** Best-effort date parsing; day-first for numeric dates (Indian convention). Returns ms since epoch or null. */
export function parseLooseDate(value) {
  const s = String(value).trim();
  let m = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?$/.exec(s);
  if (m) return Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0));
  m = /^(\d{1,2})[/.-](\d{1,2})[/.-](\d{2,4})(?:,?\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s?(am|pm)?)?$/i.exec(s);
  if (m) {
    let year = +m[3]; if (year < 100) year += 2000;
    let hour = +(m[4] || 0); const ap = (m[7] || '').toLowerCase();
    if (ap === 'pm' && hour < 12) hour += 12; if (ap === 'am' && hour === 12) hour = 0;
    if (+m[2] > 12 || +m[1] > 31) return null;
    return Date.UTC(year, +m[2] - 1, +m[1], hour, +(m[5] || 0), +(m[6] || 0));
  }
  m = /^(\d{1,2})\s([A-Za-z]{3,9})\.?,?\s(\d{4})(?:,?\s+(\d{1,2}):(\d{2})\s?(am|pm)?)?$/i.exec(s)
    || /^([A-Za-z]{3,9})\.?\s(\d{1,2}),?\s(\d{4})(?:,?\s+(\d{1,2}):(\d{2})\s?(am|pm)?)?$/i.exec(s);
  if (m) {
    const dayFirst = /^\d/.test(s);
    const day = dayFirst ? +m[1] : +m[2]; const month = MONTHS[(dayFirst ? m[2] : m[1]).slice(0, 3).toLowerCase()];
    if (month === undefined) return null;
    let hour = +(m[4] || 0); const ap = (m[6] || '').toLowerCase();
    if (ap === 'pm' && hour < 12) hour += 12; if (ap === 'am' && hour === 12) hour = 0;
    return Date.UTC(+m[3], month, day, hour, +(m[5] || 0));
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
// Ingestion
// ---------------------------------------------------------------------------------------------------------------

const MAX_CSV_COLUMNS = 256;
const MAX_KEY_PREFIX_CHARS = 120;

function csvToLines(text) {
  const rows = []; let row = []; let field = ''; let quoted = false;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (quoted) { if (c === '"') { if (text[i + 1] === '"') { field += '"'; i += 1; } else quoted = false; } else field += c; }
    else if (c === '"') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n') { row.push(field); rows.push(row); row = []; field = ''; }
    else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  // A small upload must not multiply into a huge document: columns are capped and output stops at the document limit.
  const head = (rows.shift() || []).slice(0, MAX_CSV_COLUMNS);
  const lines = []; let size = 0;
  for (const r of rows) {
    if (!r.some((cell) => cell.trim())) continue;
    const line = head.map((h, i) => `${(h || 'col' + i).trim().slice(0, MAX_KEY_PREFIX_CHARS)}: ${(r[i] ?? '').trim()}`).join('; ');
    lines.push(line); size += line.length + 1;
    if (size > LIMITS.maxDocumentChars) break;
  }
  return lines.join('\n').slice(0, LIMITS.maxDocumentChars);
}

function jsonToLines(text) {
  const data = JSON.parse(text);
  const records = Array.isArray(data) ? data : [data];
  const out = []; let size = 0;
  // Iterative depth-first walk (no stack overflow on deep input); key prefixes and total output are capped so a
  // single long key repeated over thousands of leaves cannot balloon into gigabytes.
  for (const record of records) {
    const leaves = [];
    const stack = [[record, '']];
    while (stack.length && size <= LIMITS.maxDocumentChars) {
      const [value, prefix] = stack.pop();
      if (value === null || typeof value !== 'object') { const leaf = `${prefix}: ${value}`; leaves.push(leaf); size += leaf.length + 2; continue; }
      const entries = Object.entries(value);
      for (let i = entries.length - 1; i >= 0; i -= 1) {
        const [k, v] = entries[i];
        stack.push([v, (prefix ? `${prefix}.${k}` : k).slice(0, MAX_KEY_PREFIX_CHARS)]);
      }
    }
    out.push(leaves.join('; '));
    if (size > LIMITS.maxDocumentChars) break;
  }
  return out.join('\n').slice(0, LIMITS.maxDocumentChars);
}

function emlToText(raw) {
  const split = raw.search(/\n\n/);
  const head = split >= 0 ? raw.slice(0, split) : raw;
  const body = split >= 0 ? raw.slice(split + 2) : '';
  const unfolded = head.replace(/\n[ \t]+/g, ' ');
  const want = ['from', 'to', 'reply-to', 'return-path', 'date', 'subject', 'authentication-results', 'received-spf'];
  const lines = unfolded.split('\n').map((l) => /^([A-Za-z-]+):\s*(.*)$/.exec(l)).filter(Boolean)
    .filter((m) => want.includes(m[1].toLowerCase())).map((m) => `${m[1]}: ${m[2]}`);
  return lines.join('\n') + '\n' + body.trim();
}

/**
 * Turns uploaded or pasted items into evidence documents. Each item: { name, text, kind? }.
 * Returns { documents, skipped } where skipped explains anything that could not be used.
 */
export async function ingestEvidence(inputs) {
  const documents = []; const skipped = [];
  let total = 0;
  for (const input of Array.isArray(inputs) ? inputs : []) {
    const name = String(input?.name || 'untitled').slice(0, 120);
    if (documents.length >= LIMITS.maxDocuments) { skipped.push({ name, reason: `Only ${LIMITS.maxDocuments} documents can be used at once.` }); continue; }
    let raw = clean(input?.text);
    if (!raw.trim()) { skipped.push({ name, reason: 'The file is empty or has no readable text.' }); continue; }
    if (raw.length > LIMITS.maxDocumentChars) raw = raw.slice(0, LIMITS.maxDocumentChars);
    if (total + raw.length > LIMITS.maxTotalChars) { skipped.push({ name, reason: 'The combined evidence is too large.' }); continue; }
    const sha256 = await sha256Hex(raw);
    if (documents.some((d) => d.sha256 === sha256)) { skipped.push({ name, reason: 'Duplicate of a document already added.' }); continue; }
    let text = raw; let format = 'text';
    const lower = name.toLowerCase();
    const looksJson = /^\s*[[{]/.test(raw) && !/\.(txt|log|eml)$/.test(lower);
    try {
      if (lower.endsWith('.json') || looksJson) { text = jsonToLines(raw); format = 'json'; }
      else if (lower.endsWith('.csv')) { text = csvToLines(raw); format = 'csv'; }
      else if (lower.endsWith('.eml') || /^(?:from|received|return-path|mime-version|delivered-to):/im.test(raw.slice(0, 600))) { text = emlToText(raw); format = 'eml'; }
    } catch {
      skipped.push({ name, reason: 'It looked structured but could not be read, so it was added as plain text.' });
      text = raw; format = 'text';
    }
    total += raw.length;
    const id = 'E' + (documents.length + 1);
    documents.push({ id, name, format, text, sha256, chars: text.length });
  }
  return { documents, skipped };
}

// ---------------------------------------------------------------------------------------------------------------
// Document understanding
// ---------------------------------------------------------------------------------------------------------------

const RISK_TERMS = /\b(otp|pin|cvv|password|passcode|urgent|immediately|blocked|suspend|freeze|kyc|arrest|warrant|police|cbi|customs|courier|parcel|narcotic|lottery|prize|refund|fee|deposit|transfer|upi|qr|apk|anydesk|teamviewer|remote|screen|share|verify|link|click|do not (?:tell|share|disconnect)|digital arrest|investment|crypto|guaranteed|returns?|loan|processing)\b/gi;

export function classifyDocument(doc) {
  const text = doc.text;
  const lines = text.split('\n').filter((l) => l.trim());
  if (doc.format === 'eml' || /^(from|subject):/im.test(text.slice(0, 400))) return 'email';
  if (doc.format === 'csv' || doc.format === 'json') {
    return /\b(debit|credit|balance|ref(?:erence)?|utr|upi)\b/i.test(text.slice(0, 2000)) ? 'bank record' : 'structured data';
  }
  const chat = lines.filter((l) => /^\[?\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4},?\s+\d{1,2}:\d{2}/.test(l)).length;
  if (lines.length >= 3 && chat / lines.length > 0.5) return 'chat export';
  const bank = lines.filter((l) => /\b(debit|credit|dr|cr|upi|neft|imps|rtgs|utr|balance)\b/i.test(l) && /\d[\d,]{0,30}\.\d{2}|\bRs\.?\s?\d|₹/.test(l)).length;
  if (lines.length >= 3 && bank / lines.length > 0.4) return 'bank record';
  const logs = lines.filter((l) => /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}/.test(l)).length;
  if (lines.length >= 3 && logs / lines.length > 0.5) return 'log';
  if (text.length < 500 && lines.length <= 4) return 'message';
  return 'note';
}

/** Per-document understanding: type, entities with counts, dates, and a sensitive-data warning. */
export function understandDocument(doc) {
  const entities = findEntities(doc.text);
  const counts = {};
  for (const e of entities) {
    const bucket = (counts[e.type] ||= new Map());
    const key = entityKey(e);
    const entry = bucket.get(key) || { value: e.value, count: 0, first: e.start };
    entry.count += 1; bucket.set(key, entry);
  }
  const byType = Object.fromEntries(Object.entries(counts).map(([type, map]) => [type, [...map.values()].sort((a, b) => a.first - b.first)]));
  const times = entities.filter((e) => e.type === 'date').map((e) => parseLooseDate(e.value)).filter((v) => v !== null);
  return {
    type: classifyDocument(doc),
    entities: byType,
    firstDate: times.length ? Math.min(...times) : null,
    lastDate: times.length ? Math.max(...times) : null,
    sensitive: maskSensitive(doc.text).found,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Index and retrieval (BM25 over chunks, then sentences)
// ---------------------------------------------------------------------------------------------------------------

export function buildIndex(documents) {
  const units = []; // sentences
  const chunks = [];
  for (const doc of documents) {
    const sentences = splitSentences(doc.text).map((s, i) => ({
      doc: doc.id, start: s.start, end: s.end, text: doc.text.slice(s.start, s.end), i, tokens: tokenize(doc.text.slice(s.start, s.end)),
    }));
    units.push(...sentences);
    let current = [];
    const flush = () => {
      if (!current.length) return;
      const first = current[0]; const last = current[current.length - 1];
      chunks.push({ id: `${doc.id}#${chunks.length}`, doc: doc.id, start: first.start, end: last.end, sentences: current, tokens: current.flatMap((s) => s.tokens) });
      current = [];
    };
    let size = 0;
    for (const sentence of sentences) {
      if (size + sentence.text.length > LIMITS.maxChunkChars && current.length) { flush(); size = 0; }
      current.push(sentence); size += sentence.text.length;
    }
    flush();
  }
  const df = new Map();
  for (const chunk of chunks) for (const token of new Set(chunk.tokens)) df.set(token, (df.get(token) || 0) + 1);
  const avgLen = chunks.reduce((n, c) => n + c.tokens.length, 0) / Math.max(1, chunks.length);
  return { documents, units, chunks, df, avgLen, N: chunks.length };
}

function bm25(index, queryTokens, tokens) {
  const k1 = 1.4; const b = 0.75;
  const tf = new Map();
  for (const t of tokens) tf.set(t, (tf.get(t) || 0) + 1);
  let score = 0;
  for (const q of new Set(queryTokens)) {
    const f = tf.get(q); if (!f) continue;
    const n = index.df.get(q) || 0;
    const idf = Math.log(1 + (index.N - n + 0.5) / (n + 0.5));
    score += idf * (f * (k1 + 1)) / (f + k1 * (1 - b + b * tokens.length / Math.max(1, index.avgLen)));
  }
  return score;
}

/** Query terms grouped by original word, each with its synonyms: a group is "matched" when any member appears. */
export function queryGroups(question) {
  const words = [...new Set(contentTokens(question))];
  return words.map((w) => ({ word: w, any: [w, ...(SYNONYMS[w] || []).map(stem)] }));
}

export function search(index, question, k = 5) {
  const groups = queryGroups(question);
  const all = [...new Set(groups.flatMap((g) => g.any))];
  const ranked = index.chunks.map((chunk) => ({ chunk, score: bm25(index, all, chunk.tokens) })).filter((r) => r.score > 0)
    .sort((a, b) => b.score - a.score).slice(0, k);
  return { groups, ranked };
}

const citeOf = (unit) => ({ doc: unit.doc, start: unit.start, end: unit.end });

export function quoteOf(cite, documents) {
  const doc = documents.find((d) => d.id === cite.doc);
  return doc ? doc.text.slice(cite.start, cite.end) : '';
}

export function lineOf(cite, documents) {
  const doc = documents.find((d) => d.id === cite.doc);
  return doc ? doc.text.slice(0, cite.start).split('\n').length : 0;
}

export const citeLabel = (cite, documents) => `${cite.doc} · line ${lineOf(cite, documents)}`;

// ---------------------------------------------------------------------------------------------------------------
// Question answering
// ---------------------------------------------------------------------------------------------------------------

function questionKind(question) {
  const q = question.toLowerCase();
  if (/\bhow much\b|\bamount\b|\bhow many rupees\b|\bcost\b|\bloss\b|\blost\b|\bpaid\b|\btotal\b/.test(q)) return 'amount';
  if (/^\s*when\b|\bwhat (?:time|date|day)\b|\bwhich (?:date|day)\b|\bhow long ago\b/.test(q)) return 'date';
  if (/\b(?:which|what)\s+(?:link|url|website|site|domain)s?\b|\bwhere (?:did|was|were).*\bclick/.test(q)) return 'url';
  if (/\b(?:which|what)\s+(?:upi|vpa)\b/.test(q)) return 'upi';
  if (/\b(?:which|what)\s+(?:phone|mobile|number)s?\b|\bwho called\b|\bcalled from\b/.test(q)) return 'phone';
  if (/\b(?:which|what)\s+e-?mail\b|\bsender'?s? e-?mail\b/.test(q)) return 'email';
  return 'general';
}

const ABSTAIN_TEXT = 'The evidence you added does not answer this. Add the relevant message, file or record, or rephrase the question.';

/**
 * Answers a question from the evidence only. Returns an answer with citations, or abstains.
 * { status: 'answered' | 'abstained', kind, text, items: [{ text, cite, quote }], retrieved: [chunk ids] }
 */
export function answerQuestion(index, question) {
  const q = String(question ?? '').slice(0, LIMITS.maxQuestionChars).trim();
  const kind = questionKind(q);
  const base = { question: q, kind, retrieved: [] };
  if (!q || !index.chunks.length) return { ...base, status: 'abstained', text: ABSTAIN_TEXT, items: [] };
  const { groups, ranked } = search(index, q, 4);
  base.retrieved = ranked.map((r) => r.chunk.id);
  if (!ranked.length || !groups.length) return { ...base, status: 'abstained', text: ABSTAIN_TEXT, items: [] };
  const all = [...new Set(groups.flatMap((g) => g.any))];
  // Rank sentences inside the retrieved chunks.
  const candidates = ranked.flatMap((r) => r.chunk.sentences).map((s) => {
    const present = new Set(s.tokens);
    const matched = groups.filter((g) => g.any.some((t) => present.has(t))).length;
    return { sentence: s, matched, coverage: matched / groups.length, score: bm25(index, all, s.tokens) + matched * 2 };
  }).filter((c) => c.matched > 0).sort((a, b) => b.score - a.score);
  const need = groups.length <= 2 ? 1 : 0.5;
  const best = candidates[0];
  const enough = (c) => (need === 1 ? c.matched >= 1 : c.coverage >= need);
  const typed = kind !== 'general';
  const pool = candidates.filter((c) => enough(c) || (typed && c.matched >= 1));
  if (!best || !pool.length) return { ...base, status: 'abstained', text: ABSTAIN_TEXT, items: [] };

  if (typed) {
    const seen = new Set(); const items = [];
    for (const c of pool.slice(0, 8)) {
      for (const e of findEntities(c.sentence.text, [kind])) {
        const key = entityKey(e);
        if (seen.has(key)) continue; seen.add(key);
        const cite = citeOf(c.sentence);
        items.push({ text: e.value, cite, quote: c.sentence.text });
        if (items.length >= 6) break;
      }
      if (items.length >= 6) break;
    }
    if (!items.length) return { ...base, status: 'abstained', text: ABSTAIN_TEXT, items: [] };
    const label = { amount: 'Amounts', date: 'Dates and times', url: 'Links', upi: 'UPI IDs', phone: 'Phone numbers', email: 'Email addresses' }[kind];
    return { ...base, status: 'answered', text: `${label} in the evidence: ` + items.map((i) => i.text).join('; ') + '.', items };
  }
  const items = []; const used = new Set();
  for (const c of pool) {
    const key = c.sentence.doc + ':' + c.sentence.start;
    if (used.has(key)) continue; used.add(key);
    items.push({ text: c.sentence.text, cite: citeOf(c.sentence), quote: c.sentence.text });
    if (items.length >= 3) break;
  }
  return { ...base, status: 'answered', text: items.map((i) => `“${i.text}”`).join(' '), items };
}

// ---------------------------------------------------------------------------------------------------------------
// Summaries
// ---------------------------------------------------------------------------------------------------------------

function salience(sentence, position, total) {
  const entities = findEntities(sentence.text).filter((e) => e.type !== 'date').length;
  const risk = (sentence.text.match(RISK_TERMS) || []).length;
  const length = sentence.text.length;
  return entities * 1.2 + risk * 2 + (position === 0 ? 1.5 : 0) + (length < 25 ? -2 : 0) + (length > 400 ? -1.5 : 0) + (position === total - 1 ? 0.3 : 0);
}

/** Source-linked extractive summary: the most informative quoted sentences, in document order. */
export function summarize(index, { perDocument = 3, overall = 6 } = {}) {
  const byDoc = index.documents.map((doc) => {
    const sentences = index.units.filter((u) => u.doc === doc.id);
    const scored = sentences.map((s, i) => ({ s, score: salience(s, i, sentences.length) })).sort((a, b) => b.score - a.score);
    const picked = scored.slice(0, perDocument).filter((p) => p.score > 0).sort((a, b) => a.s.start - b.s.start);
    return { doc: doc.id, items: picked.map((p) => ({ text: p.s.text, cite: citeOf(p.s), score: p.score })) };
  });
  const flat = byDoc.flatMap((d) => d.items).sort((a, b) => b.score - a.score).slice(0, overall)
    .sort((a, b) => (a.cite.doc === b.cite.doc ? a.cite.start - b.cite.start : a.cite.doc.localeCompare(b.cite.doc, 'en', { numeric: true })));
  return { overall: flat, byDocument: byDoc };
}

// ---------------------------------------------------------------------------------------------------------------
// Structured report
// ---------------------------------------------------------------------------------------------------------------

const GUIDANCE = {
  money: 'If money was sent, call your bank at once and report it on the national cybercrime helpline 1930 or at cybercrime.gov.in; the sooner it is reported, the likelier it can be frozen.',
  upi: 'Report the UPI ID to your bank and the UPI app, and block further payments to it.',
  phone: 'Report the phone numbers at sancharsaathi.gov.in (Chakshu) and stop answering calls from them.',
  url: 'Do not open the links again. Report them to cybercrime.gov.in and keep screenshots as evidence.',
  remote: 'If a screen-sharing or remote-access app was installed, uninstall it, disconnect the phone from the internet and change banking passwords from another device.',
  sensitive: 'The evidence contains identity or card numbers. Mask them before sharing this report outside the investigation.',
  general: 'Keep the original files unchanged. This report is a summary; the original evidence is the record.',
};

let counter = 0;
const nextId = (prefix) => `${prefix}${(counter += 1).toString(36)}`;

/**
 * Builds a draft report. Evidence items quote the documents and carry citations; guidance items carry none.
 * `assess(text)` may be passed to add SATARK's own automated check of each document (the page passes analyzeLocally).
 */
/** @param {{ title?: string, documents: any[], index?: any, questions?: any[], assess?: ((text: string) => any) | null, now?: () => Date }} options */
export function buildReport({ title = 'Investigation report', documents, index = buildIndex(documents), questions = [], assess = null, now = () => new Date() }) {
  const understood = documents.map((d) => ({ doc: d, info: understandDocument(d) }));
  const summary = summarize(index);
  const sections = [];
  const item = (text, cites, kind = 'evidence') => ({ id: nextId('i'), text, cites, kind, approved: null, edited: false });

  sections.push({
    id: 'overview', title: 'Evidence reviewed',
    items: understood.map(({ doc, info }) => item(
      `${doc.name} (${info.type}, ${doc.chars.toLocaleString('en-US')} characters, SHA-256 ${doc.sha256.slice(0, 12)}…).`,
      [{ doc: doc.id, start: 0, end: Math.min(doc.text.length, 80) }])),
  });

  sections.push({
    id: 'findings', title: 'Key findings',
    items: summary.overall.map((s) => item(s.text, [s.cite])),
  });

  const dated = [];
  for (const unit of index.units) {
    const ent = findEntities(unit.text, ['date'])[0];
    const when = ent ? parseLooseDate(ent.value) : null;
    if (when !== null) dated.push({ when, unit });
  }
  dated.sort((a, b) => a.when - b.when || a.unit.start - b.unit.start);
  sections.push({
    id: 'timeline', title: 'Timeline',
    items: dated.slice(0, 40).map(({ when, unit }) => item(`${new Date(when).toISOString().replace('T', ' ').slice(0, 16)} UTC — ${unit.text}`, [citeOf(unit)])),
  });

  const indicatorItems = [];
  const totals = {};
  for (const { doc, info } of understood) {
    for (const type of ['url', 'phone', 'upi', 'email', 'ip', 'amount']) {
      for (const e of info.entities[type] || []) {
        const key = entityKey({ type, value: e.value });
        const cur = totals[key] || (totals[key] = { type, value: e.value, count: 0, docs: new Set(), first: { doc: doc.id, start: e.first } });
        cur.count += e.count; cur.docs.add(doc.id);
      }
    }
  }
  const label = { url: 'Link', phone: 'Phone number', upi: 'UPI ID', email: 'Email address', ip: 'IP address', amount: 'Amount' };
  for (const t of Object.values(totals).sort((a, b) => b.count - a.count).slice(0, 40)) {
    const doc = documents.find((d) => d.id === t.first.doc);
    const unit = index.units.find((u) => u.doc === doc.id && t.first.start >= u.start && t.first.start < u.end) || { doc: doc.id, start: t.first.start, end: Math.min(doc.text.length, t.first.start + 1) };
    indicatorItems.push(item(`${label[t.type]}: ${t.value} — appears ${t.count}× in ${[...t.docs].join(', ')}.`, [citeOf(unit)]));
  }
  sections.push({ id: 'indicators', title: 'Links, numbers and accounts mentioned', items: indicatorItems });

  if (typeof assess === 'function') {
    const checks = [];
    for (const doc of documents) {
      let result = null;
      try { result = assess(doc.text.slice(0, 20000)); } catch { result = null; }
      if (!result) continue;
      const signs = (result.deterministic_signals || []).slice(0, 4).join('; ') || 'no specific warning signs';
      checks.push(item(`SATARK’s automated check of ${doc.name}: risk score ${result.risk_score ?? '—'}/100 (${signs}). This is an automated hint, not a finding of fact.`,
        [{ doc: doc.id, start: 0, end: Math.min(doc.text.length, 80) }]));
    }
    sections.push({ id: 'automated', title: 'Automated checks', items: checks });
  }

  if (questions.length) {
    sections.push({
      id: 'qa', title: 'Investigation questions',
      items: questions.map((a) => a.status === 'answered'
        ? item(`Q: ${a.question} — A: ${a.text}`, a.items.map((i) => i.cite))
        : item(`Q: ${a.question} — The evidence does not answer this yet.`, [], 'gap')),
    });
  }

  const all = understood.flatMap(({ info }) => Object.keys(info.entities));
  const gaps = [];
  if (!all.includes('date')) gaps.push('No dates or times were found, so the order of events cannot be built.');
  if (!all.includes('amount')) gaps.push('No money amounts were found. If money was lost, add the bank or UPI statement.');
  if (!all.some((t) => ['phone', 'upi', 'email', 'url'].includes(t))) gaps.push('No phone numbers, UPI IDs, emails or links were found to identify who was involved.');
  if (documents.length < 2) gaps.push('Only one document was added; a second source (for example the bank record) would let the findings be cross-checked.');
  sections.push({ id: 'gaps', title: 'Open questions', items: gaps.map((g) => item(g, [], 'gap')) });

  const guidance = [];
  const types = new Set(all);
  if (types.has('amount') || /\b(transfer|paid|debit)/i.test(documents.map((d) => d.text).join(' '))) guidance.push(item(GUIDANCE.money, [], 'guidance'));
  if (types.has('upi')) guidance.push(item(GUIDANCE.upi, [], 'guidance'));
  if (types.has('phone')) guidance.push(item(GUIDANCE.phone, [], 'guidance'));
  if (types.has('url')) guidance.push(item(GUIDANCE.url, [], 'guidance'));
  if (/\b(anydesk|teamviewer|quicksupport|screen\s?shar|apk)\b/i.test(documents.map((d) => d.text).join(' '))) guidance.push(item(GUIDANCE.remote, [], 'guidance'));
  if (understood.some(({ info }) => info.sensitive.length)) guidance.push(item(GUIDANCE.sensitive, [], 'guidance'));
  guidance.push(item(GUIDANCE.general, [], 'guidance'));
  sections.push({ id: 'actions', title: 'Suggested next steps (guidance, not from the evidence)', items: guidance });

  return {
    id: nextId('r'), title, created_at: now().toISOString(), status: 'draft',
    documents: documents.map((d) => ({ id: d.id, name: d.name, sha256: d.sha256 })),
    sections: sections.filter((s) => s.items.length || s.id === 'gaps'),
    audit: [{ at: now().toISOString(), who: 'assistant', action: 'draft_created', detail: `${documents.length} documents` }],
    approval: null,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Human approval
// ---------------------------------------------------------------------------------------------------------------

export async function reportContentHash(report) {
  return sha256Hex(canonicalJson({ title: report.title, documents: report.documents, sections: report.sections.map((s) => ({ id: s.id, title: s.title, items: s.items.filter((i) => i.approved !== false).map((i) => ({ id: i.id, text: i.text, cites: i.cites, kind: i.kind })) })) }));
}

const log = (report, who, action, detail = '', now = () => new Date()) => report.audit.push({ at: now().toISOString(), who, action, detail });

const cloneReport = (report) => structuredClone(report);
const findItem = (report, itemId) => report.sections.flatMap((s) => s.items).find((i) => i.id === itemId);

export function submitForReview(report, who, now) {
  if (report.status === 'approved') throw new Error('This report is already approved.');
  const next = cloneReport(report); next.status = 'in_review'; log(next, who || 'author', 'submitted_for_review', '', now); return next;
}

export function reviewItem(report, itemId, decision, reviewer, now) {
  if (!String(reviewer || '').trim()) throw new Error('A reviewer name is required.');
  if (!['approve', 'reject'].includes(decision)) throw new Error('Decision must be approve or reject.');
  if (report.status !== 'in_review') throw new Error('Submit the report for review first.');
  const next = cloneReport(report); const target = findItem(next, itemId);
  if (!target) throw new Error('That item does not exist.');
  target.approved = decision === 'approve'; log(next, reviewer.trim(), decision === 'approve' ? 'item_approved' : 'item_rejected', itemId, now); return next;
}

export function editItem(report, itemId, text, who, now) {
  if (report.status === 'approved') throw new Error('Approved reports cannot be edited; create a new version.');
  const next = cloneReport(report); const target = findItem(next, itemId);
  if (!target) throw new Error('That item does not exist.');
  const clipped = String(text).slice(0, 2000);
  if (!clipped.trim()) throw new Error('The text cannot be empty.');
  target.text = clipped; target.edited = true; target.approved = null;
  if (next.status === 'in_review') log(next, who || 'reviewer', 'item_edited', itemId, now); else log(next, who || 'author', 'item_edited', itemId, now);
  return next;
}

export function pendingItems(report) {
  return report.sections.flatMap((s) => s.items).filter((i) => i.approved === null);
}

export async function approveReport(report, reviewer, note = '', now = () => new Date()) {
  if (!String(reviewer || '').trim()) throw new Error('A reviewer name is required.');
  if (report.status !== 'in_review') throw new Error('Submit the report for review first.');
  const pending = pendingItems(report);
  if (pending.length) throw new Error(`${pending.length} item${pending.length === 1 ? ' is' : 's are'} still undecided.`);
  const next = cloneReport(report);
  next.status = 'approved';
  next.approval = { reviewer: reviewer.trim(), at: now().toISOString(), note: String(note).slice(0, 500), hash: await reportContentHash(next) };
  log(next, reviewer.trim(), 'report_approved', next.approval.hash.slice(0, 12), now);
  return next;
}

export function rejectReport(report, reviewer, note = '', now) {
  if (!String(reviewer || '').trim()) throw new Error('A reviewer name is required.');
  const next = cloneReport(report); next.status = 'rejected'; next.approval = null; log(next, reviewer.trim(), 'report_rejected', String(note).slice(0, 500), now); return next;
}

/** 'approved' only when the stored approval still matches the current content. */
export async function approvalState(report) {
  if (report.status !== 'approved' || !report.approval) return report.status;
  return (await reportContentHash(report)) === report.approval.hash ? 'approved' : 'changed_after_approval';
}

// ---------------------------------------------------------------------------------------------------------------
// Rendering (HTML is escaped; unapproved reports are watermarked)
// ---------------------------------------------------------------------------------------------------------------

/** Neutralise Markdown and HTML syntax in untrusted text: no links, images, raw HTML or new lines (headings, lists). */
export const escapeMarkdown = (value) => String(value ?? '').replace(/[\r\n\u2028\u2029]+/g, ' ').replace(/[\\`\[\]<>|]/g, '\\$&');

export function renderReportMarkdown(report, documents, { mask = true } = {}) {
  const safe = (t) => escapeMarkdown(mask ? maskSensitive(t).text : t);
  const lines = [`# ${safe(report.title)}`, '', `Status: ${escapeMarkdown(report.status).toUpperCase()}${report.approval ? ` — approved by ${safe(report.approval.reviewer)} on ${escapeMarkdown(report.approval.at)}` : ' — NOT APPROVED'}`, ''];
  for (const section of report.sections) {
    lines.push(`## ${safe(section.title)}`, '');
    const kept = section.items.filter((i) => i.approved !== false);
    if (!kept.length) lines.push('_Nothing recorded._', '');
    for (const i of kept) {
      const refs = i.cites.map((c) => `[${escapeMarkdown(citeLabel(c, documents))}]`).join(' ');
      lines.push(`- ${safe(i.text)}${i.edited ? ' _(edited by reviewer)_' : ''} ${refs}`.trimEnd());
    }
    lines.push('');
  }
  lines.push('## Sources', '', ...report.documents.map((d) => `- ${escapeMarkdown(d.id)}: ${safe(d.name)} (SHA-256 ${escapeMarkdown(d.sha256)})`));
  return lines.join('\n');
}

export function renderReportHtml(report, documents, { mask = true } = {}) {
  const safe = (t) => escapeHtml(mask ? maskSensitive(t).text : t);
  const approved = report.status === 'approved';
  const parts = [`<!doctype html><meta charset="utf-8"><title>${safe(report.title)}</title>`,
    '<style>body{font:15px/1.5 system-ui,sans-serif;max-width:820px;margin:2rem auto;padding:0 1rem;color:#111}h2{margin-top:1.6rem;border-bottom:1px solid #ccc}.draft{background:#fff3cd;border:1px solid #e0c36a;padding:.6rem .8rem;margin:1rem 0}.cite{color:#555;font-size:.85em}li{margin:.35rem 0}.edited{color:#8a4b00;font-size:.85em}</style>',
    `<h1>${safe(report.title)}</h1>`,
    approved ? `<p>Approved by ${safe(report.approval.reviewer)} on ${safe(report.approval.at)}. Content hash ${safe(report.approval.hash.slice(0, 16))}…</p>`
      : '<p class="draft"><strong>NOT APPROVED.</strong> This is a draft produced by an automated assistant and has not been signed off by a person.</p>'];
  for (const section of report.sections) {
    parts.push(`<h2>${safe(section.title)}</h2><ul>`);
    const kept = section.items.filter((i) => i.approved !== false);
    if (!kept.length) parts.push('<li><em>Nothing recorded.</em></li>');
    for (const i of kept) {
      const refs = i.cites.map((c) => `[${safe(citeLabel(c, documents))}]`).join(' ');
      parts.push(`<li>${safe(i.text)}${i.edited ? ' <span class="edited">(edited by reviewer)</span>' : ''} <span class="cite">${refs}</span></li>`);
    }
    parts.push('</ul>');
  }
  parts.push('<h2>Sources</h2><ul>', ...report.documents.map((d) => `<li>${safe(d.id)}: ${safe(d.name)} — SHA-256 ${safe(d.sha256)}</li>`), '</ul>');
  return parts.join('\n');
}

// ---------------------------------------------------------------------------------------------------------------
// Evaluation of generated answers and reports
// ---------------------------------------------------------------------------------------------------------------

export function citationValid(cite, documents) {
  const doc = documents.find((d) => d.id === cite?.doc);
  return Boolean(doc) && Number.isInteger(cite.start) && Number.isInteger(cite.end) && cite.start >= 0 && cite.end > cite.start && cite.end <= doc.text.length;
}

const normalise = (s) => String(s).toLowerCase().replace(/[\s,]+/g, ' ').replace(/[“”"']/g, '').trim();

/** Share of the answer’s numbers, links and identifiers that appear in the text it cites. */
export function groundedness(answer, documents) {
  if (answer.status !== 'answered') return 1;
  const cited = answer.items.map((i) => quoteOf(i.cite, documents)).join(' \n ');
  const claimed = findEntities(answer.text).filter((e) => e.type !== 'date' || /\d/.test(e.value));
  if (!claimed.length) {
    // Free-text answers are quotations: each quoted span must occur verbatim in its cited range.
    const spans = answer.items.map((i) => normalise(i.text));
    return spans.every((s, k) => normalise(quoteOf(answer.items[k].cite, documents)).includes(s)) ? 1 : 0;
  }
  const hay = normalise(cited);
  const hit = claimed.filter((e) => hay.includes(normalise(e.value))).length;
  return hit / claimed.length;
}

/**
 * Runs a set of known questions against the evidence and scores the assistant.
 * golden: [{ q, contains?: string[], abstain?: boolean, docs?: string[] }]
 */
export function evaluateAnswers(index, golden) {
  const rows = []; let reciprocal = 0; let hits = 0; let retrievable = 0;
  for (const g of golden) {
    const a = answerQuestion(index, g.q);
    const validCites = a.items.every((i) => citationValid(i.cite, index.documents));
    const ground = groundedness(a, index.documents);
    let correct;
    if (g.abstain) correct = a.status === 'abstained';
    else correct = a.status === 'answered' && (g.contains || []).every((needle) => normalise(a.text + ' ' + a.items.map((i) => i.quote).join(' ')).includes(normalise(needle)));
    if (!g.abstain && g.docs?.length) {
      retrievable += 1;
      const ranks = a.retrieved.map((id) => index.chunks.find((c) => c.id === id)?.doc);
      const first = ranks.findIndex((d) => g.docs.includes(d));
      if (first >= 0) { hits += 1; reciprocal += 1 / (first + 1); }
    }
    rows.push({ q: g.q, correct, status: a.status, validCites, groundedness: ground, answer: a.text });
  }
  const answerable = rows.filter((_, i) => !golden[i].abstain);
  const unanswerable = rows.filter((_, i) => golden[i].abstain);
  const rate = (arr, f) => (arr.length ? arr.filter(f).length / arr.length : null);
  return {
    questions: rows.length,
    answerAccuracy: rate(answerable, (r) => r.correct),
    abstentionAccuracy: rate(unanswerable, (r) => r.correct),
    citationValidity: rate(rows, (r) => r.validCites),
    meanGroundedness: rows.length ? rows.reduce((n, r) => n + r.groundedness, 0) / rows.length : null,
    retrievalHitRate: retrievable ? hits / retrievable : null,
    meanReciprocalRank: retrievable ? reciprocal / retrievable : null,
    rows,
  };
}

/** Checks a report: citations resolve, evidence items quote their source, and nothing evidence-like is uncited. */
export function evaluateReport(report, documents) {
  let evidence = 0; let uncited = 0; let cites = 0; let validCites = 0; let quoteChecks = 0; let quoteOk = 0;
  for (const section of report.sections) {
    for (const it of section.items) {
      for (const c of it.cites) { cites += 1; if (citationValid(c, documents)) validCites += 1; }
      if (it.kind !== 'evidence') continue;
      evidence += 1;
      if (!it.cites.length) uncited += 1;
      if (['findings', 'timeline'].includes(section.id) && it.cites.length === 1 && !it.edited) {
        quoteChecks += 1;
        if (normalise(it.text).includes(normalise(quoteOf(it.cites[0], documents)))) quoteOk += 1;
      }
    }
  }
  return {
    evidenceItems: evidence, uncitedEvidenceItems: uncited,
    citations: cites, citationValidity: cites ? validCites / cites : 1,
    quoteFaithfulness: quoteChecks ? quoteOk / quoteChecks : 1,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Built-in sample (entirely fictional) and its known questions
// ---------------------------------------------------------------------------------------------------------------

export const SAMPLE_EVIDENCE = [
  {
    name: 'sms-from-caller.txt',
    text: 'Dear customer, a parcel in your name has been held at Mumbai customs with illegal items. Call 98100 00123 within 2 hours or a warrant will be issued. Case ref CB-4471.',
  },
  {
    name: 'whatsapp-chat.txt',
    text: [
      '12/12/2026, 10:32 - Unknown (+91 98100 00123): This is Inspector Rao from the Cyber Crime Branch. Your Aadhaar was used to book a parcel with drugs.',
      '12/12/2026, 10:34 - Me: I never sent any parcel.',
      '12/12/2026, 10:36 - Unknown (+91 98100 00123): Stay on the video call. Do not tell your family or you will be arrested immediately.',
      '12/12/2026, 11:05 - Unknown (+91 98100 00123): To clear your name transfer Rs. 49,999 as a security deposit to verify@sampleupi. It will be refunded after verification.',
      '12/12/2026, 11:12 - Me: I have sent the money.',
      '12/12/2026, 11:30 - Unknown (+91 98100 00123): Now install the app from http://court-verify.example.test/app.apk to complete the verification.',
    ].join('\n'),
  },
  {
    name: 'bank-statement.csv',
    text: 'Date,Description,Debit,Credit,Balance\n12/12/2026,UPI/verify@sampleupi/Ref 600112233445,49999.00,,81250.50\n11/12/2026,Salary credit,,52000.00,131249.50\n',
  },
];

export const SAMPLE_GOLDEN = [
  { q: 'How much money was transferred?', contains: ['49,999'], docs: ['E2', 'E3'] },
  { q: 'Which UPI ID received the payment?', contains: ['verify@sampleupi'], docs: ['E2', 'E3'] },
  { q: 'Which phone number did the caller use?', contains: ['98100 00123'], docs: ['E1', 'E2'] },
  { q: 'Which link was the victim told to open?', contains: ['court-verify.example.test'], docs: ['E2'] },
  { q: 'Who did the caller pretend to be?', contains: ['Inspector Rao'], docs: ['E2'] },
  { q: 'What did the caller threaten?', contains: ['arrested'], docs: ['E2', 'E1'] },
  { q: 'What is the suspect’s blood group?', abstain: true },
  { q: 'Which airline did the victim fly with?', abstain: true },
];
