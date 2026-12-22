export const FIRSTLIGHT_IMPORT_ACCEPT = '.json,.jsonl,.csv,application/json,text/csv';

/**
 * Parse a strict ISO-8601 event timestamp with an explicit timezone.
 * Ambiguous locale dates and timezone-less local times are rejected so imported
 * evidence timelines do not depend on the browser's locale or timezone.
 *
 * @param {unknown} value
 * @returns {string | null} Canonical UTC timestamp, or null if invalid.
 */
export function parseIsoTimestamp(value) {
  if (typeof value !== 'string') return null;
  const input = value.trim();
  const match = input.match(/^(\d{4})-(\d{2})-(\d{2})T([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d)(?:\.(\d{1,9}))?)?(Z|[+-](?:0\d|1[0-4]):[0-5]\d)$/);
  if (!match) return null;

  const [, yearText, monthText, dayText, hourText, minuteText, secondText = '0', , zone] = match;
  const year = Number(yearText);
  const month = Number(monthText);
  const day = Number(dayText);
  const hour = Number(hourText);
  const minute = Number(minuteText);
  const second = Number(secondText);

  const calendar = new Date(0);
  calendar.setUTCFullYear(year, month - 1, day);
  calendar.setUTCHours(hour, minute, second, 0);
  if (
    calendar.getUTCFullYear() !== year ||
    calendar.getUTCMonth() !== month - 1 ||
    calendar.getUTCDate() !== day ||
    calendar.getUTCHours() !== hour ||
    calendar.getUTCMinutes() !== minute ||
    calendar.getUTCSeconds() !== second
  ) return null;

  if (zone !== 'Z') {
    const offset = zone.match(/^[+-](\d{2}):(\d{2})$/);
    if (!offset) return null;
    const offsetHours = Number(offset[1]);
    const offsetMinutes = Number(offset[2]);
    if (offsetHours > 14 || (offsetHours === 14 && offsetMinutes !== 0)) return null;
  }

  const parsed = Date.parse(input);
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
}

const MAX_CSV_RECORDS = 10_000;

/** Parse bounded RFC-4180-style CSV without inventing event identity or content. */
export function parseCsv(text) {
  if (typeof text !== 'string') throw new Error('CSV input must be text.');
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  let closedQuote = false;

  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (quoted) {
      if (char === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; }
        else { quoted = false; closedQuote = true; }
      } else field += char;
      continue;
    }
    if (closedQuote && char !== ',' && char !== '\r' && char !== '\n') {
      throw new Error('Unexpected character after a quoted CSV field.');
    }
    if (char === '"' && field.length === 0 && !closedQuote) quoted = true;
    else if (char === ',') { row.push(field); field = ''; closedQuote = false; }
    else if (char === '\n' || char === '\r') {
      if (char === '\r' && text[i + 1] === '\n') i++;
      row.push(field); field = ''; closedQuote = false;
      if (row.some(cell => cell.trim() !== '')) rows.push(row);
      row = [];
      if (rows.length > MAX_CSV_RECORDS + 1) throw new Error('Import exceeds 10,000 event records.');
    } else {
      if (char === '"') throw new Error('Unexpected quote in an unquoted CSV field.');
      field += char;
    }
  }
  if (quoted) throw new Error('CSV contains an unclosed quoted field.');
  if (field.length || row.length || closedQuote) {
    row.push(field);
    if (row.some(cell => cell.trim() !== '')) rows.push(row);
  }
  if (rows.length < 2) throw new Error('CSV needs a header and at least one event row.');

  const headers = rows[0].map((value, index) =>
    (index === 0 ? value.replace(/^\uFEFF/, '') : value).trim().toLowerCase()
  );
  if (headers.some(header => !header)) throw new Error('CSV headers cannot be empty.');
  if (new Set(headers).size !== headers.length) throw new Error('CSV contains duplicate column headers.');
  if (!headers.includes('timestamp') && !headers.includes('time')) {
    throw new Error('CSV header must include a source timestamp/time column.');
  }
  if (!headers.some(header => ['summary', 'message', 'description'].includes(header))) {
    throw new Error('CSV header must include a summary/message/description column; SATARK will not invent event summaries.');
  }
  const records = rows.slice(1);
  if (records.length > MAX_CSV_RECORDS) throw new Error('Import exceeds 10,000 event records.');
  if (records.some(record => record.length > headers.length)) {
    throw new Error('CSV has rows with more columns than its header.');
  }
  const events = records.map((columns, index) => {
    const record = {};
    headers.forEach((header, columnIndex) => { record[header] = (columns[columnIndex] || '').trim(); });
    const timestamp = record.timestamp || record.time;
    if (!timestamp) throw new Error('CSV event row ' + (index + 2) + ' is missing a timestamp/time value.');
    const summary = record.summary || record.message || record.description;
    if (!summary) throw new Error('CSV event row ' + (index + 2) + ' is missing a summary/message/description; SATARK will not invent one.');
    return {
      id: record.id || record.evidence_id || record.event_id || '',
      timestamp,
      source: record.source || record.provider || record.source_system || '',
      kind: record.kind || record.event_type || record.category || '',
      summary,
    };
  });
  const ids = new Set();
  for (const event of events) {
    if (!event.id) continue;
    if (ids.has(event.id)) throw new Error('CSV contains duplicate evidence IDs.');
    ids.add(event.id);
  }
  return events;
}

