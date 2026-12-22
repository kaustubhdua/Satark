// node scripts/evaluate-sms-halves.mjs <csv> [--text text] [--label label] [--scam scam] [--show N] [--half 0|1]
// Scores a CSV through the product, split in two halves by a hash of the text; prints rates per half (and missed samples of one half).
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { analyzeLocally } from '../src/lib/local-analysis.mjs';
const a = process.argv.slice(2); const opt = (k, d) => { const i = a.indexOf('--' + k); return i >= 0 ? a[i + 1] : d; };
const file = a[0]; const tc = opt('text', 'text'), lc = opt('label', 'label'), scam = new Set(opt('scam', 'scam,spam,smishing,1').split(','));
const show = Number(opt('show', 0)), showHalf = Number(opt('half', 0));
const parse = t => { const rows = []; let row = [], f = '', q = false; for (let i = 0; i < t.length; i++) { const c = t[i];
  if (q) { if (c === '"') { if (t[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; } else if (c === '"') q = true; else if (c === ',') { row.push(f); f = ''; } else if (c === '\n') { row.push(f); rows.push(row); row = []; f = ''; } else if (c !== '\r') f += c; } if (f || row.length) { row.push(f); rows.push(row); } return rows; };
const rows = parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, '')); const head = rows.shift(); const ti = head.indexOf(tc), li = head.indexOf(lc);
const stat = [0, 1].map(() => ({ n: 0, s40: 0, s25: 0, any: 0 })); const miss = [];
for (const r of rows) { const text = r[ti]; if (!text) continue; const h = createHash('sha1').update(text).digest()[0] & 1;
  const isScam = li < 0 ? true : scam.has(String(r[li]).toLowerCase()); const res = analyzeLocally(text); const s = stat[h];
  if (isScam) { s.n++; s.s40 += res.risk_score >= 40; s.s25 += res.risk_score >= 25; s.any += res.risk_score > 0; if (res.risk_score < 40 && h === showHalf && miss.length < show) miss.push(`${res.risk_score} | ${text.slice(0, 170).replace(/\s+/g, ' ')}`); }
  else { s.n++; s.s40 += res.risk_score >= 40; s.s25 += res.risk_score >= 25; s.any += res.risk_score > 0; } }
const p = (x, n) => (100 * x / Math.max(1, n)).toFixed(1) + '%';
stat.forEach((s, i) => console.log(`half${i} n=${s.n}: 40+ ${p(s.s40, s.n)} | 25+ ${p(s.s25, s.n)} | any ${p(s.any, s.n)}`));
miss.forEach(m => console.log('  MISS', m));
