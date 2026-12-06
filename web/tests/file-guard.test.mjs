import test from 'node:test';
import assert from 'node:assert/strict';
import { scanBuffer, detectType, shannonEntropy, listZipEntries, fuseEvidence, MAX_FILE_BYTES } from '../src/lib/file-guard.mjs';

const buf = (...parts) => {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out.buffer;
};
const enc = s => Uint8Array.from(s, c => c.charCodeAt(0) & 255);
const codes = r => r.signals.map(s => s.code);

test('plain text is recognised as unknown but not suspicious', async () => {
  const r = await scanBuffer(buf(enc('hello world')), 'notes.txt');
  assert.equal(r.detected_type, 'Unknown / unrecognized');
  assert.equal(r.verdict, 'No known threat detected');
  assert.equal(r.sha256, 'b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9');
  assert.equal(r.executed, false);
});

test('empty file is reported as empty', async () => {
  const r = await scanBuffer(new ArrayBuffer(0), 'empty.bin');
  assert.equal(r.detected_type, 'Empty file');
});

test('extension and signature mismatch is suspicious', async () => {
  const r = await scanBuffer(buf(enc('%PDF-1.7\n')), 'invoice.exe');
  assert.equal(r.detected_type, 'PDF');
  assert.ok(codes(r).includes('EXTENSION_SIGNATURE_MISMATCH'));
  assert.equal(r.verdict, 'Suspicious');
});

test('double extension is flagged', async () => {
  const r = await scanBuffer(buf(enc('MZ'), new Uint8Array(100)), 'salary.pdf.exe');
  assert.ok(codes(r).includes('DOUBLE_EXTENSION'));
  assert.equal(r.risk_level, 'high');
});

test('right-to-left override in the file name is flagged', async () => {
  const r = await scanBuffer(buf(enc('hello')), 'photo‮gpj.exe');
  assert.ok(codes(r).includes('BIDI_FILENAME'));
});

test('PDF with OpenAction and JavaScript matches a builtin rule', async () => {
  const r = await scanBuffer(buf(enc('%PDF-1.4\n/OpenAction /JavaScript (app.alert(1))')), 'a.pdf');
  assert.ok(r.signals.some(s => s.rule_id === 'PDF_OPENACTION_JAVASCRIPT'));
  assert.equal(r.verdict, 'Suspicious');
});

test('script that downloads and executes matches', async () => {
  const r = await scanBuffer(buf(enc('IEX (New-Object Net.WebClient).DownloadString("x"); iex(1)')), 'run.ps1');
  assert.ok(r.signals.some(s => s.rule_id === 'SCRIPT_DOWNLOAD_EXECUTE'));
});

test('JavaScript obfuscation cluster needs all three markers', async () => {
  const one = await scanBuffer(buf(enc('eval(1)')), 'a.js');
  assert.ok(!codes(one).includes('BUILTIN_PATTERN_MATCH'));
  const three = await scanBuffer(buf(enc('eval(1);String.fromCharCode(1);unescape(2)')), 'a.js');
  assert.ok(codes(three).includes('BUILTIN_PATTERN_MATCH'));
});

test('truncated PE header is a structure anomaly, not a verdict alone', async () => {
  const r = await scanBuffer(buf(enc('MZ'), new Uint8Array(10)), 'x.exe');
  assert.ok(r.signals.some(s => s.rule_id === 'PE_DOS_HEADER_TRUNCATED'));
  assert.equal(r.verdict, 'Needs review');
});

test('valid minimal ELF header has no structure anomaly', async () => {
  const h = new Uint8Array(64);
  h.set(enc('\x7fELF'), 0); h[4] = 2; h[5] = 1; h[6] = 1;
  h[52] = 64; // e_ehsize little endian
  const r = await scanBuffer(h.buffer, 'prog.elf');
  assert.deepEqual(r.signals.filter(s => s.code === 'BINARY_STRUCTURE_ANOMALY'), []);
});

test('invalid ELF class is flagged', async () => {
  const h = new Uint8Array(64);
  h.set(enc('\x7fELF'), 0); h[4] = 9; h[5] = 1; h[6] = 1;
  const r = await scanBuffer(h.buffer, 'prog.elf');
  assert.ok(r.signals.some(s => s.rule_id === 'ELF_CLASS_INVALID'));
});

test('DEX size mismatch is flagged', async () => {
  const h = new Uint8Array(0x70);
  h.set(enc('dex\n035\u0000'), 0);
  new DataView(h.buffer).setUint32(32, 999, true);
  new DataView(h.buffer).setUint32(36, 0x70, true);
  new DataView(h.buffer).setUint32(40, 0x12345678, true);
  const r = await scanBuffer(h.buffer, 'classes.dex');
  assert.deepEqual(r.signals.filter(s => s.code === 'BINARY_STRUCTURE_ANOMALY').map(s => s.rule_id), ['DEX_FILE_SIZE_MISMATCH']);
});

test('RIFF and ftyp special cases', () => {
  assert.equal(detectType(enc('RIFF\u0000\u0000\u0000\u0000WEBPVP8 ')).label, 'WebP image');
  assert.equal(detectType(enc('\u0000\u0000\u0000\u0018ftypmp42')).label, 'ISO base media / MP4');
  assert.equal(detectType(enc('Rar!\x1a\x07\x01\x00')).label, 'RAR archive');
});

test('entropy bounds', () => {
  assert.equal(shannonEntropy(new Uint8Array(100)), 0);
  const all = Uint8Array.from({ length: 256 * 4 }, (_, i) => i % 256);
  assert.ok(Math.abs(shannonEntropy(all) - 8) < 1e-9);
});

function makeZip(names) {
  const parts = []; const central = []; let offset = 0;
  for (const n of names) {
    const nb = enc(n);
    const local = new Uint8Array(30 + nb.length); const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true); lv.setUint16(26, nb.length, true); local.set(nb, 30);
    const cd = new Uint8Array(46 + nb.length); const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true); cv.setUint16(28, nb.length, true); cv.setUint32(42, offset, true); cd.set(nb, 46);
    parts.push(local); central.push(cd); offset += local.length;
  }
  const cdSize = central.reduce((n, c) => n + c.length, 0);
  const eocd = new Uint8Array(22); const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true); ev.setUint16(8, names.length, true); ev.setUint16(10, names.length, true);
  ev.setUint32(12, cdSize, true); ev.setUint32(16, offset, true);
  return buf(...parts, ...central, eocd);
}

test('zip central directory is listed without extraction', () => {
  assert.deepEqual(listZipEntries(new Uint8Array(makeZip(['AndroidManifest.xml', 'classes.dex']))), ['AndroidManifest.xml', 'classes.dex']);
});

test('APK with many sensitive permissions is flagged', async () => {
  const z = makeZip(['AndroidManifest.xml', 'lib/arm64/x.so']);
  const perms = enc('READ_SMS RECEIVE_SMS SEND_SMS BIND_ACCESSIBILITY_SERVICE');
  const r = await scanBuffer(buf(new Uint8Array(z), perms), 'app.apk');
  // appended bytes sit after EOCD, so the listing is empty; the APK is detected by extension
  assert.equal(r.is_apk, true);
  assert.ok(codes(r).includes('APK_HIGH_RISK_PERMISSIONS'));
});

test('known malicious hash wins over everything', async () => {
  const intel = { lookup: () => ({ label: 'malicious', source: 'test-feed' }) };
  const r = await scanBuffer(buf(enc('anything')), 'a.txt', { intel });
  assert.equal(r.verdict, 'Known threat');
  assert.equal(r.score, 100);
});

test('hash intelligence is honestly reported as not loaded', async () => {
  const r = await scanBuffer(buf(enc('x')), 'a.txt');
  assert.equal(r.hash_intelligence, 'not_loaded');
});

test('embedded URLs are scored through the injected model', async () => {
  const scoreHost = h => ({ band: h.includes('evil') ? 'high' : 'low' });
  const r = await scanBuffer(buf(enc('see http://login-evil.example/a and https://example.org/')), 'a.txt', { scoreHost });
  assert.ok(codes(r).includes('EMBEDDED_RISKY_URL'));
  assert.equal(r.embedded_urls.length, 2);
});

test('fusion thresholds', () => {
  assert.equal(fuseEvidence([{ code: 'BINARY_STRUCTURE_ANOMALY' }]).verdict, 'Needs review');
  assert.equal(fuseEvidence([{ code: 'DOUBLE_EXTENSION' }]).verdict, 'Suspicious');
  assert.equal(fuseEvidence([]).verdict, 'No known threat detected');
});

test('oversize files are rejected', async () => {
  await assert.rejects(() => scanBuffer({ byteLength: MAX_FILE_BYTES + 1, __proto__: ArrayBuffer.prototype }, 'big.bin'));
});
