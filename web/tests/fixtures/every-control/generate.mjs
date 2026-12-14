// Fixture generators for tests/every-control.mjs. Everything here is built at
// test time so no binary sample other than the tiny WebM clip is committed.
import sharp from 'sharp';

// ---------- QR code (byte mode, error-correction level L, versions 1-5) ----------
// A minimal encoder written for this test, so the QR page is checked against an
// image whose content the test controls. Layout follows ISO/IEC 18004.
const QR_VERSIONS = { // version: [data codewords, EC codewords] for level L (single block)
  1: [19, 7], 2: [34, 10], 3: [55, 15], 4: [80, 20], 5: [108, 26],
};

function gfMultiply(x, y) {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z & 0xff;
}

function reedSolomon(data, degree) {
  const divisor = new Array(degree).fill(0);
  divisor[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      divisor[j] = gfMultiply(divisor[j], root);
      if (j + 1 < degree) divisor[j] ^= divisor[j + 1];
    }
    root = gfMultiply(root, 0x02);
  }
  const result = new Array(degree).fill(0);
  for (const byte of data) {
    const factor = byte ^ result.shift();
    result.push(0);
    divisor.forEach((coef, i) => { result[i] ^= gfMultiply(coef, factor); });
  }
  return result;
}

export function encodeQr(text) {
  const bytes = [...Buffer.from(text, 'utf8')];
  const version = Number(Object.keys(QR_VERSIONS).find(v => QR_VERSIONS[v][0] * 8 >= 4 + 8 + bytes.length * 8));
  if (!version) throw new Error('QR payload too long for this test encoder.');
  const [dataCount, ecCount] = QR_VERSIONS[version];
  const bits = [];
  const push = (value, length) => { for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1); };
  push(0b0100, 4);
  push(bytes.length, 8);
  for (const b of bytes) push(b, 8);
  push(0, Math.min(4, dataCount * 8 - bits.length));
  while (bits.length % 8) bits.push(0);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(''), 2));
  for (let pad = 0xec; data.length < dataCount; pad ^= 0xec ^ 0x11) data.push(pad);
  const codewords = [...data, ...reedSolomon(data, ecCount)];

  const size = version * 4 + 17;
  const modules = Array.from({ length: size }, () => new Array(size).fill(false));
  const isFunction = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x, y, dark) => { modules[y][x] = dark; isFunction[y][x] = true; };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const x = cx + dx; const y = cy + dy;
      if (x < 0 || y < 0 || x >= size || y >= size) continue;
      const dist = Math.max(Math.abs(dx), Math.abs(dy));
      set(x, y, dist !== 2 && dist !== 4);
    }
  }
  if (version >= 2) {
    const c = size - 7;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(c + dx, c + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }
  const mask = 0;
  const formatData = (1 << 3) | mask; // level L = 01
  let rem = formatData;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const format = ((formatData << 10) | rem) ^ 0x5412;
  const bit = i => ((format >>> i) & 1) === 1;
  for (let i = 0; i <= 5; i++) set(8, i, bit(i));
  set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
  for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
  set(8, size - 8, true);

  let index = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (isFunction[y][x]) continue;
        let dark = false;
        if (index < codewords.length * 8) { dark = ((codewords[index >>> 3] >>> (7 - (index & 7))) & 1) === 1; index++; }
        modules[y][x] = dark !== ((x + y) % 2 === 0);
      }
    }
  }
  return modules;
}

export async function qrPng(text, scale = 8) {
  const modules = encodeQr(text);
  const quiet = 4;
  const side = (modules.length + quiet * 2) * scale;
  const pixels = Buffer.alloc(side * side * 3, 255);
  modules.forEach((row, y) => row.forEach((dark, x) => {
    if (!dark) return;
    for (let dy = 0; dy < scale; dy++) for (let dx = 0; dx < scale; dx++) {
      const offset = (((y + quiet) * scale + dy) * side + (x + quiet) * scale + dx) * 3;
      pixels[offset] = 0; pixels[offset + 1] = 0; pixels[offset + 2] = 0;
    }
  }));
  return sharp(pixels, { raw: { width: side, height: side, channels: 3 } }).png().toBuffer();
}

// ---------- PDF ----------
export function makePdf(pages) {
  const escape = text => text.replace(/[\\()]/g, match => '\\' + match).replace(/[^\x20-\x7e]/g, ' ');
  const objects = ['<< /Type /Catalog /Pages 2 0 R >>', ''];
  const kids = [];
  for (const lines of pages) {
    const stream = 'BT /F1 12 Tf 50 740 Td 16 TL ' + lines.map(line => '(' + escape(line) + ') Tj T*').join(' ') + ' ET';
    const pageId = objects.length + 1;
    kids.push(pageId + ' 0 R');
    objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 ${pageId + 2} 0 R >> >> /Contents ${pageId + 1} 0 R >>`);
    objects.push(`<< /Length ${Buffer.byteLength(stream, 'ascii')} >>\nstream\n${stream}\nendstream`);
    objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');
  }
  objects[1] = `<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${pages.length} >>`;
  let output = '%PDF-1.4\n';
  const offsets = [];
  objects.forEach((body, i) => { offsets.push(Buffer.byteLength(output, 'ascii')); output += `${i + 1} 0 obj\n${body}\nendobj\n`; });
  const xref = Buffer.byteLength(output, 'ascii');
  output += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n` + offsets.map(o => String(o).padStart(10, '0') + ' 00000 n \n').join('');
  output += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(output, 'ascii');
}

// ---------- images ----------
export async function photoJpeg() {
  const width = 96; const height = 64;
  const pixels = Buffer.alloc(width * height * 3);
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) {
    const o = (y * width + x) * 3;
    pixels[o] = (x * 255) / width; pixels[o + 1] = (y * 255) / height; pixels[o + 2] = 128;
  }
  return sharp(pixels, { raw: { width, height, channels: 3 } })
    .withExif({ IFD0: { Make: 'SATARK', Model: 'Every Control Camera', Software: 'every-control-test' } })
    .jpeg({ quality: 90 }).toBuffer();
}

// ---------- text fixtures ----------
export const SCAM_TEXT = 'URGENT: Your SBI account will be blocked today. Verify your KYC now at http://sbi-kyc-update.xyz/login and share the OTP to avoid suspension.';
export const BENIGN_TEXT = 'Hi Priya, lunch at 1pm tomorrow at the usual cafe? Let me know if that works.';

export function phishingEml() {
  return [
    'From: "SBI Alerts" <alerts@sbi-secure-alerts.example>',
    'Reply-To: recovery@collector.example',
    'To: customer@example.com',
    'Subject: Account suspended - verify your KYC',
    'Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=sbi-secure-alerts.example; dkim=none; dmarc=fail',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Dear customer, your account will be blocked within 24 hours.',
    'Verify your password and OTP now at http://sbi-kyc-update.xyz/login to avoid suspension.',
    '',
  ].join('\r\n');
}

export const AUTH_LOG = [
  'Nov 28 10:14:02 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2',
  'Nov 28 10:14:04 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 51236 ssh2',
  'Nov 28 10:14:06 web01 sshd[1234]: Failed password for root from 203.0.113.10 port 51238 ssh2',
  'Nov 28 10:14:08 web01 sshd[1234]: Failed password for root from 203.0.113.10 port 51240 ssh2',
  'Nov 28 10:14:10 web01 sshd[1234]: Failed password for root from 203.0.113.10 port 51242 ssh2',
  'Nov 28 10:14:12 web01 sshd[1234]: Failed password for root from 203.0.113.10 port 51244 ssh2',
  'Nov 28 10:14:20 web01 sshd[1240]: Accepted password for root from 203.0.113.10 port 51250 ssh2',
  'Nov 28 10:15:01 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/useradd -m backdoor',
  'Nov 28 10:15:02 web01 useradd[1300]: new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor',
].join('\n') + '\n';

export const FIRSTLIGHT_JSON = {
  events: [
    { id: 'EVT-1', timestamp: '2026-11-18T09:12:04Z', source: 'auth.log', kind: 'auth_failure', summary: 'Failed password for root from 203.0.113.50 port 51122 ssh2' },
    { id: 'EVT-2', timestamp: '2026-11-18T09:12:09Z', source: 'auth.log', kind: 'auth_failure', summary: 'Failed password for root from 203.0.113.50 port 51124 ssh2' },
    { id: 'EVT-3', timestamp: '2026-11-18T09:12:15Z', source: 'auth.log', kind: 'auth_success', summary: 'Accepted password for deploy from 203.0.113.50 port 51152 ssh2' },
    { id: 'EVT-4', timestamp: '2026-11-18T09:13:00Z', source: 'auth.log', kind: 'privilege_escalation', summary: 'sudo: deploy : COMMAND=/usr/sbin/useradd -m backdoor', details: { user: 'deploy' } },
  ],
};

export const FIRSTLIGHT_CSV = [
  'timestamp,source,summary,severity',
  '2026-11-18T09:12:04Z,auth.log,Failed password for root from 203.0.113.50 port 51122 ssh2,high',
  '2026-11-18T09:12:15Z,auth.log,Accepted password for deploy from 203.0.113.50 port 51152 ssh2,critical',
].join('\n') + '\n';
