/**
 * SATARK File Guard (browser engine). Static, bounded inspection: it never opens, renders,
 * unpacks-to-disk or executes a file. Logic mirrors the Python reference in file_guard/
 * (magic signatures, filename tricks, byte-pattern rules, PE/ELF/DEX header sanity,
 * evidence fusion) and adds Shannon entropy, ZIP/APK listing and embedded-URL review.
 * A clean result means only that none of these checks matched; it is never a safety guarantee.
 */

export const MAX_FILE_BYTES = 64 * 1024 * 1024;
export const HEADER_BYTES = 4096;

const MAGIC = [
  ['%PDF-', 'PDF', ['.pdf']],
  ['MZ', 'Windows executable', ['.exe', '.dll', '.scr', '.com']],
  ['\x7fELF', 'ELF executable', ['.elf', '.so', '.bin']],
  ['PK\x03\x04', 'ZIP container', ['.zip', '.apk', '.docx', '.xlsx', '.pptx', '.jar']],
  ['\x89PNG\r\n\x1a\n', 'PNG image', ['.png']],
  ['\xff\xd8\xff', 'JPEG image', ['.jpg', '.jpeg']],
  ['GIF87a', 'GIF image', ['.gif']],
  ['GIF89a', 'GIF image', ['.gif']],
  ['Rar!\x1a\x07', 'RAR archive', ['.rar']],
  ['7z\xbc\xaf\x27\x1c', '7-Zip archive', ['.7z']],
  ['\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'OLE document', ['.doc', '.xls', '.ppt', '.msg']],
  ['dex\n', 'Android DEX', ['.dex']],
  ['BM', 'BMP image', ['.bmp']],
  ['II*\x00', 'TIFF image', ['.tif', '.tiff']],
  ['MM\x00*', 'TIFF image', ['.tif', '.tiff']],
  ['fLaC', 'FLAC audio', ['.flac']],
  ['OggS', 'OGG container', ['.ogg', '.oga', '.ogv']],
  ['\x1f\x8b', 'GZIP archive', ['.gz', '.tgz']],
  ['BZh', 'BZIP2 archive', ['.bz2']],
  ['\xfd7zXZ\x00', 'XZ archive', ['.xz']],
  ['\x28\xb5\x2f\xfd', 'Zstandard archive', ['.zst']],
  ['SQLite format 3\x00', 'SQLite database', ['.sqlite', '.sqlite3', '.db']],
  ['ID3', 'MP3 audio', ['.mp3']],
  ['MSCF', 'Microsoft cabinet archive', ['.cab']],
].map(([sig, label, exts]) => ({ sig: Uint8Array.from(sig, c => c.charCodeAt(0)), label, exts: new Set(exts) }));

const EXECUTABLE_EXTENSIONS = new Set(['.exe', '.dll', '.scr', '.com', '.bat', '.cmd', '.ps1', '.sh', '.elf', '.so']);
const DOUBLE_EXTENSION = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png)\.(exe|scr|com|bat|cmd|ps1)$/i;
export const DANGEROUS_PERMISSIONS = [
  'READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'BIND_ACCESSIBILITY_SERVICE', 'SYSTEM_ALERT_WINDOW',
  'REQUEST_INSTALL_PACKAGES', 'READ_CALL_LOG', 'RECORD_AUDIO', 'READ_CONTACTS', 'GET_ACCOUNTS', 'ACCESS_FINE_LOCATION',
];

const startsWith = (bytes, sig) => bytes.length >= sig.length && sig.every((b, i) => bytes[i] === b);
const ascii = (bytes, from, to) => String.fromCharCode(...bytes.subarray(from, to));
const u16 = (b, o, le) => (le ? b[o] | (b[o + 1] << 8) : (b[o] << 8) | b[o + 1]);
const u32 = (b, o, le) => (le
  ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0
  : ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0);
const u64 = (b, o, le) => {
  const lo = u32(b, le ? o : o + 4, le); const hi = u32(b, le ? o + 4 : o, le);
  return hi * 2 ** 32 + lo;
};

export function baseName(filename) {
  return String(filename || 'unnamed').split(/[\\/]/).pop().slice(0, 255);
}
export function extensionOf(name) {
  const i = name.lastIndexOf('.');
  return i > 0 ? name.slice(i).toLowerCase() : '';
}

export function detectType(header) {
  if (header.length >= 12 && ascii(header, 0, 4) === 'RIFF') {
    const form = ascii(header, 8, 12);
    if (form === 'WEBP') return { label: 'WebP image', exts: new Set(['.webp']) };
    if (form === 'WAVE') return { label: 'WAV audio', exts: new Set(['.wav']) };
    if (form === 'AVI ') return { label: 'AVI video', exts: new Set(['.avi']) };
  }
  if (header.length >= 8 && ascii(header, 4, 8) === 'ftyp') return { label: 'ISO base media / MP4', exts: new Set(['.mp4', '.m4v', '.mov']) };
  if (startsWith(header, Uint8Array.from('Rar!\x1a\x07\x01\x00', c => c.charCodeAt(0)))) return { label: 'RAR archive', exts: new Set(['.rar']) };
  for (const m of MAGIC) if (startsWith(header, m.sig)) return { label: m.label, exts: m.exts };
  return { label: header.length ? 'Unknown / unrecognized' : 'Empty file', exts: new Set() };
}

export function shannonEntropy(bytes) {
  if (!bytes.length) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) counts[bytes[i]]++;
  let h = 0;
  for (let i = 0; i < 256; i++) if (counts[i]) { const p = counts[i] / bytes.length; h -= p * Math.log2(p); }
  return h;
}

function inspectFilename(name) {
  const signals = [];
  if (DOUBLE_EXTENSION.test(name)) signals.push({ code: 'DOUBLE_EXTENSION', severity: 'high', detail: 'A document or image extension is followed by an executable extension.' });
  if (/[‮‭⁦-⁩]/.test(name)) signals.push({ code: 'BIDI_FILENAME', severity: 'high', detail: 'The file name contains hidden text-direction characters that can disguise its real extension.' });
  if (EXECUTABLE_EXTENSIONS.has(extensionOf(name))) signals.push({ code: 'EXECUTABLE_FILE', severity: 'info', detail: 'The extension marks an executable or script format. That alone is not evidence of malware.' });
  return signals;
}

/** Byte-pattern rules over the whole (bounded) file; every rule needs two independent markers. */
export function inspectByteSignatures(bytes, name, type) {
  const lower = name.toLowerCase();
  const text = new TextDecoder('latin1').decode(bytes).toLowerCase();
  const compact = type === 'OLE document' ? text.replaceAll('\u0000', '') : '';
  const has = (s, hay = text) => hay.includes(s);
  const matches = [];
  const add = (rule_id, description) => matches.push({ rule_id, description });
  if (type === 'PDF') {
    const open = has('/openaction'); const js = has('/javascript') || has('/js'); const launch = has('/launch');
    if (open && js) add('PDF_OPENACTION_JAVASCRIPT', 'PDF contains both an automatic open action and a JavaScript marker.');
    if (open && launch) add('PDF_OPENACTION_LAUNCH', 'PDF contains an automatic open action and a launch action marker.');
  }
  if (type === 'OLE document' && has('autoopen', compact) && has('shell', compact)) {
    add('OLE_AUTOOPEN_SHELL', 'Office document contains both AutoOpen and Shell automation markers.');
  }
  if (/\.(ps1|psm1|bat|cmd)$/.test(lower)) {
    const dl = ['downloadstring', 'downloadfile', 'invoke-webrequest'].some(t => has(t));
    const ex = ['invoke-expression', 'iex(', 'start-process'].some(t => has(t));
    if (dl && ex) add('SCRIPT_DOWNLOAD_EXECUTE', 'Script contains both a network-download marker and an execution marker.');
  }
  if (/\.(js|mjs|cjs)$/.test(lower) && ['eval(', 'fromcharcode', 'unescape('].every(t => has(t))) {
    add('JAVASCRIPT_OBFUSCATION_CLUSTER', 'JavaScript contains a cluster of three obfuscation-related markers.');
  }
  if (type === 'Android DEX' && (has('dexclassloader') || has('loaddex'))) {
    add('DEX_DYNAMIC_LOADING', 'DEX bytecode contains a dynamic class-loading marker.');
  }
  return matches;
}

/** PE / ELF / DEX header sanity. Mirrors file_guard/structure.py. */
export function inspectStructure(header, type, size) {
  const findings = [];
  const flag = (rule_id, detail) => findings.push({ rule_id, detail });
  if (type === 'Windows executable') {
    if (size < 64 || header.length < 64) flag('PE_DOS_HEADER_TRUNCATED', 'Windows executable is shorter than the 64-byte DOS header.');
    else {
      const pe = u32(header, 0x3c, true);
      if (pe < 64 || pe + 24 > size) flag('PE_HEADER_OFFSET_INVALID', 'PE header offset is outside the file or overlaps the DOS header.');
      else if (pe + 24 <= header.length) {
        if (ascii(header, pe, pe + 4) !== 'PE\u0000\u0000') flag('PE_SIGNATURE_INVALID', 'MZ header does not point to a valid PE signature.');
        else {
          const coff = pe + 4; const sections = u16(header, coff + 2, true); const optSize = u16(header, coff + 16, true); const optOff = pe + 24;
          if (sections === 0 || sections > 96) flag('PE_SECTION_COUNT_INVALID', 'PE section count is outside the supported loader range.');
          if (optSize < 2) flag('PE_OPTIONAL_HEADER_MISSING', 'PE optional header is missing or too short.');
          else if (optOff + optSize > size) flag('PE_OPTIONAL_HEADER_OUT_OF_BOUNDS', 'PE optional header extends beyond the file.');
          else if (optOff + 2 <= header.length) {
            const magic = u16(header, optOff, true);
            if (magic !== 0x10b && magic !== 0x20b) flag('PE_OPTIONAL_HEADER_MAGIC_INVALID', 'PE optional-header magic is neither PE32 nor PE32+.');
          }
        }
      }
    }
  } else if (type === 'ELF executable') {
    if (size < 16 || header.length < 16) flag('ELF_IDENT_TRUNCATED', 'ELF identification header is truncated.');
    else {
      const cls = header[4]; const enc = header[5];
      if (cls !== 1 && cls !== 2) flag('ELF_CLASS_INVALID', 'ELF class is neither 32-bit nor 64-bit.');
      if (enc !== 1 && enc !== 2) flag('ELF_ENDIAN_INVALID', 'ELF byte order is neither little-endian nor big-endian.');
      if (header[6] !== 1) flag('ELF_IDENT_VERSION_INVALID', 'ELF identification version is not current.');
      if ((cls === 1 || cls === 2) && (enc === 1 || enc === 2)) {
        const le = enc === 1; const expected = cls === 1 ? 52 : 64;
        if (size < expected || header.length < expected) flag('ELF_HEADER_TRUNCATED', 'ELF file is shorter than its declared class header.');
        else {
          const w = cls === 1;
          const progOff = w ? u32(header, 28, le) : u64(header, 32, le);
          const secOff = w ? u32(header, 32, le) : u64(header, 40, le);
          const hsize = u16(header, w ? 40 : 52, le);
          const pent = u16(header, w ? 42 : 54, le); const pcount = u16(header, w ? 44 : 56, le);
          const sent = u16(header, w ? 46 : 58, le); const scount = u16(header, w ? 48 : 60, le);
          const minP = w ? 32 : 56; const minS = w ? 40 : 64;
          if (hsize !== expected) flag('ELF_HEADER_SIZE_INVALID', 'ELF header-size field does not match its class.');
          if (pcount) {
            if (pent < minP || progOff === 0) flag('ELF_PROGRAM_TABLE_INVALID', 'ELF program-header table has invalid entry size or offset.');
            else if (progOff + pent * pcount > size) flag('ELF_PROGRAM_TABLE_OUT_OF_BOUNDS', 'ELF program-header table extends beyond the file.');
          }
          if (scount) {
            if (sent < minS || secOff === 0) flag('ELF_SECTION_TABLE_INVALID', 'ELF section-header table has invalid entry size or offset.');
            else if (secOff + sent * scount > size) flag('ELF_SECTION_TABLE_OUT_OF_BOUNDS', 'ELF section-header table extends beyond the file.');
          }
        }
      }
    }
  } else if (type === 'Android DEX') {
    if (size < 0x70 || header.length < 0x70) flag('DEX_HEADER_TRUNCATED', 'DEX file is shorter than its 0x70-byte header.');
    else {
      if (!/^\d{3}$/.test(ascii(header, 4, 7)) || header[7] !== 0) flag('DEX_VERSION_INVALID', 'DEX magic contains an invalid version field.');
      if (u32(header, 32, true) !== size) flag('DEX_FILE_SIZE_MISMATCH', 'DEX header file-size field does not match the actual file size.');
      if (u32(header, 36, true) !== 0x70) flag('DEX_HEADER_SIZE_INVALID', 'DEX header-size field is not 0x70.');
      const tag = u32(header, 40, true);
      if (tag !== 0x12345678 && tag !== 0x78563412) flag('DEX_ENDIAN_TAG_INVALID', 'DEX endian tag is invalid.');
    }
  }
  return findings;
}

/** Central-directory listing (names only). Nothing is decompressed. */
export function listZipEntries(bytes, limit = 250) {
  const start = Math.max(0, bytes.length - 65557);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= start; i--) {
    if (bytes[i] === 0x50 && bytes[i + 1] === 0x4b && bytes[i + 2] === 0x05 && bytes[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) return [];
  const count = u16(bytes, eocd + 10, true); const cdSize = u32(bytes, eocd + 12, true); const cdOff = u32(bytes, eocd + 16, true);
  if (cdOff + cdSize > bytes.length) return [];
  const names = []; let p = cdOff;
  for (let n = 0; n < count && names.length < limit && p + 46 <= bytes.length; n++) {
    if (u32(bytes, p, true) !== 0x02014b50) break;
    const nameLen = u16(bytes, p + 28, true); const extraLen = u16(bytes, p + 30, true); const commentLen = u16(bytes, p + 32, true);
    names.push(new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(p + 46, p + 46 + nameLen)));
    p += 46 + nameLen + extraLen + commentLen;
  }
  return names;
}

/** Combine independent evidence with explicit precedence; "benign" is never a whitelist. */
export function fuseEvidence(signals, hashMatch = null) {
  const codes = new Set(signals.map(s => s.code));
  let score = 0;
  if (codes.has('EXTENSION_SIGNATURE_MISMATCH')) score += 45;
  if (codes.has('DOUBLE_EXTENSION') || codes.has('BIDI_FILENAME')) score += 45;
  if (codes.has('BUILTIN_PATTERN_MATCH')) score += 45;
  if (codes.has('BINARY_STRUCTURE_ANOMALY')) score += 20;
  if (codes.has('APK_HIGH_RISK_PERMISSIONS')) score += 25;
  if (codes.has('EMBEDDED_RISKY_URL')) score += 20;
  if (codes.has('HIGH_ENTROPY_EXECUTABLE')) score += 20;
  score = Math.min(score, 100);
  if (hashMatch && hashMatch.label === 'malicious') return { score: 100, verdict: 'Known threat', risk: 'critical' };
  if (score >= 40) return { score, verdict: 'Suspicious', risk: 'high' };
  if (score >= 20) return { score, verdict: 'Needs review', risk: 'medium' };
  return { score, verdict: 'No known threat detected', risk: 'low' };
}

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest)).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Scan an ArrayBuffer. `scoreHost` is injected (lazy-loaded learned URL model) so this module stays tiny.
 * `intel` may be { lookup(sha256) -> {label, source} | null }; without it hash intelligence is reported as not loaded.
 */
/**
 * @param {ArrayBuffer} buffer
 * @param {string} filename
 * @param {{ scoreHost?: ((host: string) => ({ band: string } | null)) | null, intel?: { lookup: (sha256: string) => ({ label: string, source: string } | null) } | null }} [options]
 */
export async function scanBuffer(buffer, filename, { scoreHost = null, intel = null } = {}) {
  if (!(buffer instanceof ArrayBuffer)) throw new TypeError('File data must be an ArrayBuffer.');
  if (buffer.byteLength > MAX_FILE_BYTES) throw new RangeError('File exceeds the 64 MiB scan limit.');
  const bytes = new Uint8Array(buffer);
  const name = baseName(filename);
  const ext = extensionOf(name);
  const sha256 = await sha256Hex(buffer);
  const detected = detectType(bytes.subarray(0, HEADER_BYTES));
  const type = detected.label;
  const signals = [];
  if (type === 'Unknown / unrecognized') signals.push({ code: 'UNKNOWN_SIGNATURE', severity: 'low', detail: 'No supported file signature was recognized.' });
  if (detected.exts.size && !detected.exts.has(ext)) {
    signals.push({ code: 'EXTENSION_SIGNATURE_MISMATCH', severity: 'high', detail: `${ext || '(no extension)'} conflicts with the ${type} signature.` });
  }
  signals.push(...inspectFilename(name));
  const byteMatches = inspectByteSignatures(bytes, name, type);
  for (const m of byteMatches) signals.push({ code: 'BUILTIN_PATTERN_MATCH', severity: 'high', detail: m.description, rule_id: m.rule_id });
  const structure = inspectStructure(bytes.subarray(0, HEADER_BYTES), type, bytes.length);
  for (const f of structure) signals.push({ code: 'BINARY_STRUCTURE_ANOMALY', severity: 'medium', detail: f.detail, rule_id: f.rule_id });

  const entropy = shannonEntropy(bytes.subarray(0, Math.min(bytes.length, 4 * 1024 * 1024)));
  if (['Windows executable', 'ELF executable'].includes(type) && entropy > 7.4 && bytes.length > 4096) {
    signals.push({ code: 'HIGH_ENTROPY_EXECUTABLE', severity: 'medium', detail: `Executable content is near-random (entropy ${entropy.toFixed(2)} of 8), which often means packing or encryption.` });
  }

  const zipEntries = type === 'ZIP container' ? listZipEntries(bytes) : [];
  const isApk = zipEntries.includes('AndroidManifest.xml') || ext === '.apk';
  const scanText = new TextDecoder('latin1').decode(bytes.subarray(0, Math.min(bytes.length, 4 * 1024 * 1024)));
  const permissions = isApk ? DANGEROUS_PERMISSIONS.filter(p => scanText.includes(p)) : [];
  if (isApk && permissions.length >= 3) {
    signals.push({ code: 'APK_HIGH_RISK_PERMISSIONS', severity: 'high', detail: `The app mentions ${permissions.length} sensitive Android permissions (${permissions.join(', ')}). Check why it needs them.` });
  }
  if (isApk && zipEntries.some(e => e.endsWith('.so'))) signals.push({ code: 'NATIVE_LIBRARIES', severity: 'info', detail: 'The package ships native libraries (.so).' });

  const urlPattern = /https?:\/\/[a-z0-9.-]+\.[a-z]{2,}(?:\/[^\s"'<>\\]{0,80})?/gi;
  const urls = Array.from(new Set(scanText.match(urlPattern) || [])).slice(0, 12).map(url => {
    let band = 'unscored';
    try { const s = scoreHost ? scoreHost(new URL(url).hostname) : null; if (s) band = s.band; } catch { /* keep unscored */ }
    return { url, band };
  });
  if (urls.some(u => u.band === 'high' || u.band === 'medium')) {
    signals.push({ code: 'EMBEDDED_RISKY_URL', severity: 'medium', detail: 'The file contains a link whose host looks like known phishing hosts to the learned model. It is a lead, not a verdict.' });
  }

  const hashMatch = intel ? intel.lookup(sha256) : null;
  if (hashMatch?.label === 'malicious') signals.push({ code: 'KNOWN_MALICIOUS_HASH', severity: 'critical', detail: `Exact SHA-256 match in ${hashMatch.source}.` });
  const fusion = fuseEvidence(signals, hashMatch);
  return {
    filename: name, size_bytes: bytes.length, sha256, detected_type: type, extension: ext,
    verdict: fusion.verdict, risk_level: fusion.risk, score: fusion.score, signals,
    entropy: Number(entropy.toFixed(3)), is_apk: isApk, permissions, archive_entries: zipEntries, embedded_urls: urls,
    hash_intelligence: intel ? (hashMatch ? 'match' : 'no_match') : 'not_loaded',
    content_extracted: false, executed: false,
  };
}
