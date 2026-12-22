/**
 * SATARK Media Guard: static checks for attacks hidden inside image and video files.
 * It walks the file's own structure (JPEG segments, PNG chunks, GIF blocks, RIFF/WebP/AVI, MP4/MOV boxes,
 * Matroska/WebM header, SVG text) without decoding pixels or running anything. Findings:
 *  - another file glued on after the picture ends (archives, programs, scripts) or hidden inside it (polyglots);
 *  - active content in SVG images (scripts, event handlers, javascript: links, embedded HTML);
 *  - broken structure of the kind used to attack image and video decoders;
 *  - "decompression bombs": tiny files that claim enormous pixel sizes.
 * A clean result only means these checks found nothing; it is never a safety guarantee.
 */

const MAX_PIXELS = 100_000_000; // larger than any phone photo or 8K frame by a wide margin
const MAX_PNG_CHUNKS = 20_000; // real PNGs have tens of chunks; millions of empty ones only stall a decoder
const TRAILING_IGNORE = 16; // a few stray bytes after the end marker are common and harmless

const sig = (bytes, offset, text) => {
  if (offset < 0 || offset + text.length > bytes.length) return false;
  for (let i = 0; i < text.length; i += 1) if (bytes[offset + i] !== text.charCodeAt(i)) return false;
  return true;
};
const u16be = (b, o) => (b[o] << 8) | b[o + 1];
const u32be = (b, o) => ((b[o] << 24) >>> 0) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 0x1000000;
const u16le = (b, o) => b[o] | (b[o + 1] << 8);
const latin1 = (b) => new TextDecoder('latin1').decode(b);

/** Which media container the bytes are, judged from content, not the file name. */
export function detectMedia(bytes) {
  if (sig(bytes, 0, '\xff\xd8\xff')) return 'jpeg';
  if (sig(bytes, 0, '\x89PNG\r\n\x1a\n')) return 'png';
  if (sig(bytes, 0, 'GIF87a') || sig(bytes, 0, 'GIF89a')) return 'gif';
  if (sig(bytes, 0, 'RIFF') && sig(bytes, 8, 'WEBP')) return 'webp';
  if (sig(bytes, 0, 'RIFF') && sig(bytes, 8, 'AVI ')) return 'avi';
  if (sig(bytes, 4, 'ftyp')) return 'mp4';
  if (sig(bytes, 0, '\x1a\x45\xdf\xa3')) return 'matroska';
  if (sig(bytes, 0, 'BM') && bytes.length >= 26) return 'bmp';
  const head = latin1(bytes.subarray(0, Math.min(bytes.length, 4096))).replace(/^﻿/, '').trimStart().toLowerCase();
  if (head.startsWith('<svg') || ((head.startsWith('<?xml') || head.startsWith('<!doctype svg') || head.startsWith('<!--')) && head.includes('<svg'))) return 'svg';
  return null;
}

/** What a run of bytes looks like, for describing data found where only picture data should be. */
export function classifyPayload(bytes) {
  if (bytes.every((value) => value === 0x00 || value === 0xff || value === 0x20 || value === 0x0a || value === 0x0d)) {
    return { kind: 'padding', label: 'empty padding', severity: null };
  }
  const start = bytes.findIndex((value) => value !== 0x00 && value !== 0x20 && value !== 0x0a && value !== 0x0d);
  const b = bytes.subarray(start);
  const text = latin1(b.subarray(0, 2048)).toLowerCase();
  if (sig(b, 0, 'PK\x03\x04')) return { kind: 'archive', label: 'a ZIP archive', severity: 'high' };
  if (sig(b, 0, 'Rar!\x1a\x07')) return { kind: 'archive', label: 'a RAR archive', severity: 'high' };
  if (sig(b, 0, '7z\xbc\xaf\x27\x1c')) return { kind: 'archive', label: 'a 7-Zip archive', severity: 'high' };
  if (sig(b, 0, 'MZ')) return { kind: 'program', label: 'a Windows program', severity: 'high' };
  if (sig(b, 0, '\x7fELF')) return { kind: 'program', label: 'a Linux program', severity: 'high' };
  if (sig(b, 0, '%PDF-')) return { kind: 'document', label: 'a PDF document', severity: 'medium' };
  if (/<\?php|<script|<html|<iframe|<body|javascript:|powershell|cmd\.exe|\/bin\/(?:ba)?sh|eval\(/.test(text)) {
    return { kind: 'script', label: 'script or web-page code', severity: 'high' };
  }
  if (sig(b, 0, '\xff\xd8\xff')) return { kind: 'image', label: 'a second JPEG picture (phones store depth maps and previews this way)', severity: 'info' };
  if (sig(b, 4, 'ftyp')) return { kind: 'video', label: 'a short video (phones store motion photos this way)', severity: 'info' };
  if (sig(b, 0, '\x89PNG')) return { kind: 'image', label: 'a second PNG picture', severity: 'low' };
  return { kind: 'unknown', label: 'unrecognised data', severity: b.length > 4096 ? 'medium' : 'low' };
}

function trailing(bytes, end, container, findings) {
  if (end >= bytes.length - TRAILING_IGNORE) return;
  const extra = bytes.subarray(end);
  const what = classifyPayload(extra);
  if (!what.severity) return;
  findings.push({
    code: what.severity === 'info' ? 'MEDIA_EXTRA_PICTURE_OR_CLIP' : 'MEDIA_DATA_AFTER_END',
    severity: what.severity,
    detail: what.severity === 'info'
      ? `The ${container} has ${extra.length.toLocaleString('en-US')} bytes after its end holding ${what.label}. This is normal for many phone cameras.`
      : `The ${container} has ${extra.length.toLocaleString('en-US')} bytes hidden after the point where the picture ends, holding ${what.label}. Image viewers ignore this part, which is why attackers use it to smuggle files.`,
  });
}

function bomb(width, height, container, findings) {
  if (width * height > MAX_PIXELS) {
    findings.push({
      code: 'MEDIA_DECOMPRESSION_BOMB', severity: 'medium',
      detail: `The ${container} claims to be ${width.toLocaleString('en-US')} × ${height.toLocaleString('en-US')} pixels. Opening it could use gigabytes of memory and freeze or crash the device.`,
    });
  }
}

function malformed(container, what, findings, severity = 'medium') {
  findings.push({
    code: 'MEDIA_MALFORMED_STRUCTURE', severity,
    detail: `The ${container}'s internal structure is broken: ${what}. Damaged files are usually harmless, but deliberately broken ones are used to attack picture and video software.`,
  });
}

function jpeg(bytes, findings) {
  let o = 2;
  while (o + 2 <= bytes.length) {
    if (bytes[o] !== 0xff) { malformed('JPEG', 'a segment marker is missing', findings); return; }
    const marker = bytes[o + 1];
    if (marker === 0xff) { o += 1; continue; }
    if (marker === 0xd9) { trailing(bytes, o + 2, 'JPEG', findings); return; }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { o += 2; continue; }
    if (o + 4 > bytes.length) break;
    const length = u16be(bytes, o + 2);
    if (length < 2 || o + 2 + length > bytes.length) { malformed('JPEG', 'a segment claims to be longer than the file', findings); return; }
    if ((marker >= 0xc0 && marker <= 0xcf) && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc && length >= 7) {
      bomb(u16be(bytes, o + 7), u16be(bytes, o + 5), 'JPEG', findings);
    }
    if (marker === 0xda) {
      // Entropy-coded data: the picture ends at the first marker that is not stuffing or a restart.
      let p = o + 2 + length;
      while (p + 1 < bytes.length) {
        if (bytes[p] === 0xff) {
          const next = bytes[p + 1];
          if (next === 0x00 || (next >= 0xd0 && next <= 0xd7) || next === 0xff) { p += next === 0xff ? 1 : 2; continue; }
          break;
        }
        p += 1;
      }
      o = p;
      continue;
    }
    o += 2 + length;
  }
  malformed('JPEG', 'the end-of-picture marker is missing (the file may be cut short)', findings, 'low');
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) { let c = n; for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; table[n] = c >>> 0; }
  return table;
})();
function crc32(bytes, start, end) {
  let c = 0xffffffff;
  for (let i = start; i < end; i += 1) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function png(bytes, findings) {
  let o = 8; let badCrc = 0; let first = true; let chunks = 0;
  while (o + 12 <= bytes.length) {
    chunks += 1;
    if (chunks > MAX_PNG_CHUNKS) { malformed('PNG', `it has more than ${MAX_PNG_CHUNKS.toLocaleString('en-US')} chunks, far more than any real picture needs`, findings); return; }
    const length = u32be(bytes, o);
    const type = latin1(bytes.subarray(o + 4, o + 8));
    if (!/^[A-Za-z]{4}$/.test(type)) { malformed('PNG', 'a chunk has an invalid name', findings); return; }
    if (o + 12 + length > bytes.length) { malformed('PNG', `the ${type} chunk claims to be longer than the file`, findings); return; }
    if (first && type !== 'IHDR') malformed('PNG', 'the header chunk is not first', findings, 'low');
    if (type === 'IHDR' && length >= 8) bomb(u32be(bytes, o + 8), u32be(bytes, o + 12), 'PNG', findings);
    if (length <= 8 * 1024 * 1024 && crc32(bytes, o + 4, o + 8 + length) !== u32be(bytes, o + 8 + length)) badCrc += 1;
    first = false;
    if (type === 'IEND') {
      if (badCrc) malformed('PNG', `${badCrc} chunk checksum${badCrc > 1 ? 's do' : ' does'} not match`, findings, 'low');
      trailing(bytes, o + 12 + length, 'PNG', findings);
      return;
    }
    o += 12 + length;
  }
  malformed('PNG', 'the end chunk is missing (the file may be cut short)', findings, 'low');
}

function gif(bytes, findings) {
  if (bytes.length < 13) { malformed('GIF', 'the header is cut short', findings); return; }
  bomb(u16le(bytes, 6), u16le(bytes, 8), 'GIF', findings);
  let o = 13;
  if (bytes[10] & 0x80) o += 3 * (1 << ((bytes[10] & 7) + 1));
  const subBlocks = (p) => { while (p < bytes.length) { const n = bytes[p]; p += 1; if (n === 0) return p; p += n; } return -1; };
  while (o < bytes.length) {
    const block = bytes[o];
    if (block === 0x3b) { trailing(bytes, o + 1, 'GIF', findings); return; }
    if (block === 0x21) { o = subBlocks(o + 2); }
    else if (block === 0x2c) {
      if (o + 10 > bytes.length) break;
      let p = o + 10;
      if (bytes[o + 9] & 0x80) p += 3 * (1 << ((bytes[o + 9] & 7) + 1));
      o = subBlocks(p + 1);
    } else { malformed('GIF', 'an unknown block type was found', findings); return; }
    if (o < 0) break;
  }
  malformed('GIF', 'the end marker is missing (the file may be cut short)', findings, 'low');
}

function riff(bytes, findings, container) {
  const declared = u32le(bytes, 4) + 8;
  if (declared > bytes.length + 1) { malformed(container, 'it claims to be longer than the file', findings); return; }
  if (container === 'WebP' && sig(bytes, 12, 'VP8X') && bytes.length >= 30) {
    const width = 1 + (bytes[24] | (bytes[25] << 8) | (bytes[26] << 16));
    const height = 1 + (bytes[27] | (bytes[28] << 8) | (bytes[29] << 16));
    bomb(width, height, 'WebP', findings);
  }
  trailing(bytes, declared + (declared & 1), container, findings);
}

function mp4(bytes, findings) {
  let o = 0; let boxes = 0;
  while (o + 8 <= bytes.length && boxes < 10000) {
    let size = u32be(bytes, o);
    const type = latin1(bytes.subarray(o + 4, o + 8));
    if (!/^[\x20-\x7e]{4}$/.test(type)) {
      trailing(bytes, o, 'video', findings);
      return;
    }
    if (size === 1) {
      if (o + 16 > bytes.length) break;
      const high = u32be(bytes, o + 8);
      size = high * 0x100000000 + u32be(bytes, o + 12);
    } else if (size === 0) {
      size = bytes.length - o;
    }
    if (size < 8 || o + size > bytes.length) {
      malformed('video', `the ${type} box claims to be longer than the file`, findings, type === 'mdat' ? 'low' : 'medium');
      return;
    }
    o += size; boxes += 1;
  }
  if (o < bytes.length) trailing(bytes, o, 'video', findings);
}

/** Search the whole file for something that should never sit inside a picture or video. */
function embedded(bytes, container, findings) {
  // A ZIP archive inside: needs both a local file header and the end-of-central-directory record.
  const text = latin1(bytes);
  const localAt = text.indexOf('PK\x03\x04', 4);
  if (localAt > 0 && text.lastIndexOf('PK\x05\x06') > localAt) {
    findings.push({
      code: 'MEDIA_EMBEDDED_ARCHIVE', severity: 'high',
      detail: `The ${container} also contains a complete ZIP archive. A file that is a picture and an archive at the same time (a "polyglot") is a known way to slip programs past filters.`,
    });
  }
  // A Windows program inside: "MZ" alone is common in random data, so require a valid PE header behind it.
  for (let at = text.indexOf('MZ', 2); at > 0 && at + 0x40 < bytes.length; at = text.indexOf('MZ', at + 2)) {
    const pe = at + u32le(bytes, at + 0x3c);
    if (pe > at && pe + 4 <= bytes.length && sig(bytes, pe, 'PE\x00\x00')) {
      findings.push({ code: 'MEDIA_EMBEDDED_PROGRAM', severity: 'high', detail: `A Windows program is hidden inside the ${container}.` });
      break;
    }
  }
  const lower = text.toLowerCase();
  const code = /<\?php|<script[\s>]|<iframe[\s>]|eval\s*\(\s*(?:base64_decode|atob|gzinflate)|system\s*\(\s*\$_(?:get|post|request)|powershell(?:\.exe)?\s+-(?:e|enc|nop|w)/.exec(lower);
  if (code) {
    findings.push({
      code: 'MEDIA_EMBEDDED_CODE', severity: 'high',
      detail: `The ${container} contains web or script code ("${code[0].slice(0, 24)}"). Attackers hide such code in picture metadata so that a server or another program runs it.`,
    });
  }
}

function svg(bytes, findings) {
  const text = latin1(bytes.subarray(0, Math.min(bytes.length, 8 * 1024 * 1024)));
  // Collapse whitespace first: browsers accept any amount of it inside tags, and long runs would otherwise make the
  // patterns below backtrack quadratically.
  const lower = text.toLowerCase().replace(/\s+/g, ' ');
  const found = [];
  if (/<script[\s>]/.test(lower)) found.push('a script');
  if (/\son[a-z]{3,20}\s*=/.test(lower)) found.push('event handlers that run code (onload, onclick…)');
  if (/(?:href|src)\s*=\s*["']?\s*(?:javascript|vbscript):/.test(lower) || /xlink:href\s*=\s*["']?\s*javascript:/.test(lower)) found.push('javascript: links');
  if (/<foreignobject[\s>]/.test(lower) && /<(?:iframe|form|input|embed|object|html|body)[\s>]/.test(lower)) found.push('embedded web-page elements (forms or frames)');
  if (/data:text\/html|data:application\/(?:x-)?javascript/.test(lower)) found.push('embedded web pages as data links');
  if (found.length) {
    findings.push({
      code: 'SVG_ACTIVE_CONTENT', severity: 'high',
      detail: `This SVG image contains ${found.join(', ')}. SVG pictures can carry code that runs when opened in a browser, which is used for phishing and stealing sessions.`,
    });
  }
  if (/<!entity/.test(lower)) {
    findings.push({ code: 'SVG_XML_ENTITIES', severity: 'medium', detail: 'This SVG defines XML entities, which can be used to read files or exhaust memory in software that processes it.' });
  }
  const external = (lower.match(/(?:href|src)\s*=\s*["']https?:\/\/[^"']+/g) || []).length;
  if (external) {
    findings.push({ code: 'SVG_EXTERNAL_RESOURCES', severity: 'low', detail: `This SVG loads ${external} outside resource${external > 1 ? 's' : ''} from the internet when opened, which can reveal that you opened it.` });
  }
}

/** Static media checks. Returns [] for files that are not images or videos. */
export function inspectMedia(bytes) {
  const container = detectMedia(bytes);
  if (!container) return { container: null, findings: [] };
  const findings = [];
  const names = { jpeg: 'JPEG', png: 'PNG', gif: 'GIF', webp: 'WebP', avi: 'AVI video', mp4: 'video', matroska: 'video', bmp: 'BMP', svg: 'SVG' };
  if (container === 'jpeg') jpeg(bytes, findings);
  else if (container === 'png') png(bytes, findings);
  else if (container === 'gif') gif(bytes, findings);
  else if (container === 'webp') riff(bytes, findings, 'WebP');
  else if (container === 'avi') riff(bytes, findings, 'AVI video');
  else if (container === 'mp4') mp4(bytes, findings);
  else if (container === 'bmp') {
    const width = Math.abs(u32le(bytes, 18) | 0); const height = Math.abs(u32le(bytes, 22) | 0);
    bomb(width, height, 'BMP', findings);
    const declared = u32le(bytes, 2);
    if (declared > 0 && declared <= bytes.length) trailing(bytes, declared, 'BMP', findings);
  }
  if (container === 'svg') svg(bytes, findings);
  else if (!findings.some((item) => item.severity === 'high')) embedded(bytes, names[container], findings);
  return { container, findings };
}
