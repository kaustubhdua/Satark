import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('QR page uses bounded local decoding and never fetches decoded URLs', async () => {
  const source = await readFile(new URL('../src/app/qr/page.tsx', import.meta.url), 'utf8');
  assert.ok(source.includes('MAX_FILE_BYTES = 10 * 1024 * 1024'));
  assert.ok(source.includes('MAX_PIXELS = 12_000_000'));
  assert.ok(source.includes('BarcodeDetector'));
  assert.ok(source.includes("const { default: jsQR } = await import('jsqr')"), 'fallback decoder must be loaded on demand');
  assert.ok(!source.includes("import jsQR from 'jsqr'"), 'fallback decoder must not be in the initial QR page bundle');
  assert.ok(source.includes('jsQR(pixels.data, pixels.width, pixels.height'));
  assert.ok(source.includes('bundled cross-browser decoder'));
  assert.ok(source.includes('createImageBitmap'));
  assert.ok(source.includes('detector.detect(bitmap)'));
  assert.ok(source.includes('disabled={busy}'), 'file selection must not replace the image while decoding is in flight');
  assert.ok(source.includes('did not upload the image or open the payload'));
  assert.ok(source.includes('analyze-in-browser.mjs'), 'decoded text is analysed in the browser');
  assert.ok(!source.includes('/api/analyze'), 'decoded text must not be sent to SATARK');
  assert.ok(!source.includes('fetch(payload'), 'decoded destination must never be fetched');
  assert.ok(!source.includes('window.open'), 'decoded payload must not open a new destination automatically');
  assert.ok(!source.includes('location.href ='), 'decoded payload must not navigate the browser automatically');
  assert.ok(source.includes('async function copyPayload(payload: string)'), 'copy action must report its result');
  assert.ok(source.includes('Payload copied to clipboard.'), 'successful clipboard writes must be confirmed');
  assert.ok(source.includes('Select and copy the payload text above instead.'), 'clipboard failures must provide a usable fallback');
});

test('capability directory labels local media tools and their limits honestly', async () => {
  const source = await readFile(new URL('../src/app/tools/page.tsx', import.meta.url), 'utf8');
  assert.ok(source.includes('QR code decoder'));
  assert.ok(source.includes('Document review'));
  assert.ok(source.includes('Video frames'));
  assert.ok(source.includes('Optional English OCR covers up to 10 low-text'));
  assert.ok(source.includes('does not analyze audio'));
});
