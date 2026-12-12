import test from 'node:test';
import assert from 'node:assert/strict';
import { scanAllQrCodes } from '../src/lib/qr-scanner.mjs';

test('scanAllQrCodes returns empty array on empty or blank buffers', () => {
  assert.deepEqual(scanAllQrCodes(null, 0, 0), []);
  const blank = new Uint8ClampedArray(64 * 64 * 4).fill(255);
  assert.deepEqual(scanAllQrCodes(blank, 64, 64), []);
});
