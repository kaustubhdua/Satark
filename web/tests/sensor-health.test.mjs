import test from 'node:test';
import assert from 'node:assert/strict';
import { sensorHealth } from '../src/lib/sensor-health.mjs';

const now = Date.parse('2026-12-10T12:00:00Z');
const ago = (ms) => new Date(now - ms).toISOString();

test('revoked sensors report revoked regardless of last seen', () => {
  assert.equal(sensorHealth({ status: 'revoked', last_seen_at: ago(1000) }, now).state, 'revoked');
});
test('never-seen active sensors are flagged as never connected', () => {
  assert.equal(sensorHealth({ status: 'active', last_seen_at: null }, now).state, 'never');
  assert.equal(sensorHealth({ status: 'active', last_seen_at: 'not-a-date' }, now).state, 'never');
});
test('recency windows', () => {
  assert.equal(sensorHealth({ status: 'active', last_seen_at: ago(30_000) }, now).state, 'healthy');
  assert.equal(sensorHealth({ status: 'active', last_seen_at: ago(10 * 60_000) }, now).state, 'healthy');
  assert.equal(sensorHealth({ status: 'active', last_seen_at: ago(10 * 60_000 + 1) }, now).state, 'stale');
  assert.equal(sensorHealth({ status: 'active', last_seen_at: ago(61 * 60_000) }, now).state, 'silent');
});
test('future timestamps and odd input never read as healthy', () => {
  assert.equal(sensorHealth({ status: 'active', last_seen_at: new Date(now + 3_600_000).toISOString() }, now).state, 'unknown');
  assert.equal(sensorHealth(null, now).state, 'unknown');
  assert.equal(sensorHealth({ status: 'weird' }, now).state, 'unknown');
});
