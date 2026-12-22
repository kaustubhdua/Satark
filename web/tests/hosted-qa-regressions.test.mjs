import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { isEventRecord, isOriginalFile } from '../src/lib/saved-evidence.mjs';

const source = path => readFile(new URL(path, import.meta.url), 'utf8');

const eventRow = {
  id: 'e1', source_label: 'auth.log', event_kind: 'Unknown event type', observed_at: '2026-11-18T09:12:04Z',
  summary: 'Failed password', source_sha256: 'a'.repeat(64), size_bytes: 120, content_type: 'application/json',
  original_filename: 'evidence.json', metadata: { local_evidence_id: 'LOCAL-1', browser_record_sha256: 'b'.repeat(64) },
};
const originalRow = {
  id: 'o1', source_label: 'events.csv', event_kind: 'source_file', observed_at: '2026-11-18T09:12:04Z',
  summary: 'Private original evidence file uploaded through FIRSTLIGHT.', source_sha256: 'c'.repeat(64),
  size_bytes: 210, content_type: 'text/csv', original_filename: 'events.csv', metadata: {},
};

test('saved case evidence splits into ledger records and uploaded original files', () => {
  assert.equal(isEventRecord(eventRow), true);
  assert.equal(isOriginalFile(eventRow), false);
  assert.equal(isEventRecord(originalRow), false);
  assert.equal(isOriginalFile(originalRow), true);
  assert.equal(isOriginalFile({ ...originalRow, size_bytes: '210' }), false);
  assert.equal(isEventRecord(null), false);
  assert.equal(isOriginalFile(undefined), false);
});

test('loading a saved case keeps uploaded original files out of the FIRSTLIGHT integrity ledger', async () => {
  const panel = await source('../src/app/firstlight/persistent-case-panel.tsx');
  assert.match(panel, /\(evidencePayload\.evidence \|\| \[\]\)\.filter\(row => isEventRecord\(row\)\)/);
  assert.match(panel, /payload\.evidence\.filter\(\(row: unknown\): row is OriginalEvidenceRow => isOriginalFile\(row\)\)/);
});

test('sign-in page offers password recovery and verification resend', async () => {
  const login = await source('../src/app/login/login-client.tsx');
  assert.match(login, /setRecovering\(true\)[^\n]*Forgot password\?/);
  assert.match(login, /setVerificationPending\(true\);\s*setMode\('signin'\)/);
  assert.match(login, /if \(\/verify your email\/i\.test\(message\)\) setVerificationPending\(true\)/);
});

test('header account state follows sign-in and sign-out without a navigation', async () => {
  const auth = await source('../src/lib/satark-auth.ts');
  const header = await source('../src/app/site-header.tsx');
  assert.match(auth, /export const SESSION_CHANGE_EVENT = 'satark:session-change'/);
  assert.equal((auth.match(/notifySessionChange\(\);/g) || []).length, 3, 'sign-in, sign-up and sign-out notify');
  assert.match(header, /window\.addEventListener\(SESSION_CHANGE_EVENT, refresh\)/);
  assert.match(header, /window\.removeEventListener\(SESSION_CHANGE_EVENT, refresh\)/);
  assert.match(header, /if \(readStoredSession\(\)\) \{ setSignedIn\(true\); return; \}/);
});

test('response audit chain shows a checking state instead of a failure while loading', async () => {
  const panel = await source('../src/app/firstlight/live-response-panel.tsx');
  assert.match(panel, /useState<boolean \| null>\(null\)/);
  assert.match(panel, /chainValid === null \? 'Checking response audit chain…'/);
  assert.match(panel, /setChainValid\(false\); setError/);
});
