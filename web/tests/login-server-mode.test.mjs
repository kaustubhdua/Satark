// The login page's first render must match the deployment: the sign-in form when the hosted API is configured (also
// what the production smoke check and visitors without JavaScript see), the device workspace when it is not.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { hostedApiConfigured, buildHealthSnapshot } from '../src/lib/health-snapshot.mjs';

test('hosted mode follows the same rule as the health check', () => {
  for (const env of [
    {}, { SATARK_API_INTERNAL_URL: 'https://satark-api.vercel.app' }, { SATARK_API_INTERNAL_URL: 'http://localhost:8788' },
    { SATARK_API_INTERNAL_URL: 'http://localhost:8788', VERCEL: '1' }, { SATARK_API_INTERNAL_URL: 'https://user:pw@api.example' },
    { SATARK_API_INTERNAL_URL: 'not a url' }]) {
    assert.equal(hostedApiConfigured(env), buildHealthSnapshot(env).checks.persistentStorage.configured, JSON.stringify(env));
  }
  assert.equal(hostedApiConfigured({ SATARK_API_INTERNAL_URL: 'https://satark-api.vercel.app', VERCEL: '1' }), true);
  assert.equal(hostedApiConfigured({ SATARK_API_INTERNAL_URL: 'http://localhost:8788', VERCEL: '1' }), false);
});

test('the login page is rendered with the server-known mode and has no indefinite checking state', () => {
  const page = fs.readFileSync(new URL('../src/app/login/page.tsx', import.meta.url), 'utf8');
  const client = fs.readFileSync(new URL('../src/app/login/login-client.tsx', import.meta.url), 'utf8');
  assert.doesNotMatch(page, /'use client'/, 'the entry is a server component');
  assert.match(page, /hostedByServer=\{hostedApiConfigured\(process\.env\)\}/);
  assert.match(client, /const browserOnly = localMode\.checked \? localMode\.active : !hostedByServer;/);
  assert.doesNotMatch(client, /Checking how this site keeps your workspace/);
  assert.match(client, /Sign in securely/);
});

test('sign-in fields stay disabled until the page is interactive, so early typing is never wiped', () => {
  // Regression: after MFA was disabled the page reloaded, the server-rendered form took typing before hydration, and
  // React reset the fields to empty, so "Sign in securely" submitted nothing.
  const client = fs.readFileSync(new URL('../src/app/login/login-client.tsx', import.meta.url), 'utf8');
  assert.match(client, /const \[ready, setReady\] = useState\(false\);\s*useEffect\(\(\) => \{ setReady\(true\); \}, \[\]\);/);
  for (const id of ['email', 'password', 'mfa-code']) {
    for (const tag of client.match(new RegExp(`<input id="${id}"[^>]*>`, 'g')) ?? []) assert.match(tag, /disabled=\{!ready\}/, id);
  }
  assert.equal((client.match(/<input id="email"/g) ?? []).length, 2);
  for (const label of ['Send recovery link', "mode === 'signin' ? 'Sign in securely'"]) {
    const at = client.indexOf(label);
    assert.ok(at > 0 && client.lastIndexOf('disabled={busy || !ready}', at) > client.lastIndexOf('<button', at) - 1, label);
  }
});
