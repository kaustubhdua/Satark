import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const appDir = fileURLToPath(new URL('../src/app/', import.meta.url));
const select = fs.readFileSync(new URL('../src/components/mission-select.tsx', import.meta.url), 'utf8');
// Account utility pages are reached from the sign-in and e-mail flows, not the mission list.
const utility = new Set(['api', 'login', 'accept-invitation', 'reset-password', 'verify-email']);

test('every user-facing route is selectable on the home screen', () => {
  const routes = fs.readdirSync(appDir, { withFileTypes: true })
    .filter(d => d.isDirectory() && !utility.has(d.name) && fs.existsSync(path.join(appDir, d.name, 'page.tsx')))
    .map(d => '/' + d.name);
  assert.ok(routes.length >= 12, 'expected at least 12 feature routes, found ' + routes.length);
  const missing = routes.filter(r => !select.includes(`href: '${r}'`));
  assert.deepEqual(missing, [], 'routes missing from MissionSelect: ' + missing.join(', '));
});

test('the Android app is offered with a safe external link', () => {
  assert.match(select, /releases/);
  assert.match(select, /noopener noreferrer/);
});
