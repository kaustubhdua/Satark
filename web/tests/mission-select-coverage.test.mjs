import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const appDir = fileURLToPath(new URL('../src/app/', import.meta.url));
const select = fs.readFileSync(new URL('../src/components/mission-select.tsx', import.meta.url), 'utf8');
// Account utility pages are reached from the sign-in and e-mail flows, and the legal and information pages
// (privacy, terms, accuracy, plans) from the site footer, not the mission list.
const utility = new Set(['api', 'login', 'accept-invitation', 'reset-password', 'verify-email', 'privacy', 'terms', 'accuracy', 'plans']);

test('every user-facing route is selectable on the home screen', () => {
  const routes = fs.readdirSync(appDir, { withFileTypes: true })
    .filter(d => d.isDirectory() && !utility.has(d.name) && fs.existsSync(path.join(appDir, d.name, 'page.tsx')))
    .map(d => '/' + d.name);
  assert.ok(routes.length >= 12, 'expected at least 12 feature routes, found ' + routes.length);
  const missing = routes.filter(r => !select.includes(`href: '${r}'`));
  assert.deepEqual(missing, [], 'routes missing from MissionSelect: ' + missing.join(', '));
});

test('the footer links to the information pages kept out of the mission list', () => {
  const footer = fs.readFileSync(new URL('../src/app/site-footer.tsx', import.meta.url), 'utf8');
  for (const route of ['/privacy', '/terms', '/accuracy', '/plans']) assert.ok(footer.includes(`href: '${route}'`), route);
});

test('no unsigned Android build is offered on the site', () => {
  assert.doesNotMatch(select, /releases|\.apk|Android APK/);
});
