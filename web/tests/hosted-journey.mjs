// Opt-in end-to-end journey against a web server that proxies to the self-hosted SATARK API (hosted mode).
//
//   SATARK_WEB_URL=http://localhost:3100 node tests/hosted-journey.mjs
//
// The web server must run with SATARK_API_INTERNAL_URL pointing at a FastAPI backend (uvicorn firstlight_api:app).
// Use localhost, not 127.0.0.1: the API checks the request origin. Each run creates fresh accounts
// (*@example.test) with generated passwords, so it can be repeated against the same database.
//
// Optional:
//   SATARK_QA_MAILDIR      Directory where a local SMTP sink writes one .eml file per message. With it the journey
//                          sends, revokes and accepts workspace invitations and completes a password reset.
//                          Without it, it checks that invitations report the missing SMTP configuration.
//   SATARK_QA_EVIDENCE_DIR The API's SATARK_EVIDENCE_DIR (filesystem backend). With it the journey alters a stored
//                          original file and checks that verification and download refuse it.
//   SATARK_QA_WORKER=1     An investigation worker is running; the durable investigation job must succeed.
//   SATARK_WEB_ARTIFACTS   Where failure screenshots go (default artifacts/hosted-journey).
// The API needs SATARK_MFA_ENCRYPTION_KEY for the MFA steps.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

const base = (process.env.SATARK_WEB_URL || 'http://localhost:3100').replace(/\/$/, '');
const mailDir = process.env.SATARK_QA_MAILDIR || '';
const evidenceDir = process.env.SATARK_QA_EVIDENCE_DIR || '';
const workerRunning = process.env.SATARK_QA_WORKER === '1';
const artifactDir = process.env.SATARK_WEB_ARTIFACTS || 'artifacts/hosted-journey';
// A Vercel preview behind Deployment Protection: run under `vercel env run` and the short-lived development token is
// sent as a request header (never logged). Without it, no header is added.
const protectionHeaders = process.env.VERCEL_OIDC_TOKEN ? { 'x-vercel-trusted-oidc-idp-token': process.env.VERCEL_OIDC_TOKEN, 'x-vercel-skip-toolbar': '1' } : undefined;
await fs.mkdir(artifactDir, { recursive: true });

const run = crypto.randomBytes(4).toString('hex');
const owner = { email: `owner-${run}@example.test`, password: 'Qa-' + crypto.randomBytes(18).toString('base64url') };
const analyst = { email: `analyst-${run}@example.test`, password: 'Qa-' + crypto.randomBytes(18).toString('base64url') };
const member = { email: `member-${run}@example.test`, password: 'Qa-' + crypto.randomBytes(18).toString('base64url') };
const workspaceA = `QA ${run} A`;
const workspaceB = `QA ${run} B`;

const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'satark-hosted-'));
const csv = path.join(dir, 'events.csv');
await fs.writeFile(csv, [
  'timestamp,source,summary,severity',
  '2026-11-18T09:12:04Z,auth.log,Failed password for root from 203.0.113.50 port 51122 ssh2,high',
  '2026-11-18T09:12:15Z,auth.log,Accepted password for deploy from 203.0.113.50 port 51152 ssh2,critical',
].join('\n'));
const original = path.join(dir, `original-${run}.txt`);
await fs.writeFile(original, `Original evidence ${run}\n`);

// The API refuses a code from a 30-second window it has already accepted (replay protection), so a second sign-in
// waits for the next window, as a person would.
let lastTotpWindow = -1;
async function freshTotp(secret) {
  while (Math.floor(Date.now() / 30000) <= lastTotpWindow) await new Promise(resolve => setTimeout(resolve, 500));
  lastTotpWindow = Math.floor(Date.now() / 30000);
  return totp(secret);
}

function totp(secret, now = Date.now()) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const char of secret.replace(/=+$/, '').toUpperCase()) bits += alphabet.indexOf(char).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map(byte => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30000)));
  const hmac = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = hmac[19] & 15;
  return String((hmac.readUInt32BE(offset) & 0x7fffffff) % 1e6).padStart(6, '0');
}

async function mailLink(pattern, recipient) {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const files = (await fs.readdir(mailDir)).sort().reverse();
    for (const file of files) {
      const text = (await fs.readFile(path.join(mailDir, file), 'utf8'))
        .replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
      if (!text.includes(recipient)) continue;
      const match = text.match(pattern);
      if (match) return match[0];
    }
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  throw new Error('No email to ' + recipient + ' matched ' + pattern);
}

async function findStoredFile(root, bytes) {
  for (const entry of await fs.readdir(root, { withFileTypes: true })) {
    const full = path.join(root, entry.name);
    if (entry.isDirectory()) { const found = await findStoredFile(full, bytes); if (found) return found; }
    else if (entry.isFile() && (await fs.readFile(full)).equals(bytes)) return full;
  }
  return null;
}

const browser = await chromium.launch({
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}),
});
const failures = [];
// Signed-out session probes return 401 by design, and the journey deliberately sends one sign-in without MFA.
const expected = [];
function watch(page) {
  page.on('pageerror', error => failures.push('pageerror: ' + error.message));
  page.on('console', message => {
    // Vercel injects its feedback toolbar into preview deployments; SATARK's CSP correctly blocks it. That one
    // platform script is not the app's error. Any other console error still fails the journey.
    const vercelToolbarBlocked = /^Loading the script 'https:\/\/vercel\.live\/[^']*' violates the following Content Security Policy/.test(message.text());
    if (message.type() === 'error' && !/Failed to load resource/.test(message.text()) && !vercelToolbarBlocked) failures.push('console: ' + message.text());
  });
  page.on('response', response => {
    if (response.status() < 400) return;
    const url = response.url();
    const method = response.request().method();
    if (url.endsWith('/api/auth/session') && response.status() === 401) return;
    const index = expected.findIndex(item => item.status === response.status() && method === item.method && url.includes(item.path));
    if (index >= 0) { expected.splice(index, 1); return; }
    failures.push(`${response.status()} ${method} ${url}`);
  });
}
const expect = (status, method, apiPath) => expected.push({ status, method, path: apiPath });

let step = 'start';
let currentPage = null;
async function stage(name, fn) {
  step = name;
  console.log('· ' + name);
  await fn();
}

async function click(page, name, apiPath, method = 'POST') {
  const response = apiPath ? page.waitForResponse(r => r.url().includes(apiPath) && r.request().method() === method, { timeout: 60000 }) : null;
  await page.getByRole('button', { name }).first().click();
  return response ? await response : null;
}

try {
  const context = await browser.newContext({ viewport: { width: 1366, height: 900 }, acceptDownloads: true, extraHTTPHeaders: protectionHeaders });
  const page = await context.newPage();
  currentPage = page;
  watch(page);

  await stage('anonymous route sweep', async () => {
    for (const route of ['/', '/investigate', '/url', '/qr', '/pdf-review', '/image-review', '/media-review', '/file-guard', '/native-sensor',
      '/firstlight', '/cases', '/reports', '/tools', '/learn', '/challenge', '/classroom', '/login', '/reset-password', '/verify-email', '/accept-invitation']) {
      const response = await page.goto(base + route, { waitUntil: 'networkidle' });
      assert.equal(response.status(), 200, route);
      await page.locator('h1').first().waitFor();
    }
    await page.goto(base + '/cases', { waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: 'Sign in to manage saved cases' }).waitFor();
  });

  await stage('sign up', async () => {
    await page.goto(base + '/login', { waitUntil: 'networkidle' });
    await page.getByRole('button', { name: 'Forgot password?' }).waitFor();
    await page.getByRole('button', { name: 'Create an account' }).click();
    await page.fill('#email', owner.email);
    await page.fill('#password', owner.password);
    assert.equal((await click(page, /^Create account$/, '/api/auth/signup')).status(), 201);
    await page.getByText('Account created.').waitFor();
    await page.getByText('Signed in as ' + owner.email).waitFor();
    await page.locator('.nav-cta', { hasText: 'Account' }).waitFor();
  });

  let recoveryCodes = [];
  let mfaSecret = '';
  await stage('enrol MFA', async () => {
    await click(page, /Set up authenticator MFA/, '/api/auth/mfa/enroll/start');
    mfaSecret = (await page.locator('#mfa-enroll-code').locator('xpath=ancestor::section[1]').locator('code').first().textContent()).trim();
    assert.match(mfaSecret, /^[A-Z2-7]{16,}$/);
    await page.fill('#mfa-enroll-code', await freshTotp(mfaSecret));
    assert.equal((await click(page, /Confirm and enable MFA/, '/api/auth/mfa/enroll/confirm')).status(), 200);
    await page.getByText('MFA is enabled.', { exact: false }).first().waitFor();
    recoveryCodes = (await page.locator('[role=status] li code').allTextContents()).map(code => code.trim());
    assert.ok(recoveryCodes.length >= 5, 'recovery codes are shown once');
  });

  await stage('create two workspaces', async () => {
    for (const name of [workspaceA, workspaceB]) {
      await page.goto(base + '/login', { waitUntil: 'networkidle' });
      await page.getByText('Signed in as').waitFor();
      await page.fill('#workspace', name);
      await page.getByRole('button', { name: 'Create workspace' }).click();
      await page.waitForURL('**/firstlight');
    }
    await page.goto(base + '/login', { waitUntil: 'networkidle' });
    await page.locator('.workspace-choice', { hasText: workspaceB }).waitFor();
    assert.equal(await page.locator('.workspace-choice', { hasText: workspaceA }).count(), 1);
  });

  let invitationLink = '';
  await stage('workspace invitations', async () => {
    await page.selectOption('#invite-workspace', { label: workspaceA });
    await page.fill('#invite-email', analyst.email);
    if (!mailDir) {
      expect(503, 'POST', '/api/workspaces/invitations');
      await click(page, 'Send invitation', '/api/workspaces/invitations');
      await page.getByRole('alert').filter({ hasText: /require configured SMTP/ }).waitFor();
      return;
    }
    assert.equal((await click(page, 'Send invitation', '/api/workspaces/invitations')).status(), 201);
    await page.getByText('Invitation sent.').waitFor();
    invitationLink = await mailLink(/https?:\/\/[^\s]+\/accept-invitation\?token=[\w-]+/, analyst.email);
    await page.fill('#invite-email', `revoke-${run}@example.test`);
    await click(page, 'Send invitation', '/api/workspaces/invitations');
    const revokeRow = page.locator('ul.workspace-list li', { hasText: `revoke-${run}@example.test` });
    await revokeRow.getByRole('button', { name: 'Revoke' }).click();
    await page.getByText('Invitation revoked.').waitFor();
    await revokeRow.waitFor({ state: 'detached' });
    await page.locator('ul.workspace-list li', { hasText: analyst.email }).waitFor();
  });

  await stage('sign out and sign in with MFA', async () => {
    await click(page, 'Sign out', '/api/auth/logout');
    await page.getByText('You have signed out.').waitFor();
    await page.locator('.nav-cta', { hasText: 'Sign in' }).waitFor();
    await page.fill('#email', owner.email);
    await page.fill('#password', owner.password);
    expect(401, 'POST', '/api/auth/login');
    await click(page, 'Sign in securely', '/api/auth/login');
    await page.getByRole('alert').filter({ hasText: /Authenticator code or recovery code/ }).waitFor();
    await page.fill('#mfa-code', await freshTotp(mfaSecret));
    assert.equal((await click(page, 'Sign in securely', '/api/auth/login')).status(), 200);
    await page.locator('.workspace-choice', { hasText: workspaceA }).click();
    await page.waitForURL('**/firstlight');
    await page.waitForLoadState('networkidle');
  });

  let caseRow;
  await stage('FIRSTLIGHT: import, save case, original evidence', async () => {
    await page.setInputFiles('input[type=file][accept*=csv]', csv);
    await page.getByText(/^Imported locally\./).waitFor();
    await page.locator('#persistent-workspace').scrollIntoViewIfNeeded();
    await page.waitForSelector('#persistent-case-title', { timeout: 30000 });
    await page.fill('#persistent-case-title', `Hosted case ${run}`);
    await page.getByRole('button', { name: /save case, evidence/i }).click();
    await page.getByText(/Saved case [0-9a-f]{8}: 2 new evidence records/).waitFor({ timeout: 30000 });
    await page.setInputFiles('#private-evidence-file', original);
    assert.equal((await click(page, /upload private file/i, '/api/evidence')).status(), 201);
    const digest = crypto.createHash('sha256').update(await fs.readFile(original)).digest('hex');
    await page.getByText('Private file uploaded. Server SHA-256: ' + digest).waitFor();
    caseRow = page.locator('.case-note').filter({ hasText: path.basename(original) }).first();
    await caseRow.getByRole('button', { name: /verify sha-256/i }).click();
    await page.getByText('SHA-256 verified · ' + digest).waitFor();
    const [download] = await Promise.all([page.waitForEvent('download'), caseRow.getByRole('button', { name: /download/i }).click()]);
    assert.deepEqual(await fs.readFile(await download.path()), await fs.readFile(original), 'download returns the uploaded bytes');
  });

  await stage('FIRSTLIGHT: note, assignment, audit chain', async () => {
    await page.fill('#case-note-draft', `Hosted note ${run}`);
    assert.equal((await click(page, /add immutable note/i, '/api/cases/notes')).status(), 201);
    await page.getByText(`Hosted note ${run}`).first().waitFor();
    await page.selectOption('#case-assignee', { index: 1 });
    await page.getByRole('button', { name: 'Save assignment' }).click();
    await page.getByText('Case assigned.', { exact: false }).waitFor();
    await page.getByRole('button', { name: /verify audit chain/i }).click();
    await page.getByText(/Audit chain valid · \d+ events checked/).waitFor();
    await page.getByText('Live response disabled or not configured', { exact: false }).first().waitFor();
    await page.getByText('Stored response audit chain verifies on this backend.').waitFor();
  });

  await stage('FIRSTLIGHT: reload saved case, ledger, investigation', async () => {
    await page.reload({ waitUntil: 'networkidle' });
    await page.locator('#persistent-workspace').scrollIntoViewIfNeeded();
    const savedCase = page.locator('#persistent-workspace button', { hasText: `Hosted case ${run}` }).first();
    await savedCase.waitFor({ timeout: 30000 });
    await savedCase.click();
    await page.getByText('Persistent case loaded from workspace storage.').waitFor();
    // Regression: uploaded original files are not ledger records and must not be reported as altered.
    await page.locator('.incident-nav button', { hasText: 'Evidence ledger' }).click();
    await page.getByRole('button', { name: 'Verify integrity' }).click();
    await page.getByText('Integrity check complete: all 2 current records match their stored digests.', { exact: false }).waitFor();
    assert.equal(await page.getByText(/Integrity check found \d+ mismatch/).count(), 0, 'saved event records verify after reload');
    const [ledger] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: /Export evidence JSON/ }).click()]);
    assert.equal(JSON.parse(await fs.readFile(await ledger.path(), 'utf8')).evidence?.length ?? 2, 2);
    await page.locator('.incident-nav button', { hasText: 'Findings & gaps' }).click();
    assert.equal((await click(page, /Run correlation investigation/, '/api/firstlight/investigate')).status(), 200);
    await page.getByText('Investigation complete.', { exact: false }).first().waitFor();
    assert.equal(await page.getByText(/hash mismatch and are quarantined/).count(), 0);
    for (const tab of ['Overview', 'Event timeline', 'Response review', 'Audit trail']) {
      await page.locator('.incident-nav button', { hasText: tab }).click();
      await page.locator('#firstlight-workspace-content h2').first().waitFor();
    }
    if (workerRunning) {
      await page.getByRole('button', { name: 'Run durable investigation' }).click();
      await page.getByText(/Job [0-9a-f]{8} · succeeded/).waitFor({ timeout: 90000 });
    }
  });

  await stage('workspace members', async () => {
    const other = await browser.newContext({ extraHTTPHeaders: protectionHeaders });
    const otherPage = await other.newPage();
    watch(otherPage);
    await otherPage.goto(base + '/login', { waitUntil: 'networkidle' });
    await otherPage.getByRole('button', { name: 'Create an account' }).click();
    await otherPage.fill('#email', member.email);
    await otherPage.fill('#password', member.password);
    await click(otherPage, /^Create account$/, '/api/auth/signup');
    await otherPage.getByText('Account created.').waitFor();
    await other.close();
    await page.fill('#workspace-member-email', member.email);
    await page.selectOption('#workspace-member-role', 'viewer');
    await page.getByRole('button', { name: 'Add workspace member' }).click();
    await page.getByText('Workspace member added.', { exact: false }).waitFor();
    const roleSelect = page.getByLabel('Role for ' + member.email);
    await roleSelect.selectOption('analyst');
    await page.getByText('Workspace role updated.').waitFor();
    page.once('dialog', dialog => dialog.accept());
    await page.locator('li, div', { has: roleSelect }).last().getByRole('button', { name: 'Remove' }).click();
    await page.getByText('Workspace membership removed.').waitFor();
  });

  if (evidenceDir) await stage('tampered original is refused', async () => {
    const stored = await findStoredFile(evidenceDir, await fs.readFile(original));
    assert.ok(stored, 'stored original evidence object');
    await fs.writeFile(stored, 'altered after upload\n');
    await page.reload({ waitUntil: 'networkidle' });
    await page.locator('#persistent-workspace').scrollIntoViewIfNeeded();
    await page.locator('#persistent-workspace button', { hasText: `Hosted case ${run}` }).first().click();
    await page.getByText('Persistent case loaded from workspace storage.').waitFor();
    caseRow = page.locator('.case-note').filter({ hasText: path.basename(original) }).first();
    await caseRow.getByRole('button', { name: /verify sha-256/i }).click();
    await page.getByText(/Original file integrity mismatch/).waitFor();
    expect(409, 'GET', '/download');
    await caseRow.getByRole('button', { name: /download/i }).click();
    await page.getByRole('alert').filter({ hasText: /integrity/i }).waitFor();
  });

  await stage('Cases page', async () => {
    await page.goto(base + '/cases', { waitUntil: 'networkidle' });
    await page.getByText(`Hosted case ${run}`).first().waitFor({ timeout: 20000 });
    await page.fill('#new-case-title', `Cases page ${run}`);
    await page.selectOption('#new-case-severity', 'high');
    await page.getByRole('button', { name: /create saved case/i }).click();
    await page.getByText('Case created and saved to this workspace.').waitFor();
    await page.getByRole('button', { name: `Edit title for Cases page ${run}` }).click();
    await page.locator('input[id^=case-title-]').fill(`Cases page ${run} renamed`);
    await page.getByRole('button', { name: 'Save title' }).click();
    await page.getByRole('button', { name: `Edit title for Cases page ${run} renamed` }).waitFor();
    await page.getByLabel(`Status for Cases page ${run} renamed`).selectOption('contained');
    await page.getByText('Case updated.').waitFor();
    await page.getByLabel(`Severity for Cases page ${run} renamed`).selectOption('critical');
    await page.waitForFunction(() => document.querySelectorAll('select[id^=case-severity-]:not([disabled])').length > 0);
    await page.fill('#case-search', 'renamed');
    assert.equal(await page.getByText(`Hosted case ${run}`).count(), 0, 'search filters the register');
    await page.fill('#case-search', '');
    await page.getByRole('button', { name: 'Refresh cases' }).click();
    await page.getByText('Case list refreshed.').waitFor();
    await page.selectOption('#case-workspace-select', { label: workspaceB + ' · owner' });
    await page.getByText('No cases in this workspace yet').waitFor();
    assert.equal(await page.getByText(`Hosted case ${run}`).count(), 0, 'cases stay inside their workspace');
    await page.selectOption('#case-workspace-select', { label: workspaceA + ' · owner' });
    await page.getByText(`Hosted case ${run}`).first().waitFor();
  });

  await stage('Reports', async () => {
    await page.goto(base + '/reports', { waitUntil: 'networkidle' });
    const caseSelect = page.locator('#report-case-select');
    await caseSelect.waitFor({ timeout: 20000 });
    const label = (await caseSelect.locator('option').allTextContents()).find(text => text.includes(`Hosted case ${run}`));
    assert.ok(label, 'saved case is offered for reports');
    await caseSelect.selectOption({ label });
    await page.locator('.report-history-row').first().waitFor();
    const before = await page.locator('.report-history-row').count();
    await page.fill('#notes', `Hosted report notes ${run}`);
    assert.equal((await click(page, /Save notes and analysis as report/, '/api/reports')).status(), 201);
    await page.getByText(/Saved immutable case-backed report snapshot\. SHA-256: [0-9a-f]{64}/).waitFor();
    await page.locator('.report-history-row').nth(before).waitFor();
    const row = page.locator('.report-history-row').first();
    for (const [name, check] of [
      [/export JSON/, bytes => assert.ok(JSON.parse(bytes.toString('utf8')))],
      [/save HTML/, bytes => assert.match(bytes.toString('utf8'), /<!doctype html/i)],
      [/save PDF/, bytes => assert.equal(bytes.subarray(0, 5).toString('ascii'), '%PDF-')],
    ]) {
      const [file] = await Promise.all([page.waitForEvent('download'), row.getByRole('button', { name }).click()]);
      check(await fs.readFile(await file.path()));
    }
    await page.getByText(/verified its SHA-256 digest/).first().waitFor();
    for (const name of [/notes \(\.txt\)/, /notes \(\.json\)/, /report \(\.html\)/, /report \(\.pdf\)/]) {
      const [file] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name }).click()]);
      assert.ok((await fs.stat(await file.path())).size > 0);
    }
  });

  if (mailDir) await stage('accept invitation', async () => {
    const invited = await browser.newContext({ extraHTTPHeaders: protectionHeaders });
    const invitedPage = await invited.newPage();
    watch(invitedPage);
    await invitedPage.goto(invitationLink, { waitUntil: 'networkidle' });
    await invitedPage.getByText(/Sign in or create an account using the invited email address/).waitFor();
    await invitedPage.goto(base + '/login', { waitUntil: 'networkidle' });
    await invitedPage.getByRole('button', { name: 'Create an account' }).click();
    await invitedPage.fill('#email', analyst.email);
    await invitedPage.fill('#password', analyst.password);
    await click(invitedPage, /^Create account$/, '/api/auth/signup');
    await invitedPage.getByText('Account created.').waitFor();
    await invitedPage.goto(invitationLink, { waitUntil: 'networkidle' });
    await invitedPage.getByText('You joined ' + workspaceA + '.').waitFor();
    expect(400, 'POST', '/api/workspaces/invitations/accept');
    await invitedPage.goto(invitationLink, { waitUntil: 'networkidle' });
    await invitedPage.getByText(/invalid, expired, or already used/).waitFor();
    await invitedPage.goto(base + '/login', { waitUntil: 'networkidle' });
    await invitedPage.locator('.workspace-choice', { hasText: workspaceA }).waitFor();
    await invited.close();
  });

  if (mailDir) await stage('password reset', async () => {
    const anonymous = await browser.newContext({ extraHTTPHeaders: protectionHeaders });
    const resetPage = await anonymous.newPage();
    watch(resetPage);
    await resetPage.goto(base + '/login', { waitUntil: 'networkidle' });
    await resetPage.getByRole('button', { name: 'Forgot password?' }).click();
    await resetPage.fill('#email', analyst.email);
    await click(resetPage, 'Send recovery link', '/api/auth/password-reset/request');
    await resetPage.getByText(/a recovery link will be sent/).waitFor();
    const link = await mailLink(/https?:\/\/[^\s]+\/reset-password\?token=[\w-]+/, analyst.email);
    analyst.password = 'Qa-' + crypto.randomBytes(18).toString('base64url');
    await resetPage.goto(link, { waitUntil: 'networkidle' });
    await resetPage.fill('#password', analyst.password);
    await resetPage.fill('#confirm-password', analyst.password);
    assert.equal((await click(resetPage, 'Update password', '/api/auth/password-reset/complete')).status(), 200);
    await resetPage.goto(base + '/login', { waitUntil: 'networkidle' });
    await resetPage.fill('#email', analyst.email);
    await resetPage.fill('#password', analyst.password);
    assert.equal((await click(resetPage, 'Sign in securely', '/api/auth/login')).status(), 200);
    await resetPage.getByText('Signed in as ' + analyst.email).waitFor();
    await anonymous.close();
  });

  await stage('disable MFA', async () => {
    await page.goto(base + '/login', { waitUntil: 'networkidle' });
    await page.fill('#mfa-disable-password', owner.password);
    await page.fill('#mfa-disable-code', recoveryCodes[0]);
    const disabled = page.waitForResponse(r => r.url().includes('/api/auth/mfa/disable'));
    await page.getByRole('button', { name: /Disable MFA/ }).click();
    assert.equal((await disabled).status(), 200);
    await page.locator('#password').waitFor({ timeout: 30000 });
    await page.fill('#email', owner.email);
    await page.fill('#password', owner.password);
    assert.equal((await click(page, 'Sign in securely', '/api/auth/login')).status(), 200);
    await page.getByText('Signed in as ' + owner.email).waitFor();
    await page.getByRole('button', { name: /Set up authenticator MFA/ }).waitFor();
  });

  assert.deepEqual(failures, [], 'unexpected failures: ' + failures.join('; '));
  assert.deepEqual(expected, [], 'expected errors that did not happen: ' + JSON.stringify(expected));
  console.log('Hosted journey passed' + (mailDir ? ' (with local SMTP)' : '') + (evidenceDir ? ' (with tamper check)' : '') + (workerRunning ? ' (with worker)' : '') + '.');
} catch (error) {
  if (currentPage) await currentPage.screenshot({ path: path.join(artifactDir, 'failure.png'), fullPage: true }).catch(() => {});
  console.error(`Hosted journey failed at "${step}". Other failures: ${failures.join('; ') || 'none'}`);
  throw error;
} finally {
  await browser.close();
  await fs.rm(dir, { recursive: true, force: true });
}
