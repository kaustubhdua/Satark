import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const require = createRequire(import.meta.url);
const axePath = require.resolve('axe-core/axe.min.js');
const baseURL = process.env.SATARK_WEB_URL || 'http://127.0.0.1:3000';
const ffmpegPath = process.env.SATARK_FFMPEG_PATH || 'ffmpeg';
const learningDataDir = process.env.SATARK_WEB_LEARNING_DATA || fileURLToPath(new URL('../src/data/learning/', import.meta.url));
const artifactDir = process.env.SATARK_WEB_ARTIFACTS || 'artifacts/web';
await fs.mkdir(artifactDir, { recursive: true });

const failures = [];

function makeMinimalPdf(text) {
  const safe = text.replace(/[\\()]/g, match => '\\' + match).replace(/[^\x20-\x7e]/g, ' ');
  const stream = 'BT /F1 12 Tf 50 740 Td (' + safe + ') Tj ET';
  const objects = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n',
    '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    '5 0 obj\n<< /Length ' + Buffer.byteLength(stream, 'ascii') + ' >>\nstream\n' + stream + '\nendstream\nendobj\n',
  ];
  let output = '%PDF-1.4\n';
  const offsets = [0];
  for (const object of objects) {
    offsets.push(Buffer.byteLength(output, 'ascii'));
    output += object;
  }
  const xrefOffset = Buffer.byteLength(output, 'ascii');
  output += 'xref\n0 6\n0000000000 65535 f \n';
  for (const offset of offsets.slice(1)) {
    output += String(offset).padStart(10, '0') + ' 00000 n \n';
  }
  output += 'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n' + xrefOffset + '\n%%EOF\n';
  return Buffer.from(output, 'ascii');
}

const browser = await chromium.launch({
  headless: true,
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH }
    : {}),
});
const routes = [
  { path: '/', heading: /SATARK|SENTINEL/i },
  { path: '/investigate', heading: /investigate|analysis|suspicious/i },
  { path: '/url', heading: /inspect the link|URL structure review/i },
  { path: '/image-review', heading: /image review|inspect the image|image metadata/i },
  { path: '/tools', heading: /every tool|capability directory/i },
  { path: '/qr', heading: /decode first|QR investigation/i },
  { path: '/firstlight', heading: /FIRSTLIGHT/i },
  { path: '/reports', heading: /report/i },
  { path: '/pdf-review', heading: /review the document|document review/i },
  { path: '/cases', heading: /manage saved cases|case management/i },
  { path: '/media-review', heading: /inspect the frames|media review/i },
  { path: '/learn', heading: /learn|safety|social-engineering|pause\. verify\. then act/i },
  { path: '/challenge', heading: /spot the scam|welcome back/i },
  { path: '/classroom', heading: /teach from a live session/i },
  { path: '/login', heading: /investigations that|welcome back|no account/i },
  { path: '/reset-password', heading: /secure access|restored/i },
  { path: '/accept-invitation', heading: /work together|workspace invitation/i },
  { path: '/verify-email', heading: /confirm your|account verification/i },
  { path: '/native-sensor', heading: /inspect endpoint logs/i },
];

async function inspectViewport(viewport, label) {
  const page = await browser.newPage({ viewport });
  page.setDefaultTimeout(12_000);
  page.on('pageerror', error => failures.push(`${label}: uncaught browser error: ${error.message}`));
  // FIRSTLIGHT is intentionally session-gated. Seed a clearly fake, client-only
  // session fixture on that route so this browser smoke can exercise its UI;
  // server APIs still reject the non-provider token and no auth gate is bypassed.
  await page.addInitScript(() => {
    if (window.location.pathname === '/firstlight') {
      localStorage.setItem('satark:auth-session:v1', JSON.stringify({
        access_token: 'browser-smoke-not-a-real-access-token',
        refresh_token: 'browser-smoke-not-a-real-refresh-token',
        expires_at: Date.now() + 60 * 60 * 1000,
        user: { id: '11111111-1111-4111-8111-111111111111', email: 'browser-smoke@example.invalid' },
      }));
    }
    if (window.location.pathname === '/qr') {
      const state = { formats: null, sourceDimensions: null };
      Object.defineProperty(window, '__satarkQrSmoke', { value: state });
      Object.defineProperty(window, 'BarcodeDetector', {
        configurable: true,
        value: class {
          constructor(options) { state.formats = options?.formats ?? null; }
          async detect(source) {
            state.sourceDimensions = [source.width, source.height];
            return [{ rawValue: 'https://example.invalid/login' }];
          }
        },
      });
    }
    if (window.location.pathname === '/cases') {
      localStorage.setItem('satark:active-tenant:v1', '22222222-2222-4222-8222-222222222222');
    }
    if (window.location.pathname === '/reports') {
      const removeItem = Storage.prototype.removeItem;
      Storage.prototype.removeItem = function (key) {
        if (key === 'satark:last-analysis:v1') throw new DOMException('storage blocked', 'SecurityError');
        return removeItem.call(this, key);
      };
    }
  });
  for (const route of routes) {
    let mockCaseRole = 'owner';
    let mockCases = [{
      id: '33333333-3333-4333-8333-333333333333',
      tenant_id: '22222222-2222-4222-8222-222222222222',
      title: 'Browser smoke case', status: 'open', severity: 'low', assigned_to: null,
      created_by: '11111111-1111-4111-8111-111111111111',
      created_at: '2026-12-01T00:00:00.000Z', updated_at: '2026-12-01T00:00:00.000Z', metadata: {},
    }];
    let nextMockCaseNumber = 0;
    if (route.path === '/cases') {
      // Keep this workflow in hosted mode; otherwise the health probe activates
      // browser-only IndexedDB and correctly bypasses the mocked hosted API.
      await page.route('**/api/health', route => route.fulfill({
        status: 200, contentType: 'application/json',
        body: JSON.stringify({ checks: { persistentStorage: { configured: true } } }),
      }));
      await page.route('**/api/auth/session', route => route.fulfill({
        status: 200, contentType: 'application/json',
        body: JSON.stringify({ user: { id: '11111111-1111-4111-8111-111111111111' }, expires_in: 259200 }),
      }));
      await page.route('**/api/workspaces', route => route.fulfill({
        status: 200, contentType: 'application/json',
        body: JSON.stringify({ workspaces: [{ id: '22222222-2222-4222-8222-222222222222', name: 'Browser smoke workspace', role: mockCaseRole }] }),
      }));
      await page.route('**/api/cases*', async route => {
        const request = route.request();
        const method = request.method();
        if (method === 'GET') return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ cases: mockCases }) });
        const payload = request.postDataJSON();
        if (method === 'POST') {
          const now = new Date().toISOString();
          const created = {
            id: `44444444-4444-4444-8444-${String(++nextMockCaseNumber).padStart(12, '0')}`,
            tenant_id: payload.tenant_id, title: payload.title, status: 'open', severity: payload.severity,
            assigned_to: null, created_by: '11111111-1111-4111-8111-111111111111',
            created_at: now, updated_at: now, metadata: {},
          };
          mockCases = [created, ...mockCases];
          return route.fulfill({ status: 201, contentType: 'application/json', body: JSON.stringify({ case: created }) });
        }
        if (method === 'PATCH') {
          const index = mockCases.findIndex(item => item.id === (payload.id || payload.case_id));
          if (index < 0) return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: 'Case not found.' }) });
          mockCases[index] = { ...mockCases[index], ...payload, updated_at: new Date().toISOString() };
          return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ case: mockCases[index] }) });
        }
        return route.fulfill({ status: 405, contentType: 'application/json', body: JSON.stringify({ error: 'Method not allowed.' }) });
      });
    }
    const response = await page.goto(baseURL + route.path, { waitUntil: 'networkidle' });
    assert.ok(response && response.status() < 400, `${label}: ${route.path} returned ${response?.status()}`);
    const responseHeaders = await response.allHeaders();
    assert.match(responseHeaders['content-security-policy'] || '', /object-src 'none'/,
      `${label}: CSP must deny object embeds on ${route.path}`);
    assert.match(responseHeaders['content-security-policy'] || '', /frame-ancestors 'none'/,
      `${label}: CSP must prevent framing on ${route.path}`);
    assert.match(responseHeaders['strict-transport-security'] || '', /max-age=31536000/,
      `${label}: HSTS must be present on ${route.path}`);
    await page.locator('body').waitFor();
    // Route transitions must be a fixed, temporary overlay, never normal-flow
    // content that leaves a large brand card above every page.
    await page.waitForFunction(() => {
      const veil = document.querySelector('.route-veil');
      return !!veil && getComputedStyle(veil).visibility === 'hidden';
    });
    const veilLayout = await page.locator('.route-veil').evaluate(element => ({
      position: getComputedStyle(element).position,
      opacity: getComputedStyle(element).opacity,
      pointerEvents: getComputedStyle(element).pointerEvents,
    }));
    assert.equal(veilLayout.position, 'fixed', `${label}: route veil must not occupy document flow`);
    assert.equal(veilLayout.opacity, '0', `${label}: route veil must be hidden when idle`);
    assert.equal(veilLayout.pointerEvents, 'none', `${label}: hidden route veil must not block controls`);

    // Run axe against every primary route at every supported smoke viewport.
    await page.addScriptTag({ path: axePath });
    const axeResults = await page.evaluate(async () => await globalThis.axe.run(document, {
      runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'best-practice'] },
    }));
    assert.deepEqual(axeResults.violations.map(violation => ({
      id: violation.id,
      impact: violation.impact,
      targets: violation.nodes.map(node => node.target),
    })), [], `${label}: axe accessibility violations on ${route.path}`);

    // Catch structural accessibility regressions on every route and viewport.
    const semantics = await page.evaluate(() => ({
      language: document.documentElement.lang,
      mainLandmarks: document.querySelectorAll('main').length,
      primaryHeadings: document.querySelectorAll('h1').length,
      imagesWithoutAlt: document.querySelectorAll('img:not([alt])').length,
      duplicateIds: [...document.querySelectorAll('[id]')].map(element => element.id)
        .filter((id, index, ids) => ids.indexOf(id) !== index).filter((id, index, ids) => ids.indexOf(id) === index),
      unnamedVisibleControls: [...document.querySelectorAll('button, a[href], input:not([type="hidden"]), select, textarea')]
        .filter(element => {
          const style = getComputedStyle(element);
          if (style.display === 'none' || style.visibility === 'hidden' || element.getClientRects().length === 0) return false;
          const labelledBy = (element.getAttribute('aria-labelledby') || '').split(/\s+/)
            .map(id => document.getElementById(id)?.innerText || '').join(' ').trim();
          const nativeLabel = element.labels ? [...element.labels].map(label => label.innerText).join(' ').trim() : '';
          const text = (element.innerText || element.textContent || '').trim();
          const imageAlt = element.getAttribute('alt') || '';
          return ![
            element.getAttribute('aria-label') || '',
            labelledBy,
            nativeLabel,
            imageAlt,
            element.getAttribute('title') || '',
            text,
          ].some(name => name.trim().length > 0);
        })
        .map(element => ({ tag: element.tagName.toLowerCase(), type: element.getAttribute('type'), id: element.id, html: element.outerHTML.slice(0, 180) })),
    }));
    assert.equal(semantics.language, 'en', `${label}: document language must be declared on ${route.path}`);
    assert.equal(semantics.mainLandmarks, 1, `${label}: expected one main landmark on ${route.path}: ${JSON.stringify(semantics)}`);
    assert.equal(semantics.primaryHeadings, 1, `${label}: expected one primary heading on ${route.path}: ${JSON.stringify(semantics)}`);
    assert.equal(semantics.imagesWithoutAlt, 0, `${label}: every image needs an alt attribute on ${route.path}`);
    assert.deepEqual(semantics.duplicateIds, [], `${label}: duplicate IDs break label and landmark references on ${route.path}: ${JSON.stringify(semantics.duplicateIds)}`);
    assert.deepEqual(semantics.unnamedVisibleControls, [], `${label}: visible interactive controls need accessible names on ${route.path}: ${JSON.stringify(semantics.unnamedVisibleControls)}`);

    await page.keyboard.press('Tab');
    assert.equal(await page.evaluate(() => document.activeElement?.classList.contains('skip-link')), true,
      `${label}: skip link should be the first keyboard focus target on ${route.path}`);
    const bodyText = await page.locator('body').innerText();
    assert.match(bodyText, route.heading, `${label}: expected route content missing at ${route.path}`);
    if (route.path === '/investigate' && viewport.width <= 920) {
      const toggle = page.locator('.mobile-nav-toggle');
      assert.equal(await toggle.getAttribute('aria-label'), 'Open navigation menu');
      await toggle.click();
      assert.equal(await toggle.getAttribute('aria-label'), 'Close navigation menu');
      assert.equal(await toggle.getAttribute('aria-expanded'), 'true', `${label}: mobile navigation should open`);
      await page.keyboard.press('Tab');
      await page.keyboard.press('Escape');
      assert.equal(await toggle.getAttribute('aria-expanded'), 'false', `${label}: Escape should close mobile navigation`);
      assert.equal(await toggle.getAttribute('aria-label'), 'Open navigation menu');
      assert.equal(await page.evaluate(() => document.activeElement?.classList.contains('mobile-nav-toggle')), true,
        `${label}: Escape should return keyboard focus to the mobile navigation toggle`);
    }
    if (route.path === '/firstlight') {
      assert.match(bodyText, /Configuration is not proof of operation\./,
        `${label}: FIRSTLIGHT must distinguish configured integrations from verified operation`);
      const readiness = page.locator('.fl-readiness');
      await readiness.waitFor({ state: 'visible' });
      const readinessState = await readiness.locator('.fl-readiness-state').innerText();
      assert.match(readinessState, /STATUS UNAVAILABLE|CHECKING…|PROBE REPORTED · VERIFY RESULT|CONFIGURATION ONLY/,
        `${label}: readiness badge must not imply an unverified provider is healthy`);
      // Do not let the route-scoped fixture affect the later sign-in smoke test.
      await page.evaluate(() => localStorage.removeItem('satark:auth-session:v1'));
    }
    if (route.path === '/') {
      const deferredReadiness = page.locator('.readiness-lazy-placeholder');
      assert.equal(await deferredReadiness.count(), 1,
        `${label}: below-the-fold service readiness should start as a deferred placeholder`);
      assert.equal(await page.locator('.readiness-banner:not(.readiness-lazy-placeholder)').count(), 0,
        `${label}: service readiness module must not render before its section is approached`);
      await deferredReadiness.scrollIntoViewIfNeeded();
      await page.waitForFunction(() => !!document.querySelector('.readiness-banner:not(.readiness-lazy-placeholder)'));
      const disclosure = page.locator('.tools-disclosure');
      // Force the disclosure into its expanded state instead of toggling it.
      // A click is state-dependent and can accidentally close it if browser
      // state or a prior interaction already left it open.
      await disclosure.evaluate(element => { element.open = true; });
      const qrLink = disclosure.getByRole('link', { name: /open qr decoder/i });
      assert.equal(await qrLink.getAttribute('href'), '/qr', 'home QR capability must open the implemented local decoder');
      const qrCard = disclosure.locator('.tool-card').filter({ hasText: 'QR-code investigation' });
      assert.match((await qrCard.textContent()) || '', /bundled fallback decoder|cross-browser decoding/i,
        'home QR copy must disclose remaining capability limits');
    }
    if (!['/', '/login', '/reset-password', '/accept-invitation', '/verify-email'].includes(route.path)) {
      assert.equal(await page.locator('.nav-links a[aria-current="page"]').count(), 1,
        `${label}: exactly one current navigation link expected at ${route.path}`);
    }
    const dimensions = await page.evaluate(() => ({
      viewport: document.documentElement.clientWidth,
      document: document.documentElement.scrollWidth,
      body: document.body.scrollWidth,
      offenders: [...document.querySelectorAll('body *')]
        .map(element => {
          const rect = element.getBoundingClientRect();
          return {
            tag: element.tagName.toLowerCase(),
            className: typeof element.className === 'string' ? element.className.slice(0, 90) : '',
            text: (element.textContent || '').trim().replace(/\s+/g, ' ').slice(0, 50),
            right: Math.round(rect.right),
            width: Math.round(rect.width),
          };
        })
        .filter(element => element.right > document.documentElement.clientWidth + 1)
        .slice(0, 8),
    }));
    assert.ok(dimensions.document <= dimensions.viewport + 1,
      `${label}: horizontal overflow at ${route.path}: ${JSON.stringify(dimensions)}`);
    if (route.path === '/') {
      const start = page.getByRole('link', { name: /start an investigation/i });
      await start.click();
      await page.waitForURL(/\/investigate$/);
      assert.equal(await page.getByRole('button', { name: /analyze content/i }).isDisabled(), true,
        'focused investigation route should keep analysis disabled until content is entered');
    }
    if (route.path === '/investigate') {
      const analyzeButton = page.getByRole('button', { name: /analyze content/i });
      assert.equal(await analyzeButton.isDisabled(), true, 'investigation should be disabled for empty input');
      const input = page.getByLabel('Suspicious URL or message');
      await input.fill('Synthetic training example: urgent password verification at example.invalid');
      assert.equal(await analyzeButton.isDisabled(), false, 'investigation should enable for non-empty input');
      assert.match(await page.locator('#content-hint').innerText(), /\d+ \/ 12,000 characters/);
      await input.fill('');
      assert.equal(await analyzeButton.isDisabled(), true, 'investigation should disable again when cleared');
    }
    if (route.path === '/login' && await page.getByRole('heading', { name: /no account/i }).isVisible().catch(() => false)) {
      // Browser-only mode: there is no account to sign in to; the page must say so and link onward.
      assert.equal(await page.getByRole('link', { name: /open my cases/i }).isVisible(), true, 'browser-only login page must link to the local cases');
    } else if (route.path === '/login') {
      assert.equal(await page.getByLabel('Email address').isVisible(), true, 'workspace sign-in email must be labelled and visible');
      assert.equal(await page.getByLabel('Password').isVisible(), true, 'workspace sign-in password must be labelled and visible');
      assert.equal(await page.getByRole('button', { name: 'Sign in securely' }).isVisible(), true, 'workspace sign-in action must be accessible');
    }
    if (route.path === '/reset-password') {
      await page.getByRole('alert').filter({ hasText: /recovery link is missing or expired/i }).waitFor();
      assert.equal(new URL(page.url()).hash, '', 'invalid recovery links must not remain in the visible URL');
      assert.equal(await page.getByRole('link', { name: /sign in/i }).count() > 0, true,
        'password recovery must provide a route back to sign-in');
    }
    if (route.path === '/accept-invitation') {
      await page.getByText(/invitation link is missing or invalid/i).waitFor();
      assert.equal(new URL(page.url()).search, '', 'invalid invitation tokens must not remain in the visible URL');
      assert.equal(await page.getByRole('link', { name: /go to sign in/i }).count(), 1,
        'invalid invitations must provide a sign-in recovery path');
    }
    if (route.path === '/verify-email') {
      await page.getByText(/verification link is missing or invalid/i).waitFor();
      assert.equal(new URL(page.url()).search, '', 'invalid verification tokens must not remain in the visible URL');
      assert.equal(await page.getByRole('link', { name: /back to sign in/i }).count(), 1,
        'invalid verification links must provide a sign-in recovery path');
    }
    if (route.path === '/native-sensor') {
      await page.getByRole('heading', { name: /inspect endpoint logs/i }).waitFor();
      await page.getByText(/first-party Python collector/i).waitFor();
      await page.getByRole('link', { name: /view sensor source/i }).waitFor();
      await page.getByRole('link', { name: /read operator guide/i }).waitFor();
      await page.getByRole('heading', { name: /limitations/i }).waitFor();
    const sample = Array.from({ length: 6 }, (_, i) => `Nov 20 10:00:${String(10 + i).padStart(2, '0')} host sshd[1]: Failed password for admin from 203.0.113.9 port 22 ssh2`).join('\n');
    await page.getByLabel(/or paste log lines/i).fill(sample);
    await page.getByRole('button', { name: /parse events locally/i }).click();
    await page.getByText(/Repeated failed SSH logins from one source/i).waitFor();
    await page.getByRole('button', { name: /export alerts/i }).waitFor();
    }
    if (route.path === '/url') {
      const urlInput = page.getByLabel('URL or hostname');
      const inspectButton = page.getByRole('button', { name: /inspect URL locally/i });
      assert.equal(await inspectButton.isDisabled(), true, 'URL inspection should be disabled for empty input');
      await urlInput.fill('https://example.com/account?token=synthetic-secret');
      assert.equal(await inspectButton.isDisabled(), false, 'URL inspection should enable for non-empty input');
      await inspectButton.click();
      await page.getByText(/not a verdict/i).waitFor();
      const resultText = await page.locator('[aria-labelledby="url-result-heading"]').innerText();
      assert.match(resultText, /example\.com/i);
      assert.equal(resultText.includes('synthetic-secret'), false, 'URL query values must not be rendered in findings');
      await urlInput.fill('javascript:alert(1)');
      await inspectButton.click();
      await page.getByRole('alert').filter({ hasText: /only HTTP|valid URL|unsupported/i }).waitFor();
      await page.getByRole('button', { name: /^clear$/i }).click();
      assert.equal(await urlInput.inputValue(), '', 'clear must reset URL input');
      assert.equal(await page.getByRole('alert').filter({ hasText: /Only HTTP and HTTPS URLs can be inspected/i }).count(), 0,
        'clear must remove the URL validation error');
    }
    if (route.path === '/reports') {
      const notes = page.getByLabel('Review notes');
      const exportButton = page.getByRole('button', { name: /export notes.*txt/i });
      const jsonExportButton = page.getByRole('button', { name: /export notes.*json/i });
      assert.equal(await exportButton.isDisabled(), true, 'export should be disabled when notes and analysis are empty');
      await page.evaluate(() => sessionStorage.setItem('satark:last-analysis:v1', JSON.stringify({
        schema_version: 1,
        created_at: '2026-10-13T00:00:00.000Z',
        analysis: {
          threat_category: 'Suspicious', risk_score: 72, summary: 'Synthetic browser test summary',
          key_indicators: ['Urgent credential request'], recommendations: ['Verify through official channel'],
          deterministic_signals: ['Urgency language'], limitations: ['Synthetic test result'],
          model: 'test-model', notice: 'Triage only',
        },
      })));
      await page.reload({ waitUntil: 'networkidle' });
      await page.getByText('Synthetic browser test summary').waitFor();
      assert.equal(await exportButton.isDisabled(), false, 'analysis-only report should be exportable without notes');
      const analysisOnlyTxtPromise = page.waitForEvent('download');
      await exportButton.click();
      const analysisOnlyTxt = await analysisOnlyTxtPromise;
      assert.equal(analysisOnlyTxt.suggestedFilename(), 'satark-review-notes.txt');
      const analysisOnlyTxtPath = await analysisOnlyTxt.path();
      assert.ok(analysisOnlyTxtPath);
      assert.match(await fs.readFile(analysisOnlyTxtPath, 'utf8'), /Synthetic browser test summary/);
      const analysisOnlyPromise = page.waitForEvent('download');
      await jsonExportButton.click();
      const analysisOnlyDownload = await analysisOnlyPromise;
      assert.equal(analysisOnlyDownload.suggestedFilename(), 'satark-review-notes.json');
      const analysisOnlyPath = await analysisOnlyDownload.path();
      assert.ok(analysisOnlyPath);
      const analysisOnlyPayload = JSON.parse(await fs.readFile(analysisOnlyPath, 'utf8'));
      assert.equal(analysisOnlyPayload.analysis_snapshot.analysis.summary, 'Synthetic browser test summary');
      assert.equal(analysisOnlyPayload.notes, '');
      assert.equal(analysisOnlyPayload.provenance.analysis_included, true);
      await notes.fill('Synthetic review note: verify sender through official channel.');
      assert.equal(await exportButton.isDisabled(), false, 'export should enable after notes are entered');
      assert.equal(await exportButton.isDisabled(), false, 'export should enable after notes are entered');
      const downloadPromise = page.waitForEvent('download');
      await exportButton.click();
      const download = await downloadPromise;
      assert.equal(download.suggestedFilename(), 'satark-review-notes.txt');
      assert.equal(await jsonExportButton.isDisabled(), false, 'JSON export should remain enabled after notes are entered');
      const jsonDownloadPromise = page.waitForEvent('download');
      await jsonExportButton.click();
      const jsonDownload = await jsonDownloadPromise;
      assert.equal(jsonDownload.suggestedFilename(), 'satark-review-notes.json');
      const jsonPath = await jsonDownload.path();
      assert.ok(jsonPath, 'JSON export should produce a readable download');
      const jsonPayload = JSON.parse(await fs.readFile(jsonPath, 'utf8'));
      assert.equal(jsonPayload.schema_version, 1);
      assert.equal(jsonPayload.report_type, 'review-notes-with-optional-session-analysis');
      assert.equal(jsonPayload.analysis_snapshot.analysis.summary, 'Synthetic browser test summary');
      assert.equal(jsonPayload.provenance.analysis_included, true);
      assert.equal(jsonPayload.provenance.submitted_source_text_saved, false);
      assert.equal(jsonPayload.notes, await notes.inputValue().then(value => value.trim()));
      assert.ok(Array.isArray(jsonPayload.limitations) && jsonPayload.limitations.length > 0,
        'JSON export should explain its evidence and certification limitations');
      await page.getByRole('status').filter({ hasText: /download manager/i }).waitFor();
      await page.getByRole('button', { name: /clear notes/i }).click();
      assert.equal(await notes.inputValue(), '');
      assert.equal(await exportButton.isDisabled(), false, 'analysis-only export should remain available after clearing notes');
      await page.getByRole('button', { name: 'Remove session analysis' }).click();
      await page.getByRole('alert').filter({ hasText: /storage blocked removal/i }).waitFor();
      await page.getByText('Suspicious · Risk signal 72/100').waitFor();
      assert.equal(await exportButton.isDisabled(), false,
        'a failed storage removal must retain the analysis and keep its export available');
    }
    if (route.path === '/cases') {
      await page.getByText('Browser smoke case', { exact: true }).waitFor();
      await page.locator('#new-case-title').fill('Synthetic browser-created case');
      await page.locator('#new-case-severity').selectOption('high');
      await page.getByRole('button', { name: /create saved case/i }).click();
      await page.getByText('Synthetic browser-created case', { exact: true }).waitFor();
      await page.getByRole('button', { name: 'Edit title for Synthetic browser-created case' }).click();
      await page.locator('#case-title-44444444-4444-4444-8444-000000000001').fill('Updated incident title');
      await page.getByRole('button', { name: 'Save title' }).click();
      await page.getByText('Updated incident title', { exact: true }).waitFor();
      await page.getByRole('combobox', { name: 'Status for Updated incident title' }).selectOption('archived');
      await page.getByText('Case updated.', { exact: true }).waitFor();
      await page.locator('#case-status-filter').selectOption('archived');
      assert.equal(await page.locator('.case-register-card').count(), 1,
        'archiving through the persisted status update should apply the status filter');
      await page.reload({ waitUntil: 'networkidle' });
      await page.getByText('Updated incident title', { exact: true }).waitFor();
      await page.getByRole('combobox', { name: 'Status for Updated incident title' }).waitFor();
      mockCaseRole = 'analyst';
      await page.reload({ waitUntil: 'networkidle' });
      await page.getByText(/Analysts can create cases and add investigation notes/i).waitFor();
      assert.equal(await page.getByRole('button', { name: /edit title for/i }).count(), 0,
        'analysts must not be offered owner/responder-only title edits');
      assert.equal(await page.getByRole('combobox', { name: 'Status for Updated incident title' }).isDisabled(), true,
        'analysts must not be offered owner/responder-only case field updates');
      assert.equal(await page.locator('#new-case-title').isVisible(), true,
        'analysts retain their authorized case-creation workflow');
      await page.unroute('**/api/auth/session');
      await page.unroute('**/api/workspaces');
      await page.unroute('**/api/cases*');
      await page.unroute('**/api/health');
    }
    if (route.path === '/learn') {
      for (const name of ['q0', 'q1', 'q2']) await page.locator(`input[name="${name}"]`).nth(name === 'q0' ? 1 : name === 'q1' ? 2 : 1).check();
      await page.getByRole('button', { name: /check answers/i }).click();
      await page.getByRole('heading', { name: '3 / 3 correct' }).waitFor();
      await page.getByRole('button', { name: /reset quiz/i }).click();
      assert.equal(await page.locator('input[type="radio"]:checked').count(), 0);
      assert.equal(await page.getByRole('button', { name: /check answers/i }).isDisabled(), true);
      const lessonCards = page.locator('.lesson-card');
      assert.equal(await lessonCards.count(), 6, 'Academy should list the six lessons');
      await lessonCards.first().locator('summary').click();
      assert.equal(await lessonCards.first().evaluate(element => element.open), true, 'a lesson should expand on click');
      assert.ok(await lessonCards.first().locator('.lesson-steps li').count() >= 3, 'an open lesson should show its guidance');
      assert.equal(await page.getByText(/demo code entry|code demo/i).count(), 0, 'no simulated controls should remain on the Academy page');
      await page.getByRole('link', { name: /play scam challenge/i }).waitFor();
    }

    if (route.path === '/challenge') {
      const bank = JSON.parse(await fs.readFile(path.join(learningDataDir, 'scam-challenge-tier-1.json'), 'utf8')).levels['1'];
      await page.evaluate(() => window.localStorage.removeItem('satark:challenge:v1'));
      await page.reload({ waitUntil: 'networkidle' });
      await page.getByRole('heading', { name: /spot the scam/i }).waitFor();
      await page.getByRole('button', { name: /start level 1/i }).click();
      for (let index = 0; index < 10; index += 1) {
        const heading = page.locator('#sc-q');
        await heading.waitFor();
        const headingText = ((await heading.textContent()) || '').trim();
        const question = bank.find(item => item.question === headingText);
        assert.ok(question, `${label}: displayed question must come from the exported bank`);
        const options = page.locator('.sc-option');
        assert.equal(await options.count(), 4);
        if (index === 0) await page.keyboard.press(String(question.answer + 1));
        else await options.nth(question.answer).click();
        await page.getByRole('status').filter({ hasText: /^Correct!/ }).waitFor();
        assert.equal(await page.locator('.sc-option.is-right').count(), 1, 'exactly one correct answer is marked');
        assert.equal(await page.locator('.sc-option:not(:disabled)').count(), 0, 'options lock after answering');
        await page.getByRole('button', { name: index < 9 ? /next question/i : /finish level/i }).click();
      }
      await page.getByRole('heading', { name: /level cleared/i }).waitFor();
      assert.match((await page.locator('.sc-stats').textContent()) || '', /10 \/ 10/, 'perfect run should report 10 / 10');
      await page.getByRole('button', { name: /next: level 2/i }).waitFor();
      // Progress persists across a reload and the map locks what is not yet earned.
      await page.reload({ waitUntil: 'networkidle' });
      await page.getByRole('heading', { name: /welcome back/i }).waitFor();
      assert.match((await page.locator('.sc-stats').textContent()) || '', /Frontier level\s*2/);
      await page.getByRole('button', { name: /^level map$/i }).click();
      assert.equal(await page.getByRole('button', { name: /^Level 3, locked/ }).isDisabled(), true, 'level 3 must stay locked');
      assert.equal(await page.getByRole('button', { name: /^Level 2, next up/ }).isEnabled(), true, 'level 2 must be open');
      // Tampered storage must never grant progress.
      await page.evaluate(() => window.localStorage.setItem('satark:challenge:v1', JSON.stringify({ version: 1, highestUnlocked: 99, completed: [1], perfect: [1], scores: { 1: 1 }, bestCorrect: { 1: 3 } })));
      await page.reload({ waitUntil: 'networkidle' });
      await page.getByRole('button', { name: /^level map$/i }).click();
      assert.equal(await page.getByRole('button', { name: /^Level 50, locked/ }).isDisabled(), true, 'a forged frontier must not unlock level 50');
      await page.evaluate(() => window.localStorage.removeItem('satark:challenge:v1'));
    }
    if (route.path === '/classroom') {
      await page.evaluate(() => window.sessionStorage.removeItem('satark:session-analyses:v1'));
      await page.reload({ waitUntil: 'networkidle' });
      await page.getByText(/no analyses yet/i).waitFor();
      assert.equal(await page.getByRole('button', { name: /export session summary/i }).isDisabled(), true, 'nothing to export yet');
      const submitted = 'Synthetic training example: urgent password verification at example.invalid';
      await page.goto(baseURL + '/investigate', { waitUntil: 'networkidle' });
      await page.getByLabel('Suspicious URL or message').fill(submitted);
      await page.getByRole('button', { name: /analyze content/i }).click();
      await page.locator('#analysis-result-title').waitFor();
      await page.goto(baseURL + '/classroom', { waitUntil: 'networkidle' });
      assert.equal(((await page.locator('.sc-stats dd').first().textContent()) || '').trim(), '1', 'one real analysis should be counted');
      const [download] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: /export session summary/i }).click(),
      ]);
      const exported = await fs.readFile(await download.path(), 'utf8');
      assert.match(exported, /Analyses: 1/);
      assert.ok(!exported.includes('example.invalid') && !exported.includes('password verification'), 'export must not contain analysed content');
      await page.getByRole('button', { name: /clear session/i }).click();
      await page.getByText(/no analyses yet/i).waitFor();
    }
    if (route.path === '/pdf-review') {
      const syntheticPdf = makeMinimalPdf('URGENT: Please click this link immediately to confirm your account password.');
      const expectedPdfHash = createHash('sha256').update(syntheticPdf).digest('hex');
      await page.locator('#document-file').setInputFiles({
        name: 'synthetic-training-document.pdf',
        mimeType: 'application/pdf',
        buffer: syntheticPdf,
      });
      await page.getByRole('button', { name: /extract and inspect locally/i }).click();
      await page.getByRole('status').filter({ hasText: /local extraction complete/i }).waitFor();
      await page.getByText('Urgency or time pressure', { exact: true }).waitFor();
      await page.getByText('Credential or verification-code request', { exact: true }).waitFor();
      assert.equal(await page.locator('.local-review-hash code').innerText(), expectedPdfHash,
        'document review should preserve and fingerprint the exact original PDF bytes after worker parsing');
      assert.match(await page.locator('body').innerText(), /not uploaded|no file upload/i,
        'document review should explain its local-only processing boundary');
    }
    if (route.path === '/qr') {
      const qrSmokeImage = Buffer.from(
        'iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAC0lEQVR4nGNgQAYAAA4AAamRc7EAAAAASUVORK5CYII=',
        'base64',
      );
      await page.locator('#qr-image').setInputFiles({
        name: 'synthetic-qr-smoke.png',
        mimeType: 'image/png',
        buffer: qrSmokeImage,
      });
      await page.getByRole('button', { name: /decode qr locally/i }).click();
      await page.getByRole('status').filter({ hasText: /decoded locally with the browser decoder/i }).waitFor();
      await page.getByText('https://example.invalid/login', { exact: true }).waitFor();
      const detectorState = await page.evaluate(() => window.__satarkQrSmoke);
      assert.deepEqual(detectorState.formats, ['qr_code']);
      assert.deepEqual(detectorState.sourceDimensions, [2, 2]);
      assert.equal(new URL(page.url()).pathname, '/qr', 'decoded URL must not navigate automatically');
    }
    if (route.path === '/media-review') {
      // MediaRecorder-generated WebM often lacks a finite Duration element in headless
      // Chromium. Generate a deterministic, finalized fixture with FFmpeg instead.
      const fixturePath = path.join(artifactDir, `synthetic-media-${label}.webm`);
      const generated = spawnSync(ffmpegPath, [
        '-hide_banner', '-loglevel', 'error', '-f', 'lavfi', '-i',
        'color=c=0x132b3c:s=320x180:r=8', '-t', '2.2',
        '-c:v', 'libvpx', '-deadline', 'realtime', '-cpu-used', '8',
        '-an', '-y', fixturePath,
      ], { encoding: 'utf8' });
      assert.equal(generated.status, 0,
        'FFmpeg must create a finalized synthetic WebM fixture: ' + (generated.stderr || generated.error || 'unknown error'));
      const mediaBytes = await fs.readFile(fixturePath);
      await page.locator('#media-file').setInputFiles({
        name: 'synthetic-media-test.webm',
        mimeType: 'video/webm',
        buffer: Buffer.from(mediaBytes),
      });
      const videoElement = page.locator('video[aria-label="Locally loaded video preview"]');
      const mediaStatus = await Promise.race([
        page.getByRole('status').filter({ hasText: /video metadata loaded locally/i }).waitFor().then(() => ({ kind: 'ready' })),
        page.locator('.local-review-page').getByRole('alert').waitFor().then(async () => ({
          kind: 'error',
          text: await page.locator('.local-review-page').getByRole('alert').innerText().catch(() => 'No error text.'),
          video: await videoElement.evaluate(video => {
            const target = video;
            return {
              readyState: target.readyState,
              networkState: target.networkState,
              duration: target.duration,
              width: target.videoWidth,
              height: target.videoHeight,
              errorCode: target.error?.code ?? null,
              errorMessage: target.error?.message ?? null,
            };
          }).catch(() => null),
        })),
      ]);
      assert.equal(mediaStatus.kind, 'ready',
        'synthetic WebM must load local metadata; received ' + JSON.stringify(mediaStatus));
      const inspectButton = page.getByRole('button', { name: /inspect six representative frames/i });
      await inspectButton.click();
      // Wait for the actual processing state to settle rather than allowing a
      // missing alert/heading locator to mask the browser's real failure.
      let samplingSettled = false;
      try {
        await page.waitForFunction(() => {
          const button = [...document.querySelectorAll('button')]
            .find(item => /inspect six representative frames|sampling frames locally/i.test(item.innerText));
          const heading = [...document.querySelectorAll('h1,h2,h3')]
            .some(item => /sampled frame timeline/i.test(item.innerText));
          return heading || (button && !button.disabled && /inspect six representative frames/i.test(button.innerText));
        }, null, { timeout: 30_000 });
        samplingSettled = true;
      } catch {
        // Capture the stalled state below so CI artifacts show the real UI.
      }
      await page.screenshot({ path: path.join(artifactDir, `media-review-${label}.png`), fullPage: true });
      const samplingHeadingVisible = await page.getByRole('heading', { name: /sampled frame timeline/i }).isVisible().catch(() => false);
      const samplingError = await page.locator('.local-review-page [role="alert"]').innerText().catch(() => 'No page alert was rendered.');
      const samplingState = await page.locator('.local-review-page').innerText().catch(() => 'Media review page was unavailable.');
      assert.ok(samplingSettled && samplingHeadingVisible,
        'bounded frame sampling should complete; alert=' + samplingError + '; page=' + samplingState.slice(-1800));
      assert.equal(await page.locator('.media-frame-card').count(), 6,
        'media review should sample six bounded representative frames');
      assert.match(await page.locator('.local-review-hash').innerText(), /[a-f0-9]{64}/i,
        'media review should fingerprint the original video bytes');
      assert.match(await page.locator('body').innerText(), /not a deepfake|not an authenticity|not a forensic verdict/i,
        'media review should not claim a forensic authenticity verdict');
    }

    if (route.path === '/firstlight') {
      await page.screenshot({ path: path.join(artifactDir, `firstlight-${label}.png`), fullPage: true });
      // FIRSTLIGHT is intentionally session-protected. A smoke run without a test
      // identity must verify the login redirect, never bypass the access boundary.
      if (new URL(page.url()).pathname === '/login') {
        await page.getByRole('button', { name: /sign in securely/i }).waitFor();
        continue;
      }
      // No backend configured: the site runs in browser-only mode, so there is a local
      // session and no login redirect. The full save/upload/verify/audit flow is covered
      // by tests/local-journey.mjs; here confirm the page renders its real controls.
      if (await page.getByText(/browser-only workspace/i).first().isVisible().catch(() => false)) {
        await page.getByRole('heading', { name: /FIRSTLIGHT/i }).first().waitFor();
        await page.locator('input[type=file][accept*=csv]').waitFor({ state: 'attached' });
        continue;
      }
      // The primary action now uses real telemetry. Browser smoke must explicitly
      // choose the optional synthetic fixture instead of pretending a sensor is connected.
      const launch = page.getByRole('button', { name: 'Open synthetic training scenario', exact: true });
      await launch.waitFor();
      await launch.click();
      await page.getByRole('heading', { name: /artifacts & integrity/i }).waitFor();
      await page.locator('.incident-content .panel').evaluate(async element => {
        await Promise.all(element.getAnimations().map(animation => animation.finished.catch(() => undefined)));
      });
      assert.equal(await page.locator('.evidence-table tbody tr').count(), 5, 'training case should load five evidence records');

      const tamper = page.getByRole('button', { name: /simulate tamper/i }).first();
      await tamper.evaluate(element => {
        const tableViewport = element.closest('.table-wrap');
        if (tableViewport) tableViewport.scrollLeft = tableViewport.scrollWidth;
        element.scrollIntoView({ block: 'center', inline: 'center' });
      });
      await tamper.click();
      await page.getByText('MISMATCH').first().waitFor();
      await page.getByRole('button', { name: /restore training record/i }).first().click();
      await page.getByText('HASHED').first().waitFor();
      assert.equal(await page.getByText('MISMATCH', { exact: true }).count(), 0, 'restore demo must clear every tamper mismatch');
      assert.equal(await page.getByText('[SIMULATED TAMPER]', { exact: false }).count(), 0, 'restore demo must remove the simulated tamper marker from the record');
      assert.equal(await page.getByText('HASHED', { exact: true }).count(), 5, 'all five evidence records should read HASHED after restore');

      await page.getByRole('button', { name: /findings & gaps/i }).click();
      await page.getByRole('heading', { name: /findings & evidence gaps/i }).waitFor();
      await page.getByRole('button', { name: /timeline/i }).click();
      await page.getByRole('heading', { name: /put observations in context/i }).waitFor();
      await page.getByRole('button', { name: /response review/i }).click();
      await page.getByRole('button', { name: /approve/i }).first().click();
      await page.getByRole('button', { name: /reject/i }).nth(1).click();
      await page.getByText(/recorded decisions/i).waitFor();
      await page.getByRole('button', { name: /audit trail/i }).click();
      await page.getByRole('heading', { name: /decision trail/i }).waitFor();
      await page.getByText(/SIMULATED_RESPONSE_APPROVED/i).waitFor();
      await page.getByText(/SIMULATED_RESPONSE_REJECTED/i).waitFor();

      page.on('dialog', async dialog => {
        assert.match(dialog.message(), /replace the current in-memory evidence/i,
          'replacing evidence must require explicit confirmation');
        await dialog.accept();
      });
      const fileInput = page.locator('input[type="file"]');
      const jsonBuffer = Buffer.from(JSON.stringify([{ id: 'QA-001', timestamp: '2026-10-11T10:00:00Z', source: 'QA test', kind: 'message', summary: 'Urgent account verification request' }]));
      const originalFileHash = createHash('sha256').update(jsonBuffer).digest('hex');
      await fileInput.setInputFiles({
        name: 'training-events.json',
        mimeType: 'application/json',
        buffer: jsonBuffer,
      });
      await page.getByRole('status').filter({ hasText: /Imported locally/i }).waitFor();
      await page.getByText('QA-001').waitFor();
      assert.equal(await fileInput.inputValue(), '', 'file input should reset so the same artifact can be selected again');
      await fileInput.setInputFiles({
        name: 'training-events.json',
        mimeType: 'application/json',
        buffer: jsonBuffer,
      });
      await page.getByRole('status').filter({ hasText: /Imported locally/i }).waitFor();
      await page.getByText('QA-001').waitFor();
      const [evidenceDownload] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: /export evidence json/i }).click(),
      ]);
      const evidenceExportPath = path.join(artifactDir, `firstlight-evidence-${label}.json`);
      await evidenceDownload.saveAs(evidenceExportPath);
      const evidenceExport = JSON.parse(await fs.readFile(evidenceExportPath, 'utf8'));
      assert.equal(evidenceExport.schema_version, 1, 'evidence export should be versioned');
      assert.equal(evidenceExport.case_type, 'imported-events');
      assert.equal(evidenceExport.source_file_sha256, originalFileHash, 'export should include the original byte hash');
      assert.equal(evidenceExport.evidence[0].id, 'QA-001');
      assert.ok(evidenceExport.limitations.some(item => /not a certified forensic report or chain-of-custody/i.test(item)),
        'export must disclose its forensic and custody limitations');
      await page.getByRole('button', { name: /audit trail/i }).click();
      await page.getByText(originalFileHash, { exact: false }).waitFor();
      await page.getByText(/no external anchor or custody log/i).waitFor();

      await page.getByRole('button', { name: 'Open synthetic training scenario', exact: true }).click();
      await page.getByText('TRAINING CASE', { exact: true }).waitFor();
      assert.equal(await page.locator('.evidence-table tbody tr').count(), 5,
        'switching from imported data to the synthetic case should reset the evidence source label and rows');

      await fileInput.setInputFiles({
        name: 'training-events.csv',
        mimeType: 'text/csv',
        buffer: Buffer.from('id,timestamp,source,kind,summary\nQA-CSV-001,2026-10-11T10:05:00Z,QA test,message,Unexpected login notice\n'),
      });
      await page.getByRole('status').filter({ hasText: /Imported locally/i }).waitFor();
      await page.getByText('QA-CSV-001').waitFor();

      await fileInput.setInputFiles({
        name: 'invalid-events.json',
        mimeType: 'application/json',
        buffer: Buffer.from(JSON.stringify([{ timestamp: 'not-a-date', summary: 'Invalid timestamp case' }])),
      });
      await page.getByRole('status').filter({ hasText: /Invalid timestamp in event 1/i }).waitFor();

      await fileInput.setInputFiles({
        name: 'missing-timestamp.json',
        mimeType: 'application/json',
        buffer: Buffer.from(JSON.stringify([{ id: 'NO-TIME-1', summary: 'Timestamp must not be fabricated' }])),
      });
      await page.getByRole('status').filter({ hasText: /Missing timestamp in event 1/i }).waitFor();

      await fileInput.setInputFiles({
        name: 'duplicate-events.json',
        mimeType: 'application/json',
        buffer: Buffer.from(JSON.stringify([
          { id: 'DUP-1', timestamp: '2026-10-11T10:00:00Z', summary: 'First event' },
          { id: 'DUP-1', timestamp: '2026-10-11T10:01:00Z', summary: 'Second event' },
        ])),
      });
      await page.getByRole('status').filter({ hasText: /Duplicate evidence ID/i }).waitFor();
    }
  }
  await page.close();
}

try {
  await inspectViewport({ width: 1440, height: 900 }, 'desktop');
  await inspectViewport({ width: 768, height: 1024 }, 'tablet');
  await inspectViewport({ width: 390, height: 844 }, 'mobile');
  await inspectViewport({ width: 320, height: 720 }, 'small-mobile');

  // URL inspection must remain local and must never fetch submitted destinations.
  {
    const urlPage = await browser.newPage({ viewport: { width: 390, height: 844 } });
    const externalRequests = [];
    const origin = new URL(baseURL).origin;
    urlPage.on('request', request => {
      const url = new URL(request.url());
      if (url.protocol.startsWith('http') && url.origin !== origin) externalRequests.push(url.origin);
    });
    await urlPage.goto(baseURL + '/url', { waitUntil: 'networkidle' });
    await urlPage.getByLabel('URL or hostname').fill('https://example.com/login?token=synthetic-secret');
    await urlPage.getByRole('button', { name: /inspect URL locally/i }).click();
    await urlPage.getByText(/not a verdict/i).waitFor();
    assert.deepEqual(externalRequests, [], 'URL inspection must not fetch or transmit submitted destinations');
    const resultText = await urlPage.locator('[aria-labelledby="url-result-heading"]').innerText();
    assert.equal(resultText.includes('synthetic-secret'), false, 'URL query values must not appear in visible findings');
    await urlPage.close();
  }

  // Image inspection must stay in-browser and produce a reproducible SHA-256.
  {
    const imagePage = await browser.newPage({ viewport: { width: 390, height: 844 } });
    const externalRequests = [];
    const origin = new URL(baseURL).origin;
    imagePage.on('request', request => {
      const url = new URL(request.url());
      if (url.protocol.startsWith('http') && url.origin !== origin) externalRequests.push(url.origin);
    });
    await imagePage.goto(baseURL + '/image-review', { waitUntil: 'networkidle' });
    const imageBytes = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
    const expectedHash = createHash('sha256').update(imageBytes).digest('hex');
    await imagePage.locator('#image-file').setInputFiles({
      name: 'one-pixel.gif',
      mimeType: 'image/gif',
      buffer: imageBytes,
    });
    await imagePage.getByText('Image inspection complete', { exact: true }).waitFor({ timeout: 10_000 }).catch(async () => {
      const failure = await imagePage.getByRole('alert').innerText().catch(() => 'No image-review error message was rendered.');
      throw new Error('Image review failed: ' + failure);
    });
    const imageText = await imagePage.locator('body').innerText();
    assert.match(imageText, /1 × 1 pixels/);
    assert.ok(imageText.includes(expectedHash), 'image review must expose the byte-exact SHA-256 fingerprint');
    assert.deepEqual(externalRequests, [], 'image review must not send the file or metadata to external services');
    await imagePage.close();
  }

  const reducedMotionPage = await browser.newPage({ viewport: { width: 390, height: 844 } });
  await reducedMotionPage.emulateMedia({ reducedMotion: 'reduce' });
  await reducedMotionPage.goto(baseURL + '/firstlight', { waitUntil: 'networkidle' });
  const motion = await reducedMotionPage.evaluate(() => {
    const transition = getComputedStyle(document.querySelector('button')).transitionDuration.split(',')[0].trim();
    const numericDuration = Number.parseFloat(transition);
    return {
      shellAnimation: getComputedStyle(document.querySelector('.shell')).animationName,
      buttonTransitionSeconds: transition.endsWith('ms') ? numericDuration / 1000 : numericDuration,
      buttonTransition: transition,
    };
  });
  assert.equal(motion.shellAnimation, 'none', 'FIRSTLIGHT must disable decorative animation for reduced-motion users');
  assert.ok(motion.buttonTransitionSeconds <= 0.001,
    `interactive transitions should be effectively disabled for reduced-motion users, got ${motion.buttonTransition}`);
  await reducedMotionPage.close();

  const unsupportedMethod = await fetch(baseURL + '/api/analyze');
  assert.equal(unsupportedMethod.status, 405, 'API should reject unsupported methods');
  assert.equal(unsupportedMethod.headers.get('cache-control'), 'no-store',
    'framework-generated 405 responses must not inherit cacheable defaults');

  const unsupportedContentType = await fetch(baseURL + '/api/analyze', {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: JSON.stringify({ input: 'synthetic non-sensitive test input' }),
  });
  assert.equal(unsupportedContentType.status, 415, 'API should reject unsupported request media types');
  assert.equal(unsupportedContentType.headers.get('cache-control'), 'no-store');

  const malformed = await fetch(baseURL + '/api/analyze', {
    method: 'POST', headers: { 'content-type': 'application/json; charset=utf-8' }, body: '{not-json',
  });
  assert.equal(malformed.status, 400, 'API should reject malformed JSON with 400');
  assert.equal(malformed.headers.get('cache-control'), 'no-store', 'API errors must not be cached');
  const empty = await fetch(baseURL + '/api/analyze', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ input: '   ' }),
  });
  assert.equal(empty.status, 400, 'API should reject empty input with 400');
  assert.equal(empty.headers.get('cache-control'), 'no-store', 'empty-input errors must not be cached');

  const oversizedBody = await fetch(baseURL + '/api/analyze', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ input: 'x'.repeat(49 * 1024) }),
  });
  assert.equal(oversizedBody.status, 413, 'API should reject bodies above the 48 KiB limit');
  assert.equal(oversizedBody.headers.get('cache-control'), 'no-store');

  const oversizedInput = await fetch(baseURL + '/api/analyze', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ input: 'x'.repeat(12_001) }),
  });
  assert.equal(oversizedInput.status, 413, 'API should reject input above 12,000 characters');
  assert.equal(oversizedInput.headers.get('cache-control'), 'no-store');

  // Use a dedicated test IP so this deterministic in-process check does not
  // depend on the unknown bucket consumed by earlier malformed/empty requests.
  const limited = await Promise.all(Array.from({ length: 9 }, () => fetch(baseURL + '/api/analyze', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-real-ip': '198.51.100.91' },
    body: JSON.stringify({ input: 'Synthetic training example: please verify your account.' }),
  })));
  assert.equal(limited.filter(response => response.status === 200).length, 8,
    'the first eight valid requests should be analyzed locally');
  assert.equal(limited.filter(response => response.status === 429).length, 1,
    'the ninth request from one client should be rate-limited');
  assert.ok(limited.every(response => response.headers.get('cache-control') === 'no-store'),
    'rate-limit and validation errors must not be cached');

  const localAnalysisResponse = await fetch(baseURL + '/api/analyze', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-real-ip': '198.51.100.92' },
    body: JSON.stringify({ input: 'Training-only example: "Your account will be closed today; verify your password at http://example.invalid/login". Do not visit the URL.' }),
  });
  assert.equal(localAnalysisResponse.status, 200,
    `local analysis should work without API credentials: ${(await localAnalysisResponse.clone().text()).slice(0, 500)}`);
  const localResult = await localAnalysisResponse.json();
  assert.equal(localResult.model, 'deterministic-local-rules',
    'CI without a self-hosted model should use deterministic local rules');
  assert.ok(typeof localResult.risk_score === 'number', 'local result should include a heuristic priority');
  assert.ok(Array.isArray(localResult.deterministic_signals), 'local result should include explainable signals');
  assert.match(localResult.notice, /No submitted content was sent to a third-party AI or threat-intelligence API/);
  console.log('Local analysis smoke test: passed without API keys.');

  assert.deepEqual(failures, [], failures.join('\n'));
  console.log('SATARK web browser smoke tests passed at desktop, tablet and mobile viewports.');
} finally {
  await browser.close();
}
