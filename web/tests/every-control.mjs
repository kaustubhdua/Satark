// Every-control browser test for browser-only mode (no SATARK API configured).
//
//   SATARK_WEB_URL=http://127.0.0.1:3700 node tests/every-control.mjs
//
// For every route, at desktop and 375 px mobile widths, this test:
//  1. enumerates every visible link, button, input, select, file input,
//     checkbox/radio and summary (before, during and after the scenario);
//  2. drives each one with meaningful input and asserts a concrete output
//     (verdicts, hashes recomputed here, download names and contents, clipboard);
//  3. fails if any enabled control was never exercised, if any link does not
//     resolve to a 200 page with the expected heading, or if the page logged a
//     console error, threw, made a failing same-origin request or overflowed
//     horizontally at 375 px.
// Fixtures are generated at runtime (tests/fixtures/every-control/generate.mjs),
// except a 9 KB two-second WebM clip committed next to it.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { chromium } from 'playwright';
import * as pdfjsLib from 'pdfjs-dist/legacy/build/pdf.mjs';
import * as fx from './fixtures/every-control/generate.mjs';

const base = (process.env.SATARK_WEB_URL || 'http://127.0.0.1:3700').replace(/\/$/, '');
const origin = new URL(base).origin;
const only = (process.env.EVERY_CONTROL_ROUTES || '').split(',').filter(Boolean);
const viewportFilter = process.env.EVERY_CONTROL_VIEWPORTS || 'desktop,mobile';
const WEBM = await fs.readFile(fileURLToPath(new URL('./fixtures/every-control/two-second-clip.webm', import.meta.url)));
const challengeTier1 = JSON.parse(await fs.readFile(fileURLToPath(new URL('../src/data/learning/scam-challenge-tier-1.json', import.meta.url)), 'utf8'));

const HEADINGS = {
  '/': /Pause the panic/,
  '/investigate': /Start with the evidence/,
  '/url': /Inspect the link/,
  '/qr': /Decode first/,
  '/image-review': /Inspect the image/,
  '/pdf-review': /Review the document/,
  '/media-review': /Inspect the frames/,
  '/file-guard': /Check a file before you open it/,
  '/firstlight': /FIRSTLIGHT/,
  '/cases': /Manage saved cases/,
  '/reports': /Keep the reasoning reviewable/,
  '/native-sensor': /Inspect endpoint logs/,
  '/causal': /Trace an attack/,
  '/learn': /Pause\. Verify\. Then act/,
  '/challenge': /Spot the scam|Welcome back/,
  '/classroom': /Teach from a live session/,
  '/tools': /Every tool/,
  '/login': /Your workspace|Investigations that/,
  '/reset-password': /Secure access/,
  '/verify-email': /Confirm your/,
  '/accept-invitation': /Work together/,
  '/privacy': /Privacy policy/,
  '/terms': /Terms of service/,
  '/accuracy': /How accurate is SATARK/,
  '/plans': /Pick how you want to use SATARK/,
};

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
// Independent re-implementation of the canonical JSON used for seals: sorted keys, undefined dropped.
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  return '{' + Object.keys(value).sort().filter(k => value[k] !== undefined).map(k => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}
async function pdfText(bytes) {
  assert.equal(Buffer.from(bytes).subarray(0, 5).toString('ascii'), '%PDF-', 'download must be a PDF');
  const doc = await pdfjsLib.getDocument({ data: new Uint8Array(bytes), disableWorker: true, verbosity: 0 }).promise;
  const pages = [];
  for (let n = 1; n <= doc.numPages; n++) pages.push((await (await doc.getPage(n)).getTextContent()).items.map(i => ('str' in i ? i.str : '')).join(' '));
  return pages.join('\n');
}
// Minimal stored (uncompressed) ZIP, for File Guard's archive listing.
function makeZip(entries) {
  const locals = []; const centrals = []; let offset = 0;
  for (const [name, text] of entries) {
    const data = Buffer.from(text); const fname = Buffer.from(name); const crc = zlib.crc32(data);
    const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(fname.length, 26);
    const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6);
    central.writeUInt32LE(crc, 16); central.writeUInt32LE(data.length, 20); central.writeUInt32LE(data.length, 24); central.writeUInt16LE(fname.length, 28); central.writeUInt32LE(offset, 42);
    locals.push(local, fname, data); centrals.push(central, fname); offset += 30 + fname.length + data.length;
  }
  const cd = Buffer.concat(centrals); const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

// Runs in the page: a stable key for a control. Repeated list items (one per case,
// per level, per report) share a key, so exercising one instance covers the control.
function installKeyFunction() {
  window.__ecKey = el => {
    const tag = el.tagName.toLowerCase();
    const type = (el.getAttribute('type') || '').toLowerCase();
    const norm = text => String(text || '').replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<id>')
      .replace(/\d+/g, '#').replace(/\s+/g, ' ').replace(/ for .*/, ' for …').trim().slice(0, 70);
    if (tag === 'a') {
      const url = new URL(el.getAttribute('href') || '', location.href);
      return 'link:' + norm(url.origin === location.origin ? url.pathname + url.hash : url.href);
    }
    let role = tag;
    if (tag === 'summary') role = 'summary';
    else if (tag === 'select') role = 'combobox';
    else if (tag === 'textarea') role = 'textbox';
    else if (tag === 'button' || (tag === 'input' && ['button', 'submit'].includes(type))) role = 'button';
    else if (tag === 'input') role = type === 'file' ? 'file' : ['checkbox', 'radio', 'search'].includes(type) ? type : 'textbox';
    if (el.id && role !== 'button') return role + '#' + norm(el.id);
    const label = el.getAttribute('aria-label') || (el.labels && el.labels[0] ? el.labels[0].innerText : '') || el.innerText || el.getAttribute('placeholder') || '';
    return role + ':' + norm(label);
  };
}

const failures = [];
const report = [];

async function runViewport(browser, viewport) {
  const context = await browser.newContext({
    viewport: { width: viewport.width, height: viewport.height },
    isMobile: viewport.mobile, hasTouch: viewport.mobile, acceptDownloads: true,
    // Separate per-run client key for the per-client analysis rate limit, so desktop and mobile runs do not share a bucket.
    extraHTTPHeaders: { 'x-real-ip': 'every-control-' + viewport.name + '-' + process.pid,
      // A Vercel preview behind Deployment Protection: run under `vercel env run` to send the short-lived token.
      ...(process.env.VERCEL_OIDC_TOKEN ? { 'x-vercel-trusted-oidc-idp-token': process.env.VERCEL_OIDC_TOKEN } : {}) },
  });
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin });
  await context.addInitScript(installKeyFunction);
  const page = await context.newPage();
  page.setDefaultTimeout(20_000);
  const linkPage = await context.newPage();
  linkPage.setDefaultTimeout(20_000);

  let route = '';
  let issues = [];
  const dialogs = [];
  // A step may declare that the server is expected to refuse with HTTP 422 (for example the link survey on a private address).
  let expectRefusal = false;
  const watch = (p, label) => {
    // Vercel injects its feedback toolbar into previews and SATARK's CSP blocks it; that platform script alone is ignored.
    const vercelToolbar = text => /^Loading the script 'https:\/\/vercel\.live\/[^']*' violates the following Content Security Policy/.test(text);
    p.on('console', msg => { if (msg.type() === 'error' && !(expectRefusal && /status of 422/.test(msg.text())) && !vercelToolbar(msg.text())) issues.push(`${label} console error: ${msg.text()}`); });
    p.on('pageerror', error => issues.push(`${label} uncaught: ${error.message}`));
    p.on('requestfailed', request => {
      const failure = request.failure()?.errorText || '';
      if (request.url().startsWith(origin) && !failure.includes('ERR_ABORTED')) issues.push(`${label} request failed: ${request.url()} ${failure}`);
    });
    p.on('response', response => {
      if (response.url().startsWith(origin) && response.status() >= 400 && !(expectRefusal && response.status() === 422)) issues.push(`${label} HTTP ${response.status()} ${response.url()}`);
    });
  };
  watch(page, 'page');
  watch(linkPage, 'link check');
  page.on('dialog', dialog => { dialogs.push(dialog.message()); void dialog.accept(); });

  // ---------- coverage bookkeeping ----------
  let seen = new Map();   // key -> { enabled }
  let hrefs = new Set();
  let touched = new Set();
  const snap = async () => {
    const items = await page.evaluate(() => {
      const visible = el => {
        if (el.matches('input[type=file]')) return true;
        const style = getComputedStyle(el); const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && !el.closest('[hidden]');
      };
      return [...document.querySelectorAll('a[href], button, input, select, textarea, summary, [role=tab]')].filter(visible)
        .map(el => ({ key: window.__ecKey(el), enabled: !el.disabled, href: el.tagName === 'A' ? el.href : '' }));
    });
    for (const item of items) {
      const prev = seen.get(item.key);
      seen.set(item.key, { enabled: item.enabled || Boolean(prev?.enabled) });
      if (item.href) hrefs.add(item.href);
    }
  };
  // A click often removes the control it clicked (Next question, Level map...), so the lookup after the action must not
  // wait for it: one second is enough for a control that is still there, and keeps the suite from idling 20 s per click.
  const keyOf = locator => locator.evaluate(el => window.__ecKey(el), undefined, { timeout: 1000 }).catch(() => null);
  async function act(locator, action) {
    const first = locator.first();
    const before = await keyOf(first);
    if (before) touched.add(before);
    const result = await action(first);
    const after = await keyOf(first);
    if (after) touched.add(after);
    return result;
  }
  const click = locator => act(locator, l => l.click());
  const fill = (locator, value) => act(locator, l => l.fill(value));
  const choose = (locator, value) => act(locator, l => l.selectOption(value));
  const upload = (locator, files) => act(locator, l => l.setInputFiles(files));
  const markTouched = async locator => { const key = await keyOf(locator.first()); if (key) touched.add(key); };
  async function download(locator) {
    const [file] = await Promise.all([
      page.waitForEvent('download').catch(error => { throw new Error(`no download from ${locator}: ${error.message.split('\n')[0]}`); }),
      click(locator),
    ]);
    return { name: file.suggestedFilename(), bytes: await fs.readFile(await file.path()) };
  }
  const button = (name, scope = page) => scope.getByRole('button', { name });
  const status = text => page.getByRole('status').filter({ hasText: text }).first();
  const alert = text => page.getByRole('alert').filter({ hasText: text }).first();
  const clipboard = () => page.evaluate(() => navigator.clipboard.readText());
  const resetClipboard = () => page.evaluate(() => navigator.clipboard.writeText('every-control-clipboard-reset'));
  const textOf = async locator => (await locator.innerText()).replace(/\s+/g, ' ');
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);

  // ---------- link resolution ----------
  const resolved = new Map();
  async function resolveLink(href) {
    if (resolved.has(href)) return resolved.get(href);
    const url = new URL(href);
    let result;
    // Report it links to official Indian reporting channels only; nothing is fetched from them here.
    const official = ['https://cybercrime.gov.in', 'https://sancharsaathi.gov.in'];
    // The terms page links to the AGPL source code, as the licence requires.
    if (href === 'tel:1930' || official.includes(url.origin) || href === 'https://github.com/kaustubhdua/Satark') result = 'ok';
    else if (url.origin !== origin) result = `external link ${href} is not expected on SATARK pages`;
    else {
      const expected = HEADINGS[url.pathname];
      const response = await linkPage.goto(href, { waitUntil: 'domcontentloaded' });
      if (!expected) result = `no heading expectation for ${url.pathname}`;
      else if (response?.status() !== 200) result = `${href} returned ${response?.status()}`;
      else {
        try {
          await linkPage.locator('h1').filter({ hasText: expected }).first().waitFor({ timeout: 15_000 });
          if (url.hash) await linkPage.locator(url.hash).first().waitFor({ state: 'attached', timeout: 10_000 });
          result = 'ok';
        } catch (error) {
          result = `${href} did not show heading ${expected} or anchor ${url.hash}: ${error.message.split('\n')[0]}`;
        }
      }
    }
    resolved.set(href, result);
    return result;
  }

  async function visit(path, scenario) {
    route = path;
    issues = [];
    seen = new Map(); hrefs = new Set(); touched = new Set();
    const started = Date.now();
    let error = '';
    try {
      const response = await page.goto(base + path, { waitUntil: 'networkidle' });
      assert.equal(response?.status(), 200, `${path} must return 200`);
      await page.locator('h1').filter({ hasText: HEADINGS[path.split('?')[0]] }).first().waitFor();
      if (viewport.mobile) assert.ok(await overflow() <= 1, `${path} overflows horizontally at ${viewport.width}px on load`);
      await snap();
      await scenario();
      if (new URL(page.url()).pathname === path.split('?')[0]) {
        await snap();
        if (viewport.mobile) assert.ok(await overflow() <= 1, `${path} overflows horizontally at ${viewport.width}px after the scenario`);
      }
      for (const href of hrefs) {
        const result = await resolveLink(href);
        if (result !== 'ok') issues.push('link: ' + result);
      }
      for (const key of seen.keys()) if (key.startsWith('link:')) touched.add(key);
      // The header's mobile menu is the same component on every page; the home scenario drives it fully.
      touched.add('button:Open navigation menu');
      const untouched = [...seen].filter(([key, info]) => info.enabled && !touched.has(key)).map(([key]) => key);
      if (untouched.length) issues.push('controls never exercised: ' + untouched.join(', '));
    } catch (cause) {
      error = cause instanceof Error ? cause.message.split('\n').slice(0, 3).join(' ') : String(cause);
    }
    const disabledOnly = [...seen].filter(([, info]) => !info.enabled).map(([key]) => key);
    const problems = [...(error ? [error] : []), ...issues];
    report.push({ viewport: viewport.name, route: path, controls: seen.size, exercised: [...seen.keys()].filter(k => touched.has(k)).length, disabledOnly, ms: Date.now() - started, problems });
    for (const problem of problems) failures.push(`[${viewport.name}] ${path}: ${problem}`);
    console.log(`${problems.length ? 'FAIL' : 'ok  '} [${viewport.name}] ${path} · ${seen.size} controls · ${((Date.now() - started) / 1000).toFixed(1)}s${problems.length ? '\n      ' + problems.join('\n      ') : ''}`);
  }

  // Shared state between scenarios in this viewport.
  const state = { flCaseTitle: 'Every control: SSH brute force on web01', caseTitle: 'Every control: suspicious invoice', renamed: 'Every control: invoice fraud attempt' };

  const scenarios = {
    '/': async () => {
      // Skip link moves focus to the main content.
      await page.keyboard.press('Tab');
      const skip = page.getByRole('link', { name: 'Skip to main content' });
      assert.equal(await skip.evaluate(el => el === document.activeElement), true, 'first Tab must focus the skip link');
      await act(skip, l => l.press('Enter'));
      await page.waitForFunction(() => location.hash === '#main-content');
      // Mission cartridges: arrow keys move focus between them.
      const carts = page.locator('a.cart');
      assert.equal(await carts.count(), 6, 'World 1 shows its six cartridges');
      await carts.first().focus();
      await page.keyboard.press('ArrowRight');
      assert.equal(await carts.nth(1).evaluate(el => el === document.activeElement), true, 'ArrowRight must move to the next cartridge');
      await page.keyboard.press('End');
      assert.equal(await carts.last().evaluate(el => el === document.activeElement), true, 'End must move to the last cartridge');
      assert.match(await carts.last().innerText(), /Video frame sampler/);
      // World tabs: click, and arrow keys between tabs, as in the ARIA tabs pattern.
      const tab = name => page.getByRole('tab', { name });
      let total = 6;
      for (const [name, count] of [[/World 2/, 7], [/World 3/, 3], [/World 4/, 1]]) {
        await click(tab(name));
        assert.equal(await tab(name).getAttribute('aria-selected'), 'true');
        assert.equal(await carts.count(), count);
        total += count;
      }
      assert.equal(total, 17, 'all seventeen cartridges are reachable through the tabs');
      assert.match(await carts.last().innerText(), /File Guard/);
      await tab(/World 4/).focus();
      await page.keyboard.press('ArrowRight');
      assert.equal(await tab(/World 1/).evaluate(el => el === document.activeElement && el.getAttribute('aria-selected') === 'true'), true, 'ArrowRight wraps to World 1');
      await page.keyboard.press('End');
      assert.equal(await tab(/World 4/).getAttribute('aria-selected'), 'true');
      await click(tab(/World 1/));
      // Brand mark on the home page scrolls to the top and stays home.
      await page.evaluate(() => window.scrollTo(0, 600));
      await click(page.getByRole('link', { name: /SATARK\./ }).first());
      await page.waitForFunction(() => window.scrollY === 0);
      assert.equal(new URL(page.url()).pathname, '/');
      // Header navigation, clicked for real (through the menu on mobile).
      for (const [name, path] of [['Check', '/investigate'], ['FIRSTLIGHT', '/firstlight'], ['Cases', '/cases'], ['Academy', '/learn'], ['Sensor', '/native-sensor'], ['Workspace', '/cases']]) {
        if (viewport.mobile) {
          const toggle = button('Open navigation menu');
          await click(toggle);
          assert.equal(await page.locator('.mobile-nav-toggle').getAttribute('aria-expanded'), 'true');
        }
        await page.locator('#primary-navigation').getByRole('link', { name, exact: true }).click();
        await page.waitForURL(url => url.pathname === path);
        await page.locator('h1').filter({ hasText: HEADINGS[path] }).first().waitFor();
        await page.goto(base + '/', { waitUntil: 'networkidle' });
      }
      if (viewport.mobile) {
        await click(button('Open navigation menu'));
        await page.keyboard.press('Escape');
        assert.equal(await page.locator('.mobile-nav-toggle').getAttribute('aria-expanded'), 'false', 'Escape must close the menu');
        assert.equal(await page.locator('.mobile-nav-toggle').evaluate(el => el === document.activeElement), true, 'Escape must return focus to the toggle');
        await click(button('Open navigation menu'));
        await click(button('Close navigation menu'));
        assert.equal(await page.locator('#primary-navigation').isVisible(), false, 'Close must hide the menu');
      }
    },

    '/tools': async () => {
      const cards = page.locator('article.workspace-card');
      assert.equal(await cards.count(), 11);
      assert.match(await textOf(cards.filter({ hasText: 'Link inspector' })), /never opened/);
      // The brand link on another page takes you home after its tilt.
      await click(page.getByRole('link', { name: /SATARK\./ }).first());
      await page.waitForURL(url => url.pathname === '/');
      await page.goto(base + '/tools', { waitUntil: 'networkidle' });
    },

    '/firstlight': async () => {
      await page.getByText('Workspace controls load when').waitFor({ state: 'detached' }).catch(() => {});
      // Overview → Add evidence opens the empty evidence ledger.
      await click(button(/^Overview/));
      await click(button('Add evidence'));
      await page.getByText('No evidence loaded.').waitFor();
      // Import JSON evidence.
      const jsonBytes = Buffer.from(JSON.stringify(fx.FIRSTLIGHT_JSON, null, 2));
      await upload(page.locator('label.upload-trigger input[type=file]'), { name: 'web01-events.json', mimeType: 'application/json', buffer: jsonBytes });
      await page.locator('.brief-id').filter({ hasText: 'IMPORTED EVIDENCE' }).waitFor();
      const rows = page.locator('.evidence-table tbody tr');
      await rows.nth(3).waitFor();
      assert.equal(await rows.count(), 4);
      for (const [index, event] of fx.FIRSTLIGHT_JSON.events.entries()) {
        // The page stores timestamps as full ISO strings and hashes sorted-key JSON, as firstlight_engine.sha256_record does.
        const expected = sha256(canonicalJson({ details: event.details || {}, event_id: event.id, kind: event.kind, source: event.source, summary: event.summary, timestamp: new Date(event.timestamp).toISOString() }));
        assert.equal(await rows.nth(index).locator('.digest').innerText(), expected, 'evidence digest must be SHA-256 of the canonical record');
      }
      await click(button('Verify integrity'));
      await status('all 4 current records match').waitFor();
      assert.equal(await page.locator('.evidence-table .safe-chip').filter({ hasText: 'MATCH' }).count(), 4);
      const exported = await download(button(/Export evidence JSON/));
      assert.equal(exported.name, 'firstlight-evidence-review.json');
      const bundle = JSON.parse(exported.bytes.toString('utf8'));
      assert.equal(bundle.source_file_sha256, sha256(jsonBytes), 'export must carry the SHA-256 of the imported file');
      assert.equal(bundle.import_name, 'web01-events.json');
      assert.equal(bundle.evidence.length, 4);
      for (const item of bundle.evidence) {
        assert.equal(sha256(JSON.stringify({ details: item.details, event_id: item.id, kind: item.kind, source: item.source, summary: item.summary, timestamp: item.timestamp })), item.normalized_record_sha256);
        assert.equal(item.integrity_mismatch, false);
      }
      assert.deepEqual(bundle.activity_log.map(e => e.action), ['ARTIFACT_IMPORTED', 'INTEGRITY_VERIFIED']);
      assert.match(bundle.activity_log[0].detail, new RegExp(sha256(jsonBytes)));
      // Findings, timeline, response playbook and audit trail.
      await click(button(/^Findings & gaps/));
      await page.locator('.finding-card').first().waitFor();
      assert.ok(await page.locator('.finding-card').count() >= 1, 'imported brute-force evidence must produce findings');
      assert.match(await textOf(page.locator('#firstlight-workspace-content')), /EVT-1|EVT-2/);
      await click(page.getByRole('link', { name: /Open saved case tools/ }));
      await page.waitForFunction(() => location.hash === '#persistent-workspace');
      await click(button(/^Event timeline/));
      const timeline = page.locator('.timeline-item');
      await timeline.first().waitFor();
      assert.equal(await timeline.count(), 4);
      assert.match(await timeline.first().innerText(), /51122/);
      assert.match(await timeline.last().innerText(), /useradd/);
      await click(button(/^Response review/));
      assert.match(await textOf(page.locator('#firstlight-workspace-content')), /sudo ufw deny from 203\.0\.113\.50/);
      await click(button(/^Audit trail/));
      assert.match(await textOf(page.locator('.audit-list')), /ARTIFACT_IMPORTED.*INTEGRITY_VERIFIED/);

      // Saved case: create, assign, note, attach and verify original evidence, investigate, audit chain.
      await fill(page.locator('#persistent-case-title'), state.flCaseTitle);
      await click(button(/Save case, evidence, findings/));
      await status('Saved case, evidence, findings and report snapshot').waitFor();
      await page.locator('.brief-id').filter({ hasNotText: 'IMPORTED' }).waitFor();
      assert.match(await page.locator('.live-chip').innerText(), /PERSISTED/);
      await snap();
      const assignee = page.locator('#case-assignee');
      await choose(assignee, { index: 1 });
      await click(button('Save assignment'));
      await status('Case assigned').waitFor();
      await fill(page.locator('#case-note-draft'), 'Every-control note: brute force from 203.0.113.50 confirmed.');
      await click(button('Add immutable note'));
      await status('Analyst note saved').waitFor();
      await page.locator('.case-note').filter({ hasText: 'Every-control note: brute force' }).waitFor();
      const csvBytes = Buffer.from(fx.FIRSTLIGHT_CSV);
      await upload(page.locator('#private-evidence-file'), { name: 'auth-events.csv', mimeType: 'text/csv', buffer: csvBytes });
      await click(button('Attach file'));
      await page.getByText('SHA-256: ' + sha256(csvBytes)).first().waitFor();
      const original = page.locator('.case-note').filter({ hasText: 'auth-events.csv' }).first();
      await click(original.getByRole('button', { name: 'Verify SHA-256' }));
      await page.getByText('Original file integrity matches: auth-events.csv').waitFor();
      assert.match(await original.innerText(), new RegExp('SHA-256 verified · ' + sha256(csvBytes)));
      const originalCopy = await download(original.getByRole('button', { name: 'Download verified original' }));
      assert.equal(originalCopy.name, 'auth-events.csv');
      assert.deepEqual(originalCopy.bytes, csvBytes, 'downloaded original must match the attached bytes');
      await click(button('Run full investigation'));
      await status('Investigation completed in this browser').waitFor({ timeout: 30_000 });
      await click(button('Verify audit chain'));
      const chain = status(/Audit chain valid · \d+ events checked/);
      await chain.waitFor();
      assert.ok(Number((await chain.innerText()).match(/(\d+) events checked/)[1]) >= 5, 'audit chain must hold the case events');
      // Saved case list: search, load, status.
      const search = page.locator('#saved-case-search');
      await fill(search, 'no-such-case-xyz');
      await page.getByText('No saved cases match this search.').waitFor();
      await fill(search, 'brute force');
      const savedRow = page.locator('.saved-case-row').filter({ hasText: state.flCaseTitle });
      await click(savedRow.getByRole('button'));
      await status('Persistent case loaded from workspace storage.').waitFor();
      await choose(savedRow.locator('select'), 'contained');
      await status('Case status updated').waitFor();
      assert.match(await savedRow.innerText(), /contained/);
      // The row button's label carries the new status; it is the same button that was pressed above.
      await snap();
      await markTouched(savedRow.getByRole('button'));
      // CSV import replaces the in-memory evidence after a confirmation.
      const confirmations = dialogs.length;
      await upload(page.locator('label.upload-trigger input[type=file]'), { name: 'auth-events.csv', mimeType: 'text/csv', buffer: csvBytes });
      await page.locator('.brief-id').filter({ hasText: 'IMPORTED EVIDENCE' }).waitFor();
      assert.match(dialogs[confirmations] || '', /Replace the current in-memory evidence/);
      await click(button(/^Evidence ledger/));
      assert.equal(await page.locator('.evidence-table tbody tr').count(), 2);
      assert.match(await textOf(page.locator('.evidence-table')), /Accepted password for deploy/);
    },

    '/cases': async () => {
      await page.getByText(state.flCaseTitle).first().waitFor();
      const keep = button('Ask it to keep it');
      if (await keep.isVisible()) {
        await click(keep);
        await status(/Your browser agreed to keep this data|did not grant protected storage/).waitFor();
      }
      // Create, rename, status and severity.
      await fill(page.locator('#new-case-title'), state.caseTitle);
      await choose(page.locator('#new-case-severity'), 'high');
      await click(button('Create saved case'));
      const card = () => page.locator('.case-register-card').filter({ has: page.locator('h3', { hasText: state.caseTitle }) });
      await card().waitFor();
      assert.match(await card().innerText(), /OPEN/);
      assert.equal(await card().locator('select[id^=case-severity-]').inputValue(), 'high');
      await click(card().getByRole('button', { name: /Edit title/ }));
      await click(button('Cancel'));
      await click(card().getByRole('button', { name: /Edit title/ }));
      await fill(page.locator('.case-title-editor input'), state.renamed);
      await click(button('Save title'));
      const renamed = page.locator('.case-register-card').filter({ has: page.locator('h3', { hasText: state.renamed }) });
      await renamed.waitFor();
      await choose(renamed.locator('select[id^=case-status-]'), 'contained');
      await renamed.locator('.pill').filter({ hasText: 'CONTAINED' }).waitFor();
      await choose(renamed.locator('select[id^=case-severity-]'), 'critical');
      await page.waitForFunction(() => [...document.querySelectorAll('select[id^=case-severity-]')].some(s => s.value === 'critical'));
      await click(button(/Refresh cases/));
      await renamed.waitFor();
      assert.equal(await renamed.locator('select[id^=case-severity-]').inputValue(), 'critical', 'severity change must persist across refresh');
      // Filters and search.
      await fill(page.locator('#case-search'), 'invoice fraud');
      await page.locator('.case-register-card').first().waitFor();
      assert.equal(await page.locator('.case-register-card').count(), 1);
      await fill(page.locator('#case-search'), 'zz-no-match');
      await page.getByText('No cases match these filters').waitFor();
      await click(button('Clear filters'));
      await choose(page.locator('#case-status-filter'), 'resolved');
      await page.getByText('No cases match these filters').waitFor();
      await click(button('Clear filters'));
      await choose(page.locator('#case-severity-filter'), 'critical');
      assert.equal(await page.locator('.case-register-card').count(), 1);
      await choose(page.locator('#case-severity-filter'), 'all');
      assert.equal(await page.locator('.case-register-card').count(), 2);
      await snap();
      // Backup export → tampered import rejected → erase → import restores everything.
      const backup = await download(button('Export backup'));
      assert.match(backup.name, /^satark-workspace-\d{4}-\d{2}-\d{2}\.json$/);
      const parsed = JSON.parse(backup.bytes.toString('utf8'));
      const { export_sha256: seal, ...body } = parsed;
      assert.equal(parsed.format, 'satark-local-workspace');
      assert.equal(sha256(canonicalJson(body)), seal, 'backup seal must be SHA-256 of its canonical body');
      assert.deepEqual(parsed.state.cases.map(c => c.title).sort(), [state.flCaseTitle, state.renamed].sort());
      assert.ok(parsed.state.notes.some(n => /Every-control note/.test(n.body)), 'backup must include the analyst note');
      const attached = parsed.state.evidence.find(e => e.original_filename === 'auth-events.csv');
      assert.ok(attached, 'backup must include the attached original file');
      assert.equal(sha256(Buffer.from(parsed.blobs[attached.id], 'base64')), sha256(Buffer.from(fx.FIRSTLIGHT_CSV)));
      await status('Backup saved').waitFor();
      const tampered = structuredClone(parsed);
      tampered.state.cases[0].title = 'Tampered title';
      const chooseBackup = async buffer => {
        const [chooser] = await Promise.all([page.waitForEvent('filechooser'), click(button('Import backup'))]);
        await markTouched(page.getByLabel('Choose a SATARK workspace backup'));
        await chooser.setFiles({ name: 'backup.json', mimeType: 'application/json', buffer });
      };
      await chooseBackup(Buffer.from(JSON.stringify(tampered)));
      await alert('modified after export').waitFor();
      await page.getByText(state.renamed).first().waitFor();
      const confirmations = dialogs.length;
      await Promise.all([page.waitForEvent('load'), click(button('Erase this workspace'))]);
      assert.match(dialogs[confirmations] || '', /Erase every case/);
      await page.getByText('No cases in this workspace yet').waitFor();
      await Promise.all([page.waitForEvent('load', { timeout: 20_000 }), chooseBackup(backup.bytes)]);
      await page.getByText(state.renamed).first().waitFor();
      await page.getByText(state.flCaseTitle).first().waitFor();
      const restored = page.locator('.case-register-card').filter({ has: page.locator('h3', { hasText: state.renamed }) });
      assert.equal(await restored.locator('select[id^=case-status-]').inputValue(), 'contained');
      // Open in FIRSTLIGHT loads that exact case with its evidence and notes.
      await click(page.locator('.case-register-card').filter({ has: page.locator('h3', { hasText: state.flCaseTitle }) }).getByRole('link', { name: /Open in FIRSTLIGHT/ }));
      // The page reads ?case_id= and then removes it from the address bar, so wait for the page and the loaded case instead.
      await page.waitForURL(url => url.pathname === '/firstlight');
      await page.getByText('Persistent case loaded from workspace storage.').first().waitFor();
      await page.locator('.case-note').filter({ hasText: 'Every-control note' }).waitFor();
      await page.locator('.case-note').filter({ hasText: 'auth-events.csv' }).waitFor();
    },

    '/investigate': async () => {
      // EML upload fills headers and the message body.
      const eml = Buffer.from(fx.phishingEml());
      await upload(page.locator('#eml-file'), { name: 'kyc.eml', mimeType: 'message/rfc822', buffer: eml });
      const headers = page.getByLabel('Parsed email headers');
      await headers.waitFor();
      const headerText = await textOf(headers);
      assert.match(headerText, /From: .*alerts@sbi-secure-alerts\.example/);
      assert.match(headerText, /Reply-To: .*recovery@collector\.example/);
      assert.match(headerText, /SPF: fail/);
      assert.match(headerText, /DMARC: fail/);
      assert.match(await page.locator('#content').inputValue(), /account will be blocked/);
      await click(button('Clear'));
      assert.equal(await page.locator('#content').inputValue(), '');
      assert.equal(await headers.count(), 0);
      // Benign message: no warning signs.
      await fill(page.locator('#content'), fx.BENIGN_TEXT);
      assert.match(await page.locator('#content-hint').innerText(), new RegExp(fx.BENIGN_TEXT.length + ' / 12,000'));
      await click(button(/Analyze content/));
      const result = page.locator('.analysis-result');
      await result.waitFor();
      assert.match(await result.locator('.pill').innerText(), /Needs review/i);
      assert.match(await result.innerText(), /Triage score: 0\/100/);
      assert.match(await result.innerText(), /None of the checks flagged this content/);
      // EML again, analysed.
      await upload(page.locator('#eml-file'), { name: 'kyc.eml', mimeType: 'message/rfc822', buffer: eml });
      await headers.waitFor();
      await click(button(/Analyze content/));
      await result.waitFor();
      assert.match(await result.locator('.pill').innerText(), /Phishing|Scam/i);
      // Known scam text: category, score and the specific warning signs.
      await fill(page.locator('#content'), fx.SCAM_TEXT);
      // A bank message from a plain mobile number is a scam sign on its own.
      await fill(page.locator('#sender'), '+91 98765 43210');
      await click(button(/Analyze content/));
      await result.waitFor();
      assert.match(await result.locator('.pill').innerText(), /Phishing|Scam/i);
      assert.match(await result.innerText(), /mobile number|phone number/i);
      const reportIt = result.locator('.report-it');
      await resetClipboard();
      await click(reportIt.getByRole('button', { name: 'Copy report summary' }));
      await reportIt.getByText(/Copied/).waitFor();
      assert.match(await clipboard(), /sbi-kyc-update\.xyz/);
      await click(reportIt.getByRole('button', { name: 'Show summary' }));
      assert.match(await reportIt.locator('pre').innerText(), /1930/);
      await click(reportIt.getByRole('button', { name: 'Hide summary' }));
      assert.equal(await reportIt.locator('pre').count(), 0);
      // "Is this result wrong?": saved on the device, text only with consent, downloadable and deletable.
      const feedback = result.locator('.result-feedback');
      await act(feedback.getByLabel(/Include the message text/), l => l.check());
      await click(feedback.getByRole('button', { name: 'It is genuine' }));
      await feedback.getByText('Saved on this device.').waitFor();
      const reports = await download(feedback.getByRole('button', { name: /Download my reports \(1\)/ }));
      assert.equal(reports.name, 'satark-result-reports.json');
      const saved = JSON.parse(reports.bytes.toString('utf8')).reports;
      assert.equal(saved.length, 1);
      assert.equal(saved[0].person_says, 'genuine');
      assert.match(saved[0].text, /sbi-kyc-update\.xyz/);
      await click(feedback.getByRole('button', { name: 'Delete my reports' }));
      await feedback.getByText('Your saved reports were deleted from this device.').waitFor();
      assert.equal(await page.evaluate(() => localStorage.getItem('satark-result-feedback-v1')), null);
      const score = Number(await result.getByRole('meter').getAttribute('aria-valuenow'));
      assert.ok(score >= 70, 'known scam must score high, got ' + score);
      const signs = await result.locator('.result-list > li strong').allInnerTexts();
      for (const sign of ['Link pretends to belong to SBI', 'Link is not encrypted (no HTTPS)', 'Urgency or pressure language', 'Threat to block an account, card or service']) {
        assert.ok(signs.includes(sign), `warning sign "${sign}" missing; got ${signs.join(' | ')}`);
      }
      assert.equal(new Set(signs).size, signs.length, 'each warning sign is listed once');
      await click(result.locator('summary', { hasText: 'About this result' }));
      assert.equal(await result.locator('details.result-details').evaluate(el => el.open), true);
      // Save the analysis as a note on a local case.
      const select = page.locator('#investigate-case-select');
      await select.waitFor();
      const option = await select.locator('option', { hasText: state.flCaseTitle }).getAttribute('value');
      await choose(select, option);
      await click(button('Save note to case'));
      await page.getByRole('status').filter({ hasText: 'Saved.' }).waitFor();
      assert.match(await page.getByRole('link', { name: 'Open in FIRSTLIGHT' }).getAttribute('href'), new RegExp('case_id=' + option));
    },

    '/classroom': async () => {
      const totals = page.getByLabel('Session totals');
      await totals.waitFor();
      assert.match(await textOf(totals), /Analyses this session 3/);
      assert.match(await textOf(totals), /High priority \(≥ \d+\) 2/);
      const patterns = await textOf(page.locator('.class-patterns'));
      assert.match(patterns, /Phishing 2 analyses/);
      assert.match(patterns, /Needs review 1 analysis/);
      const summary = await download(button('Export session summary'));
      assert.equal(summary.name, 'SATARK_classroom_session.txt');
      const text = summary.bytes.toString('utf8');
      assert.match(text, /Analyses: 3/);
      assert.match(text, /- Phishing: 2/);
      assert.ok(!text.includes('sbi-kyc-update'), 'the summary must not contain analysed content');
      await status('Session summary downloaded').waitFor();
      await click(button('Clear session'));
      await status('Session summary cleared.').waitFor();
      assert.match(await textOf(totals), /Analyses this session 0/);
      assert.equal(await button('Export session summary').isDisabled(), true);
    },

    '/reports': async () => {
      const latest = page.locator('.notice-panel').filter({ hasText: 'Latest session analysis' });
      assert.match(await textOf(latest), /Phishing · Risk signal \d+\/100/);
      const notes = 'Every-control review: SBI KYC lure, sender spoofed; block sbi-kyc-update.xyz.';
      await fill(page.locator('#notes'), 'draft to clear');
      await click(button('Clear notes'));
      assert.equal(await page.locator('#notes').inputValue(), '');
      await fill(page.locator('#notes'), notes);
      const txt = await download(button(/Export notes \(\.txt\)/));
      assert.equal(txt.name, 'satark-review-notes.txt');
      assert.match(txt.bytes.toString('utf8'), new RegExp(notes.replace(/[.]/g, '\\.')));
      assert.match(txt.bytes.toString('utf8'), /Category: Phishing/);
      await status('sent to the browser download manager').waitFor();
      const json = await download(button(/Export notes \(\.json\)/));
      assert.equal(json.name, 'satark-review-notes.json');
      const jsonBody = JSON.parse(json.bytes.toString('utf8'));
      assert.equal(jsonBody.notes, notes);
      assert.equal(jsonBody.analysis_snapshot.analysis.threat_category, 'Phishing');
      assert.equal(jsonBody.provenance.submitted_source_text_saved, false);
      const html = await download(button(/Export report \(\.html\)/));
      assert.equal(html.name, 'satark-investigation-review.html');
      assert.match(html.bytes.toString('utf8'), /<h2>Review notes<\/h2><pre>Every-control review/);
      const pdf = await download(button(/Download report \(\.pdf\)/));
      assert.equal(pdf.name, 'satark-investigation-review.pdf');
      const pdfBody = await pdfText(pdf.bytes);
      assert.match(pdfBody, /Every-control review/);
      assert.match(pdfBody, /Phishing/);
      // Seal a report against the FIRSTLIGHT case, then verify and export it three ways.
      const caseSelect = page.locator('#report-case-select');
      const caseValue = await caseSelect.locator('option', { hasText: state.flCaseTitle }).getAttribute('value');
      await choose(caseSelect, caseValue);
      await page.locator('.report-history-row').first().waitFor();
      const before = await page.locator('.report-history-row').count();
      await click(button('Save notes and analysis as report'));
      const saved = status(/Saved report snapshot on this device\. Case-backed SHA-256: [0-9a-f]{64}/);
      await saved.waitFor();
      const sealed = (await saved.innerText()).match(/[0-9a-f]{64}/)[0];
      await page.waitForFunction(count => document.querySelectorAll('.report-history-row').length === count + 1, before);
      const row = page.locator('.report-history-row').filter({ hasText: sealed.slice(0, 16) });
      const exported = await download(row.getByRole('button', { name: /Verify & export JSON/ }));
      assert.match(exported.name, /^satark-report-[0-9a-f-]{36}\.json$/);
      const record = JSON.parse(exported.bytes.toString('utf8'));
      assert.equal(record.integrity.matched, true);
      assert.equal(record.integrity.expected_sha256, sealed);
      assert.equal(sha256(canonicalJson(record.report.snapshot)), sealed, 'report seal must be SHA-256 of the canonical snapshot');
      assert.equal(record.report.snapshot.notes, notes);
      assert.ok(record.report.snapshot.case_notes.some(n => /\[Investigate\] Phishing/.test(n.body)), 'the note saved from Investigate must be in the case snapshot');
      assert.ok(record.report.snapshot.evidence.length >= 1);
      await status('verified its SHA-256 digest: ' + sealed).waitFor();
      const htmlReport = await download(row.getByRole('button', { name: /Verify & save HTML/ }));
      assert.match(htmlReport.name, /^satark-report-[0-9a-f-]{36}\.html$/);
      assert.match(htmlReport.bytes.toString('utf8'), new RegExp('SHA-256 ' + sealed));
      const pdfReport = await download(row.getByRole('button', { name: /Verify & save PDF/ }));
      const reportText = await pdfText(pdfReport.bytes);
      assert.match(reportText, /Every-control review/);
      assert.match(reportText, new RegExp(sealed.slice(0, 32)));
      await status('verified its stored SHA-256 digest, and downloaded the PDF').waitFor();
      await snap();
      await click(button('Remove session analysis'));
      await page.getByText('No successful analysis is available in this browser tab.').waitFor();
    },

    '/url': async () => {
      const input = page.locator('#url-input');
      await fill(input, 'javascript:alert(1)');
      await click(button('Inspect URL locally'));
      await alert('Only HTTP and HTTPS URLs can be inspected').waitFor();
      await fill(input, 'paypal.com.secure-login.example.xyz:8443/verify/account?user=alice&token=abc#step2');
      await click(button('Inspect URL locally'));
      const result = page.locator('section.notice-panel[aria-labelledby="url-result-heading"]');
      await result.waitFor();
      const facts = await textOf(result.locator('dl'));
      assert.match(facts, /Hostname paypal\.com\.secure-login\.example\.xyz/);
      assert.match(facts, /Scheme HTTPS/);
      assert.match(facts, /Path \/verify\/account/);
      assert.match(facts, /Query keys user, token/);
      assert.match(facts, /Fragment present Yes/);
      assert.match(await result.innerText(), /Pretends to belong to PAYPAL/);
      assert.match(await result.innerText(), /Non-standard port/);
      assert.ok(!(await result.innerText()).includes('alice'), 'query values must not be shown');
      // The optional live survey refuses private addresses before any connection is made (no outside network needed).
      await fill(input, 'http://169.254.169.254/latest/meta-data/');
      await click(button('Inspect URL locally'));
      expectRefusal = true;
      await click(button('Open and inspect the page'));
      await alert(/does not open addresses on private, local or reserved networks/).waitFor();
      expectRefusal = false;
      await click(button('Clear'));
      assert.equal(await input.inputValue(), '');
      assert.equal(await result.count(), 0);
    },

    '/qr': async () => {
      const payload = 'https://sbi-kyc-update.xyz/login?session=abc123&ref=qr';
      const png = await fx.qrPng(payload);
      await upload(page.locator('#qr-image'), { name: 'every-control-qr.png', mimeType: 'image/png', buffer: png });
      assert.match(await page.locator('main').innerText(), /every-control-qr\.png · [\d.]+ KiB/);
      await click(button('Decode QR locally'));
      await status(/Decoded locally/).waitFor();
      const card = page.locator('article.workspace-card').first();
      assert.equal(await card.locator('pre').innerText(), payload);
      assert.match(await card.locator('h3').innerText(), /Payload 1 · URL/);
      await resetClipboard();
      await click(card.getByRole('button', { name: 'Copy payload' }));
      await status('Payload copied to clipboard.').waitFor();
      assert.equal(await clipboard(), payload);
      await click(card.getByRole('button', { name: 'Inspect URL locally' }));
      const analysis = card.getByLabel('Local URL inspection result');
      await analysis.waitFor();
      assert.match(await analysis.locator('.pill').innerText(), /Phishing|Scam|Suspicious/i);
      assert.match(await analysis.innerText(), /Link is not encrypted|Link pretends to belong to SBI/);
      await click(analysis.locator('summary', { hasText: 'Method and limitations' }));
      assert.match(await analysis.locator('details').innerText(), /Analysis method:/);
      await card.getByRole('button', { name: 'Run local inspection again' }).waitFor();
      await snap();
      await click(card.getByRole('button', { name: 'Run local inspection again' }));
      await analysis.waitFor();
      // Report it: copy the summary and show it.
      const report = card.locator('.report-it');
      await report.waitFor();
      await resetClipboard();
      await click(report.getByRole('button', { name: 'Copy report summary' }));
      await report.getByText(/Copied/).waitFor();
      assert.match(await clipboard(), /sbi-kyc-update\.xyz/);
      await click(report.getByRole('button', { name: 'Show summary' }));
      assert.match(await report.locator('pre').innerText(), /1930/);
      // A UPI QR always means you pay; a bank name on someone else's UPI ID is flagged.
      await upload(page.locator('#qr-image'), { name: 'upi-qr.png', mimeType: 'image/png', buffer: await fx.qrPng('upi://pay?pa=kyc.update123@ybl&pn=SBI%20KYC%20Refund&am=4999') });
      await click(button('Decode QR locally'));
      await page.getByText(/sends money from you/i).first().waitFor();
      await page.getByText(/claims to be SBI/i).first().waitFor();
      // A QR with plain text is classified as text, with no URL inspection offered.
      await upload(page.locator('#qr-image'), { name: 'text-qr.png', mimeType: 'image/png', buffer: await fx.qrPng('WIFI-GUEST-PASSWORD-NOT-A-LINK') });
      await click(button('Decode QR locally'));
      await page.locator('article.workspace-card h3', { hasText: 'Text payload' }).waitFor();
      assert.equal(await page.getByRole('button', { name: 'Inspect URL locally' }).count(), 0);
    },

    '/image-review': async () => {
      const jpeg = await fx.photoJpeg();
      await upload(page.locator('#image-file'), { name: 'every-control-photo.jpg', mimeType: 'image/jpeg', buffer: jpeg });
      const result = page.locator('section.analysis-result');
      await result.getByText('Image inspection complete').waitFor();
      const facts = await textOf(result);
      assert.match(facts, /Name: every-control-photo\.jpg/);
      assert.match(facts, /Format: image\/jpeg/);
      assert.match(facts, /Dimensions: 96 × 64 pixels/);
      assert.match(facts, /Pixel count: 6,144/);
      assert.match(facts, /EXIF/i);
      assert.equal(await result.locator('.hash-value').innerText(), sha256(jpeg), 'shown fingerprint must equal SHA-256 of the file');
      await page.locator('img.image-preview').first().waitFor();
      await resetClipboard();
      await click(button('Copy fingerprint'));
      await button('Fingerprint copied').waitFor();
      await markTouched(button('Fingerprint copied'));
      assert.equal(await clipboard(), sha256(jpeg));
      // Pixel tricks run on the decoded pixels, on this device. A plain photo must finish without an error.
      await click(button('Check for pixel tricks'));
      await page.waitForFunction(() => !document.body.innerText.includes('Checking pixels…'), null, { timeout: 60_000 });
      await button('Check for pixel tricks').waitFor();
      assert.equal(await page.getByRole('alert').filter({ hasText: /pixel/i }).count(), 0, 'pixel check must not report an error on a plain photo');
      await click(button('Extract screenshot text (local OCR)'));
      await result.getByText('Local screenshot OCR').waitFor({ timeout: 60_000 });
      assert.match(await textOf(result.locator('.notice-panel').filter({ hasText: 'Local screenshot OCR' })), /No readable English text detected|\w+/);
    },

    '/pdf-review': async () => {
      const pdf = fx.makePdf([
        ['Invoice 4471 from Northwind Supplies', 'URGENT: pay within 24 hours or your account will be suspended.', 'Transfer the payment by wire transfer to the new bank account below.'],
        ['Please verify your password at the portal to release the invoice.', 'Northwind accounts team'],
      ]);
      await upload(page.locator('#document-file'), { name: 'invoice-4471.pdf', mimeType: 'application/pdf', buffer: pdf });
      assert.match(await page.locator('.file-selection').innerText(), /invoice-4471\.pdf/);
      await click(page.locator('.file-selection').getByRole('button', { name: 'Clear' }));
      assert.equal(await page.locator('.file-selection').count(), 0);
      await upload(page.locator('#document-file'), { name: 'invoice-4471.pdf', mimeType: 'application/pdf', buffer: pdf });
      await click(button(/Extract and inspect locally/));
      await status('Local extraction complete').waitFor({ timeout: 30_000 }).catch(async () => { await page.locator('.local-review-stats').waitFor(); });
      const stats = await textOf(page.locator('.local-review-stats'));
      assert.match(stats, /Format PDF/);
      assert.match(stats, /PAGES 2/);
      const chars = Number(stats.match(/Text characters ([\d,]+)/)[1].replace(/,/g, ''));
      assert.ok(chars > 150 && chars < 400, 'extracted character count looks wrong: ' + chars);
      const cues = Number(stats.match(/Local cues (\d+)/)[1]);
      assert.ok(cues >= 3, 'pressure, payment and credential cues must be found, got ' + cues);
      assert.equal(await page.locator('.local-review-hash code').innerText(), sha256(pdf));
      const signals = await page.locator('.document-signal strong').allInnerTexts();
      assert.ok(signals.some(s => /urgen|pressure/i.test(s)), 'urgency cue missing: ' + signals.join(' | '));
      assert.ok(signals.some(s => /payment|bank|transfer/i.test(s)), 'payment cue missing: ' + signals.join(' | '));
      await fill(page.locator('#document-text-search'), 'invoice');
      await status(/occurrence/).waitFor();
      assert.match(await status(/occurrence/).innerText(), /^2 occurrences found/); // "Invoice 4471" and "the invoice"
      await click(button('Show extracted text'));
      assert.match(await page.locator('pre.extracted-text-preview').innerText(), /wire transfer/);
      await click(button('Hide extracted text'));
      assert.equal(await page.locator('pre.extracted-text-preview').count(), 0);
      await click(button(/Run local OCR \(English\)/));
      await status('No pages without selectable text were found').waitFor({ timeout: 30_000 });
      // Structure table: show every keyword, then the found ones again.
      await click(button(/Show all \d+ keywords/));
      await click(button(/Show only keywords found/));
      const summary = await download(button(/Export summary \(TXT\)/));
      assert.match(summary.name, /\.txt$/);
      const summaryText = summary.bytes.toString('utf8');
      assert.match(summaryText, new RegExp(sha256(pdf)));
      assert.match(summaryText, /invoice-4471\.pdf/);
      await snap();
      await click(button('Clear results'));
      assert.equal(await page.locator('.local-review-stats').count(), 0);
    },

    '/media-review': async () => {
      await upload(page.locator('#media-file'), { name: 'two-second-clip.webm', mimeType: 'video/webm', buffer: WEBM });
      await status('Video metadata loaded locally').waitFor();
      const stats = await textOf(page.locator('.local-review-stats'));
      assert.match(stats, /Frame size 160 × 120/);
      assert.match(stats, /Duration 0?:?0?2|2\.0|00:02/);
      await click(button(/Inspect six representative frames/));
      await status('Local frame sampling complete').waitFor({ timeout: 30_000 });
      const frames = page.locator('.media-frame-card');
      assert.ok(await frames.count() >= 3, 'frames must be sampled');
      assert.match(await page.locator('.safe-chip').filter({ hasText: 'LOCAL SAMPLES' }).innerText(), new RegExp(await frames.count() + ' LOCAL SAMPLES'));
      assert.equal(await page.locator('.local-review-hash code').innerText(), sha256(WEBM));
      for (const code of await frames.locator('code').allInnerTexts()) assert.match(code, /^SHA-256 [0-9a-f]{64}$/);
      const times = (await frames.locator('.media-frame-meta strong').allInnerTexts()).map(t => Number.parseFloat(t));
      assert.deepEqual([...times].sort((a, b) => a - b), times, 'frames are in time order');
      assert.ok(times.every(t => t >= 0 && t <= 2), 'frame times must be within the clip');
      const summary = await download(button(/Export summary \(TXT\)/));
      assert.equal(summary.name, 'satark-media-review-summary.txt');
      assert.match(summary.bytes.toString('utf8'), new RegExp(sha256(WEBM)));
      await snap();
      await click(button('Clear sample report'));
      assert.equal(await frames.count(), 0);
      await click(page.locator('.file-selection').getByRole('button', { name: 'Clear' }));
      assert.equal(await page.locator('video').count(), 0);
      // Unsupported type is refused with a clear message.
      await upload(page.locator('#media-file'), { name: 'clip.mov', mimeType: 'video/quicktime', buffer: Buffer.from('not a video') });
      await alert('Use an MP4 or WebM video').waitFor();
    },

    '/file-guard': async () => {
      const exe = Buffer.concat([Buffer.from('MZ'), Buffer.alloc(200, 1), Buffer.from('This program cannot be run in DOS mode. http://evil-payload.example.xyz/drop')]);
      await upload(page.locator('#file-guard-input'), { name: 'invoice.pdf.exe', mimeType: 'application/octet-stream', buffer: exe });
      const result = page.locator('section[aria-labelledby=guard-result]');
      await result.waitFor();
      assert.equal(await result.getAttribute('data-risk'), 'high');
      const text = await textOf(result);
      assert.match(text, /Really is Windows executable/i);
      assert.match(text, /A document or image extension is followed by an executable extension/);
      assert.match(text, /http:\/\/evil-payload\.example\.xyz\/drop/);
      assert.equal(await result.locator('dd code').innerText(), sha256(exe));
      await resetClipboard();
      await click(button(/Copy SHA-256/));
      await button(/Copied/).waitFor();
      await click(button(/Copied/)); // the same button, while it shows its confirmation
      assert.equal(await clipboard(), sha256(exe));
      const saved = await download(button(/Save report/));
      assert.equal(saved.name, `file-guard-${sha256(exe).slice(0, 12)}.json`);
      const json = JSON.parse(saved.bytes.toString('utf8'));
      assert.equal(json.sha256, sha256(exe));
      assert.equal(json.risk_level, 'high');
      assert.ok(json.signals.some(s => s.code === 'DOUBLE_EXTENSION'));
      await snap();
      await click(button(/Check another/));
      assert.equal(await result.count(), 0);
      // An archive lists its entries in a disclosure.
      const zip = makeZip([['readme.txt', 'hello'], ['payload/invoice.pdf.exe', 'MZ fake']]);
      await upload(page.locator('#file-guard-input'), { name: 'bundle.zip', mimeType: 'application/zip', buffer: zip });
      await result.waitFor();
      assert.equal(await result.locator('dd code').innerText(), sha256(zip));
      await click(result.locator('summary', { hasText: 'Files inside (2)' }));
      assert.match(await result.locator('details').innerText(), /payload\/invoice\.pdf\.exe/);
      // A plain text file is low risk.
      await upload(page.locator('#file-guard-input'), { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('Meeting notes for Tuesday.\n') });
      await result.filter({ hasText: 'notes.txt' }).waitFor();
      assert.equal(await result.getAttribute('data-risk'), 'low');
      await upload(page.locator('#file-guard-input'), { name: 'empty.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(0) });
      await alert('This file is empty').waitFor();
    },

    '/causal': async () => {
      // Empty input is refused with a message, not a blank result.
      await click(button('Trace the attack'));
      await alert('Paste events or choose a file').waitFor();
      await fill(page.locator('#causal-events'), 'not json at all');
      await click(button('Trace the attack'));
      await alert('No events were found').waitFor();
      // The built-in example reconstructs a high-confidence chain with its evidence.
      await click(button('Load the example'));
      const chains = page.getByLabel('Attack chains');
      await chains.waitFor();
      const chainText = await textOf(chains);
      assert.match(chainText, /High confidence: started from \/usr\/bin\/thunderbird/);
      for (const title of [/thunderbird started bash/, /wrote upd, which was then run/, /changed a start-up location/, /thunderbird changed 26 files/]) assert.match(chainText, title);
      assert.match(chainText, /Connections: 45\.33\.32\.156:443/);
      assert.match(await textOf(page.getByLabel('Prevention proposals').first()), /quarantine file: \/tmp\/\.cache\/upd/);
      assert.match(chainText, /kept apart/, 'the event that names no process is reported, not attributed');
      await click(page.locator('summary', { hasText: 'Timeline' }).first());
      assert.match(await textOf(page.locator('details').first()), /bash \(pid 200\) connected to 45\.33\.32\.156/);
      const exported = await download(button('Export investigation'));
      assert.equal(exported.name, 'satark-investigation.json');
      const investigation = JSON.parse(exported.bytes.toString('utf8'));
      assert.equal(investigation.format, 'satark.investigation.v1');
      assert.equal(investigation.chains[0].confidence, 'high');
      assert.equal(investigation.chains[0].affected.files_changed.filter(p => p.endsWith('.locked')).length, 24);
      // A FIRSTLIGHT Linux sensor journal, uploaded as a file, attributes the connection to its process.
      const journal = [
        { schema: 'satark.native-event.v1', event_id: 'a'.repeat(64), observed_at_unix: 1800000000, event_type: 'process_start', details: { pid: 10, ppid: 1, executable: '/usr/bin/firefox' } },
        { schema: 'satark.native-event.v1', event_id: 'b'.repeat(64), observed_at_unix: 1800000005, event_type: 'process_start', details: { pid: 20, ppid: 10, executable: '/usr/bin/bash', cmdline: 'bash -c x' } },
        { schema: 'satark.native-event.v1', event_id: 'c'.repeat(64), observed_at_unix: 1800000006, event_type: 'network_connection', details: { pid: 20, executable: '/usr/bin/bash', remote_ip: '45.33.32.156', remote_port: 443 } },
        { schema: 'satark.native-event.v1', event_id: 'd'.repeat(64), observed_at_unix: 1800000008, event_type: 'file_modified', path: '/etc/cron.d/upd' },
      ].map(e => JSON.stringify(e)).join('\n');
      await upload(page.locator('#causal-file'), { name: 'native-events.jsonl', mimeType: 'application/json', buffer: Buffer.from(journal) });
      await status('FIRSTLIGHT native sensor').waitFor();
      const sensorText = await textOf(page.getByLabel('Attack chains'));
      assert.match(sensorText, /firefox started bash/);
      assert.match(sensorText, /Connections: 45\.33\.32\.156:443/);
      assert.match(sensorText, /\/etc\/cron\.d\/upd \(start-up location/);
      // The script check refuses an empty script, then predicts the example without running anything.
      await click(button('Simulate'));
      await alert('Paste a shell script first').waitFor();
      await fill(page.locator('#sim-home'), '/home/user');
      await click(button('Load an example script'));
      const simulation = page.getByLabel('Simulation result');
      await simulation.waitFor();
      const simText = await textOf(simulation);
      assert.match(simText, /SIMULATED: nothing was run/);
      assert.match(simText, /Risk: high\. Would delete 25/);
      assert.match(simText, /\/etc\/cron\.d\/k/);
      assert.match(simText, /Line 6: python3 helper\.py/, 'a line it cannot model is listed, not guessed');
      await fill(page.locator('#sim-script'), 'mkdir -p ~/build\necho done');
      await fill(page.locator('#sim-listing'), '');
      await click(button('Simulate'));
      await status('Risk: low').waitFor();
    },
    '/native-sensor': async () => {
      await click(button('Analyze logs'));
      await alert('Paste auth.log lines').waitFor();
      await fill(page.locator('#sensor-log-text'), fx.AUTH_LOG);
      await click(button('Analyze logs'));
      const alerts = page.getByLabel('Detection alerts');
      await alerts.waitFor();
      const alertText = await textOf(alerts);
      assert.match(alertText, /brute|Brute|failed/i);
      assert.match(alertText, /root/i);
      const exportEvents = button(/Export for FIRSTLIGHT \((\d+)\)/);
      assert.match(await exportEvents.innerText(), /\(9\)/);
      const events = await download(exportEvents);
      assert.equal(events.name, 'firstlight-sensor-events.json');
      const parsed = JSON.parse(events.bytes.toString('utf8'));
      assert.equal(parsed.length, 9);
      assert.deepEqual([...new Set(parsed.map(e => e.kind))].sort(), ['account_change', 'auth_failure', 'auth_success', 'privilege_escalation']);
      const alertButton = button(/Export alerts \((\d+)\)/);
      const alertCount = Number((await alertButton.innerText()).match(/\((\d+)\)/)[1]);
      assert.ok(alertCount >= 2);
      const alertFile = await download(alertButton);
      assert.equal(alertFile.name, 'satark-detection-alerts.json');
      const alertRows = JSON.parse(alertFile.bytes.toString('utf8'));
      assert.equal(alertRows.length, alertCount);
      for (const row of alertRows) assert.ok(row.rule_id && row.severity && row.title);
      // Upload path gives the same result.
      await fill(page.locator('#sensor-log-text'), '');
      await upload(page.locator('#sensor-log-file'), { name: 'auth.log', mimeType: 'text/plain', buffer: Buffer.from(fx.AUTH_LOG) });
      await exportEvents.waitFor();
      assert.match(await page.locator('#sensor-log-text').inputValue(), /Accepted password for root/);
      assert.match(await exportEvents.innerText(), /\(9\)/);
    },

    '/learn': async () => {
      const lessons = page.locator('details.lesson-card');
      assert.equal(await lessons.count(), 6);
      for (let i = 0; i < 6; i++) {
        const lesson = lessons.nth(i);
        await click(lesson.locator('summary'));
        assert.equal(await lesson.evaluate(el => el.open), true);
        assert.ok(await lesson.locator('.lesson-steps li').count() >= 1);
        await click(lesson.locator('summary'));
        assert.equal(await lesson.evaluate(el => el.open), false);
      }
      const cards = page.locator('.quiz-card');
      // Q1 right, Q2 wrong, Q3 right.
      await click(cards.nth(0).getByRole('radio', { name: 'Open the official app/site independently and check for alerts' }));
      await click(cards.nth(1).getByRole('radio', { name: 'Pay a small fee to test it' }));
      await click(cards.nth(2).getByRole('radio', { name: 'No. Review evidence and verify the sender independently' }));
      for (const radio of await page.getByRole('radio').all()) await markTouched(radio);
      assert.match(await page.locator('.quiz-progress').innerText(), /3 of 3/);
      await click(button('Check answers'));
      assert.match(await page.locator('.quiz-score').innerText(), /2 \/ 3 correct/);
      assert.match(await cards.nth(1).locator('.quiz-explanation').innerText(), /Review this answer/);
      assert.match(await cards.nth(0).locator('.quiz-explanation').innerText(), /Correct answer/);
      await click(button('Reset quiz'));
      assert.match(await page.locator('.quiz-progress').innerText(), /0 of 3/);
      assert.equal(await page.locator('.quiz-score').count(), 0);
      assert.equal(await button('Check answers').isDisabled(), true);
    },

    '/challenge': async () => {
      const level = challengeTier1.levels['1'];
      await click(button('Level map'));
      await page.locator('h1', { hasText: 'Choose a level' }).waitFor();
      assert.equal(await page.locator('.sc-level.is-locked').count(), 99);
      await click(button('Back to dashboard'));
      await click(button('Start level 1'));
      for (let i = 0; i < level.length; i++) {
        const question = page.locator('#sc-q');
        await question.filter({ hasText: level[i].question.slice(0, 40) }).waitFor();
        assert.match(await page.locator('.sc-hud').innerText(), new RegExp(`${i + 1}/10`));
        if (i === 0) await page.keyboard.press(String(level[i].answer + 1)); // keyboard answer
        else await click(page.locator('.sc-option').nth(level[i].answer));
        const feedback = page.locator('.sc-feedback');
        await feedback.waitFor();
        assert.match(await feedback.innerText(), /Correct! \+[\d,]+ points/);
        await click(button(i + 1 < level.length ? 'Next question' : 'Finish level'));
      }
      await page.locator('h1', { hasText: 'Level cleared.' }).waitFor();
      const stats = await textOf(page.locator('.sc-stats'));
      assert.match(stats, /Correct 10 \/ 10/i);
      assert.ok(Number(stats.match(/Score ([\d,]+)/i)[1].replace(/,/g, '')) > 0);
      await snap();
      await click(button('Next: level 2'));
      await page.locator('#sc-q').waitFor();
      assert.match(await page.locator('.sc-hud').innerText(), /02/);
      await click(button('Exit level'));
      await page.locator('h1', { hasText: 'Choose a level' }).waitFor();
      assert.match(await page.locator('.sc-level').first().getAttribute('aria-label'), /Level 1, perfect, best score/);
      await click(page.locator('.sc-level').first());
      await page.locator('#sc-q').waitFor();
      await click(page.locator('.sc-option').nth((level[0].answer + 1) % 4));
      assert.match(await page.locator('.sc-feedback').innerText(), /Not quite/);
      await page.goto(base + '/challenge', { waitUntil: 'networkidle' });
      await page.locator('h1', { hasText: 'Welcome back, agent.' }).waitFor();
      assert.match(await textOf(page.locator('dl.sc-stats')), /Levels cleared 1 \/ 100/i);
      await snap();
      await click(button('Reset progress'));
      await click(button('Keep my progress'));
      assert.match(await textOf(page.locator('dl.sc-stats')), /Levels cleared 1 \/ 100/i);
      await click(button('Reset progress'));
      await click(button('Yes, erase it'));
      await page.locator('h1', { hasText: 'Spot the scam' }).waitFor();
      assert.match(await textOf(page.locator('dl.sc-stats')), /Levels cleared 0 \/ 100/i);
      // Results view buttons: replay, level map and dashboard.
      const playLevelOne = async () => {
        for (let i = 0; i < level.length; i++) {
          await page.locator('#sc-q').filter({ hasText: level[i].question.slice(0, 40) }).waitFor();
          await page.locator('.sc-option').nth(level[i].answer).click();
          await page.getByRole('button', { name: i + 1 < level.length ? 'Next question' : 'Finish level' }).click();
        }
        await page.locator('h1', { hasText: 'Level cleared.' }).waitFor();
      };
      await click(button('Start level 1'));
      await playLevelOne();
      await click(button('Dashboard'));
      await page.locator('h1', { hasText: 'Welcome back, agent.' }).waitFor();
      await click(button('Level map'));
      await click(page.locator('.sc-level').first());
      await playLevelOne();
      await click(button('Replay level 1'));
      await page.locator('#sc-q').waitFor();
      await click(button('Exit level'));
      await click(button('Back to dashboard'));
      await click(button('Continue: level 2'));
      await page.locator('#sc-q').waitFor();
      await click(button('Exit level'));
      await page.goto(base + '/challenge', { waitUntil: 'networkidle' });
    },

    '/login': async () => {
      // Browser-only mode: no accounts, the device workspace is the account. The page learns the mode from
      // /api/health after it loads, so wait for it instead of reading the first render.
      await page.locator('h1').filter({ hasText: 'Your workspace' }).waitFor({ timeout: 15_000 });
      assert.match(await page.locator('main').innerText(), /Your workspace/);
      assert.equal(await page.locator('input[type=password]').count(), 0, 'no password form in browser-only mode');
    },

    '/reset-password': async () => {
      await alert('recovery link is missing or expired').waitFor();
      assert.equal(await button('Update password').isDisabled(), true);
      await page.goto(base + '/reset-password?token=every-control-token', { waitUntil: 'networkidle' });
      // The page removes the token once it has hydrated; give a slow phone-sized run time to get there.
      await page.waitForFunction(() => location.search === '', undefined, { timeout: 10_000 }).catch(() => {});
      assert.equal(new URL(page.url()).search, '', 'the token must be removed from the address bar');
      await snap();
      await fill(page.locator('#password'), 'short');
      await fill(page.locator('#confirm-password'), 'short');
      await click(button('Update password'));
      // The browser's own minlength check blocks the short password before the app sees it.
      assert.equal(await page.locator('#password').evaluate(el => el.validity.tooShort), true);
      await fill(page.locator('#password'), 'correct horse battery staple');
      await fill(page.locator('#confirm-password'), 'correct horse battery stapler');
      await click(button('Update password'));
      await alert('The passwords do not match.').waitFor();
      await fill(page.locator('#confirm-password'), 'correct horse battery staple');
      await click(button('Update password'));
      await alert('needs the hosted SATARK service').waitFor();
    },

    '/verify-email': async () => {
      await page.getByText('This verification link is missing or invalid.').waitFor();
      assert.match(await page.locator('#verify-title').innerText(), /Verification incomplete/);
      await page.goto(base + '/verify-email?token=every-control-token', { waitUntil: 'networkidle' });
      await page.locator('#verify-title', { hasText: 'Verification incomplete' }).waitFor();
      assert.match(await page.locator('.auth-card').innerText(), /needs the hosted SATARK service/);
    },

    '/accept-invitation': async () => {
      await page.getByText('This invitation link is missing or invalid.').waitFor();
      await page.goto(base + '/accept-invitation?token=every-control-token', { waitUntil: 'networkidle' });
      await page.locator('#invitation-title', { hasText: 'Invitation not accepted' }).waitFor();
      assert.match(await page.locator('.auth-card').innerText(), /hosted SATARK service/);
    },

    '/privacy': async () => {
      assert.match(await page.locator('h1').innerText(), /Privacy policy/);
      assert.match(await page.locator('main').innerText(), /Digital Personal Data Protection Act, 2023/);
      assert.match(await page.locator('main').innerText(), /not uploaded to SATARK/);
    },

    '/terms': async () => {
      assert.match(await page.locator('h1').innerText(), /Terms of service/);
      assert.match(await page.locator('main').innerText(), /Results are guidance/);
      assert.equal(await page.locator('main a[href="/privacy"]').count(), 1);
    },
  };

  const order = ['/', '/tools', '/firstlight', '/cases', '/investigate', '/classroom', '/reports', '/url', '/qr', '/image-review', '/pdf-review',
    '/media-review', '/file-guard', '/native-sensor', '/causal', '/learn', '/challenge', '/login', '/reset-password', '/verify-email', '/accept-invitation', '/privacy', '/terms'];
  for (const path of order) {
    if (only.length && !only.includes(path)) continue;
    await visit(path, scenarios[path]);
  }
  await context.close();
}

const startedAt = Date.now();
const browser = await chromium.launch({
  headless: true,
  // On a machine short of memory, pass e.g. EVERY_CONTROL_CHROMIUM_ARGS="--disable-gpu" to keep the renderer from being killed.
  args: (process.env.EVERY_CONTROL_CHROMIUM_ARGS || '').split(' ').filter(Boolean),
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}),
});
try {
  const protection = process.env.VERCEL_OIDC_TOKEN ? { 'x-vercel-trusted-oidc-idp-token': process.env.VERCEL_OIDC_TOKEN } : {};
  const health = await (await fetch(base + '/api/health', { headers: protection })).json();
  if (health?.checks?.persistentStorage?.configured !== false) {
    // A deployment in account mode: only pages whose behaviour does not depend on the mode may run here, and only on
    // request. Account features are covered by tests/hosted-journey.mjs.
    const modeIndependent = new Set(['/causal', '/url', '/qr', '/file-guard', '/native-sensor', '/image-review', '/pdf-review',
      '/media-review', '/privacy', '/terms', '/learn', '/challenge', '/tools']);
    assert.ok(process.env.EVERY_CONTROL_ALLOW_HOSTED === '1' && only.length && only.every(route => modeIndependent.has(route)),
      'this test needs a server in browser-only mode (no SATARK API configured), or EVERY_CONTROL_ALLOW_HOSTED=1 with mode-independent EVERY_CONTROL_ROUTES');
  }
  for (const viewport of [
    { name: 'desktop', width: 1366, height: 900, mobile: false },
    { name: 'mobile', width: 375, height: 812, mobile: true },
  ]) {
    if (!viewportFilter.split(',').includes(viewport.name)) continue;
    await runViewport(browser, viewport);
  }
} finally {
  await browser.close();
}

const controls = report.reduce((sum, row) => sum + row.controls, 0);
console.log(`\n${report.length} route runs · ${controls} controls · ${((Date.now() - startedAt) / 1000).toFixed(1)}s`);
if (failures.length) {
  console.error(`\n${failures.length} problem(s):\n- ` + failures.join('\n- '));
  process.exit(1);
}
console.log('PASS every-control: every control on every route exercised with concrete assertions at desktop and 375 px.');
