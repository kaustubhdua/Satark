// Comprehensive Playwright route, layout, console, and control verification across all customer routes.
// Usage: SATARK_WEB_URL=http://127.0.0.1:3123 node tests/all-routes-controls.mjs
import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const base = process.env.SATARK_WEB_URL || 'http://127.0.0.1:3123';
const ROUTES = [
  '/',
  '/investigate',
  '/url',
  '/qr',
  '/pdf-review',
  '/image-review',
  '/media-review',
  '/native-sensor',
  '/firstlight',
  '/cases',
  '/reports',
  '/tools',
  '/learn',
  '/challenge',
  '/classroom',
  '/login',
];

const browser = await chromium.launch({
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH }
    : {}),
});

try {
  const context = await browser.newContext({ viewport: { width: 1366, height: 900 } });
  const page = await context.newPage();
  const consoleErrors = [];
  const pageErrors = [];
  const httpErrors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(`${page.url()}: ${msg.text()}`);
  });
  page.on('pageerror', (err) => pageErrors.push(`${page.url()}: ${err.message}`));
  page.on('response', (res) => {
    if (res.status() >= 400 && !res.url().includes('favicon.ico')) {
      httpErrors.push(`${res.status()} ${res.url()}`);
    }
  });

  // 1. Desktop route & overflow sweep
  for (const route of ROUTES) {
    await page.goto(`${base}${route}`, { waitUntil: 'networkidle' });
    const text = await page.locator('body').innerText();
    assert.ok(text.trim().length > 40, `Route ${route} rendered empty body`);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 2);
    assert.equal(overflow, false, `Horizontal overflow detected on desktop route ${route}`);
  }

  // 2. Mobile responsive check on core customer routes
  await page.setViewportSize({ width: 390, height: 844 });
  for (const route of ['/', '/investigate', '/url', '/pdf-review', '/image-review', '/media-review', '/firstlight', '/reports']) {
    await page.goto(`${base}${route}`, { waitUntil: 'networkidle' });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 2);
    assert.equal(overflow, false, `Horizontal overflow detected on mobile route ${route}`);
  }

  // 3. Interactive /url workflow
  await page.setViewportSize({ width: 1366, height: 900 });
  await page.goto(`${base}/url`, { waitUntil: 'networkidle' });
  const urlInput = page.locator('input[type="url"], input[type="text"], textarea').first();
  await urlInput.fill('http://secure-update-account.xyz/login');
  await page.getByRole('button', { name: /inspect|check|analyze/i }).first().click();
  await page.waitForTimeout(400);
  const urlBody = await page.locator('body').innerText();
  assert.match(urlBody, /secure-update-account\.xyz/i);

  // 4. Interactive /investigate workflow with EML headers + Save-to-case panel
  await page.goto(`${base}/investigate`, { waitUntil: 'networkidle' });
  await page.locator('textarea').first().fill(
    'From: alerts@bank.example\nReply-To: attacker@evil-domain.test\nSubject: Verify your password\nAuthentication-Results: mx.example; spf=fail\n\nPlease verify your password at http://secure-update-account.xyz/now',
  );
  await page.getByRole('button', { name: /analyze|inspect|run/i }).first().click();
  await page.getByText(/Save to FIRSTLIGHT case/i).waitFor({ timeout: 5000 });

  // 5. Verify /tools#models displays satark-pdf-v2
  await page.goto(`${base}/tools`, { waitUntil: 'networkidle' });
  const toolsBody = await page.locator('body').innerText();
  assert.match(toolsBody, /satark-pdf-v2/);

  assert.deepEqual(consoleErrors, [], `Console errors: ${consoleErrors.join('; ')}`);
  assert.deepEqual(pageErrors, [], `Page errors: ${pageErrors.join('; ')}`);
  assert.deepEqual(httpErrors, [], `HTTP >= 400 errors: ${httpErrors.join('; ')}`);
  console.log(`PASS all-routes-controls: ${ROUTES.length} routes (desktop + mobile), /url, /investigate, /tools verified with 0 console/page/HTTP errors.`);
} finally {
  await browser.close();
}
