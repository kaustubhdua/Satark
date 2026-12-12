// Opt-in end-to-end journey against a web server with NO backend configured (browser-only mode).
//   SATARK_WEB_URL=http://127.0.0.1:3000 node tests/local-journey.mjs
// Exercises the browser-only workspace: imports a real CSV, saves a case, uploads and verifies an original file,
// runs a local investigation, exports/restores a backup, and verifies the audit chain. Fails on unexpected HTTP >= 400.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';
import * as pdfjsLib from 'pdfjs-dist/legacy/build/pdf.mjs';

const base = process.env.SATARK_WEB_URL || 'http://127.0.0.1:3000';
const artifactDir = process.env.SATARK_WEB_ARTIFACTS || 'artifacts/local-journey';
await fs.mkdir(artifactDir, { recursive: true });
const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'satark-journey-'));
const csv = path.join(dir, 'events.csv');
await fs.writeFile(csv, [
  'timestamp,source,summary,severity',
  '2026-11-18T09:12:04Z,auth.log,Failed password for root from 203.0.113.50 port 51122 ssh2,high',
  '2026-11-18T09:12:15Z,auth.log,Accepted password for deploy from 203.0.113.50 port 51152 ssh2,critical',
].join('\n'));

const browser = await chromium.launch({
  ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
    ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH }
    : {}),
});
const context = await browser.newContext({ viewport: { width: 1366, height: 900 } });
const page = await context.newPage();
const failures = [];
page.on('pageerror', error => failures.push('pageerror: ' + error.message));
page.on('response', response => {
  if (response.status() >= 400 && !response.url().endsWith('/api/auth/session')) failures.push(response.status() + ' ' + response.url());
});
const text = selector => page.$$eval(selector, nodes => nodes.map(node => node.textContent.trim()).join(' | '));

await page.goto(base + '/firstlight', { waitUntil: 'networkidle' });
await page.waitForSelector('input[type=file][accept*=csv]');
await page.setInputFiles('input[type=file][accept*=csv]', csv);
await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight / 2));
await page.waitForSelector('#persistent-case-title', { timeout: 20000 });
await page.fill('#persistent-case-title', 'Local journey case');
await page.getByRole('button', { name: /save case, evidence/i }).click();
await page.getByText(/Saved case/).first().waitFor({ timeout: 20000 });
await page.setInputFiles('#private-evidence-file', csv);
await page.getByRole('button', { name: /attach file/i }).click();
await page.getByText(/Original evidence saved in this browser only\. SHA-256:/).waitFor();
const originalFileRow = page.locator('.case-note').filter({ hasText: 'events.csv' }).first();
await originalFileRow.getByRole('button', { name: /verify sha-256/i }).click();
await page.getByText(/Original file integrity matches: events\.csv/i).waitFor();
const [originalDownload] = await Promise.all([
  page.waitForEvent('download'),
  originalFileRow.getByRole('button', { name: /download verified original/i }).click(),
]);
assert.deepEqual(await fs.readFile(await originalDownload.path()), await fs.readFile(csv), 'downloaded original must match the uploaded bytes');
await page.getByRole('button', { name: /save case, evidence, findings/i }).click();
await page.getByText(/reproducible report snapshot/i).waitFor({ timeout: 20000 });
const reportsHref = await page.getByRole('link', { name: /review and export this case/i }).getAttribute('href');
assert.match(reportsHref || '', /^\/reports\?case_id=/);
const reportsPage = await context.newPage();
await reportsPage.goto(base + reportsHref, { waitUntil: 'networkidle' });
await reportsPage.locator('.report-history-row').first().waitFor({ timeout: 15000 });
const firstlightReport = reportsPage.locator('.report-history-row').first();
const [firstlightPdfDownload] = await Promise.all([
  reportsPage.waitForEvent('download'),
  firstlightReport.getByRole('button', { name: /verify & save pdf/i }).click(),
]);
const firstlightPdfBytes = await fs.readFile(await firstlightPdfDownload.path());
assert.equal(firstlightPdfBytes.subarray(0, 5).toString('ascii'), '%PDF-');
const firstlightPdf = await pdfjsLib.getDocument({ data: new Uint8Array(firstlightPdfBytes), disableWorker: true }).promise;
const firstlightPdfText = [];
for (let number = 1; number <= firstlightPdf.numPages; number += 1) {
  const pdfPage = await firstlightPdf.getPage(number);
  firstlightPdfText.push((await pdfPage.getTextContent()).items.map(item => ('str' in item ? item.str : '')).join(' '));
}
assert.match(firstlightPdfText.join('\n'), /Original files/);
assert.match(firstlightPdfText.join('\n'), /events\.csv/);
assert.match(firstlightPdfText.join('\n'), /SHA-256/);
await reportsPage.close();
await page.getByRole('button', { name: /verify audit chain/i }).waitFor();
await page.getByRole('button', { name: /verify audit chain/i }).click();
await page.getByText(/Audit chain valid · \d+ events checked/).waitFor();
await page.getByRole('button', { name: /run full investigation/i }).click();
await page.getByText(/Investigation completed in this browser/).waitFor({ timeout: 20000 });
await page.getByRole('button', { name: /verify audit chain/i }).click();
await page.getByText(/Audit chain valid · \d+ events checked/).waitFor();

await page.goto(base + '/cases', { waitUntil: 'networkidle' });
await page.getByText('Local journey case').first().waitFor({ timeout: 15000 });
await page.screenshot({ path: path.join(artifactDir, 'local-cases.png'), fullPage: true });
const [workspaceBackupDownload] = await Promise.all([
  page.waitForEvent('download'),
  page.getByRole('button', { name: 'Export backup' }).click(),
]);
const workspaceBackup = JSON.parse(await fs.readFile(await workspaceBackupDownload.path(), 'utf8'));
assert.equal(workspaceBackup.format, 'satark-local-workspace');
assert.equal(typeof workspaceBackup.export_sha256, 'string');
const alteredWorkspaceBackup = structuredClone(workspaceBackup);
alteredWorkspaceBackup.state.cases[0].title = 'Altered local backup';
await page.getByLabel('Choose a SATARK workspace backup').setInputFiles({
  name: 'altered-workspace.json',
  mimeType: 'application/json',
  buffer: Buffer.from(JSON.stringify(alteredWorkspaceBackup)),
});
await page.getByRole('alert').filter({ hasText: /backup file was modified after export/i }).waitFor();
await page.getByText('Local journey case').first().waitFor();
await Promise.all([
  page.waitForNavigation({ waitUntil: 'networkidle' }),
  page.getByLabel('Choose a SATARK workspace backup').setInputFiles({
    name: 'workspace-backup.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(workspaceBackup)),
  }),
]);
await page.getByText('Local journey case').first().waitFor();
await page.goto(base + '/reports', { waitUntil: 'networkidle' });
await page.screenshot({ path: path.join(artifactDir, 'local-reports.png'), fullPage: true });
await page.getByText('Device-saved reports').waitFor();
await page.getByLabel('Review notes').fill('Local-only report journey; retained in this browser profile.');
await page.locator('.report-history-row').first().waitFor({ timeout: 15000 });
const reportCountBefore = await page.locator('.report-history-row').count();
await page.getByRole('button', { name: /save notes and analysis as report/i }).click();
await page.getByText(/Saved report snapshot on this device/).waitFor({ timeout: 15000 });
await page.locator('.report-history-row').nth(reportCountBefore).waitFor();
const latestLocalReport = page.locator('.report-history-row').first();
const [localReportPdf] = await Promise.all([
  page.waitForEvent('download'),
  latestLocalReport.getByRole('button', { name: /verify & save pdf/i }).click(),
]);
const localPdfBytes = await fs.readFile(await localReportPdf.path());
assert.equal(localPdfBytes.subarray(0, 5).toString('ascii'), '%PDF-', 'local snapshot should download as a PDF');
const localPdf = await pdfjsLib.getDocument({ data: new Uint8Array(localPdfBytes), disableWorker: true }).promise;
const pdfPages = [];
for (let pageNum = 1; pageNum <= localPdf.numPages; pageNum += 1) {
  const pdfPage = await localPdf.getPage(pageNum);
  pdfPages.push((await pdfPage.getTextContent()).items.map(item => ('str' in item ? item.str : '')).join(' '));
}
const localPdfText = pdfPages.join('\n');
assert.match(localPdfText, /Local-only report journey/);
assert.match(localPdfText, /Evidence ledger/);
assert.match(localPdfText, /Indicator correlation/);
assert.match(await page.getByRole('status').filter({ hasText: /verified its stored sha-256 digest/i }).innerText(), /downloaded the PDF/i);
// A reload must keep the data: it lives in IndexedDB, not in memory.
await page.reload({ waitUntil: 'networkidle' });
await page.locator('.report-history-row').nth(reportCountBefore).waitFor();
await page.goto(base + '/cases', { waitUntil: 'networkidle' });
await page.getByText('Local journey case').first().waitFor({ timeout: 15000 });

assert.deepEqual(failures, [], 'unexpected failures: ' + failures.join('; '));
console.log('Local journey passed: browser-only case, evidence, investigation, report snapshot, digest verification, PDF export and reload persistence.');
await browser.close();
await fs.rm(dir, { recursive: true, force: true });
