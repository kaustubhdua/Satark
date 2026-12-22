import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { analyzeInBrowser, MAX_INPUT_CHARS } from '../src/lib/analyze-in-browser.mjs';

// The privacy policy says message, link and QR checks run in the browser and nothing is uploaded. These tests keep that true.
test('the Check and QR pages analyse in the browser and never call the analysis route', async () => {
  for (const page of ['investigate', 'qr']) {
    const source = await readFile(new URL(`../src/app/${page}/page.tsx`, import.meta.url), 'utf8');
    assert.ok(source.includes('analyze-in-browser.mjs'), page);
    assert.ok(!source.includes('/api/analyze'), page);
  }
});

test('in-browser analysis gives the same answer as the shared analyser and enforces the same limits', async () => {
  const { analyzeLocally } = await import('../src/lib/local-analysis.mjs');
  const text = 'Your SBI account will be blocked today. Update PAN now: http://sbi-kyc-update.example.test/login';
  const here = await analyzeInBrowser(text, { sender: '' });
  assert.deepEqual(here.deterministic_signals, analyzeLocally(text, { sender: '' }).deterministic_signals);
  assert.equal(here.risk_score, analyzeLocally(text, { sender: '' }).risk_score);
  await assert.rejects(analyzeInBrowser('   '), /Enter a URL or suspicious message/);
  await assert.rejects(analyzeInBrowser('x'.repeat(MAX_INPUT_CHARS + 1)), /12,000 characters/);
  await assert.rejects(analyzeInBrowser('hello', { sender: 's'.repeat(41) }), /40 characters/);
});

test('modules the browser loads for these checks use no Node-only imports', async () => {
  for (const file of ['local-analysis', 'public-ip', 'learned-models', 'eml-parser', 'sender-header', 'link-identity', 'lookalike-domain', 'local-ioc-cache', 'ip-syntax', 'analyze-in-browser']) {
    const source = await readFile(new URL(`../src/lib/${file}.mjs`, import.meta.url), 'utf8');
    assert.ok(!/from ['"]node:/.test(source) && !/require\(/.test(source), file);
  }
});
