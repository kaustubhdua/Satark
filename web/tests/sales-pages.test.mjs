import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import ts from 'typescript';

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
const cards = read('../../docs/MODEL_CARDS.md');
const accuracy = read('../src/app/accuracy/page.tsx');
const plans = read('../src/app/plans/page.tsx');
const kit = read('../../docs/SALES_KIT.md');
const layout = read('../src/app/layout.tsx');

async function load(path) {
  const out = ts.transpileModule(read(path), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
  return import('data:text/javascript;base64,' + Buffer.from(out).toString('base64'));
}

test('every figure on /accuracy appears in docs/MODEL_CARDS.md', () => {
  const figures = new Set([
    ...(accuracy.match(/\d+(?:\.\d+)?%/g) || []),
    ...(accuracy.match(/\b\d{1,3}(?:,\d{3})+\b/g) || []),
    ...(accuracy.match(/\b0\.\d{4}\b/g) || []),
  ]);
  assert.ok(figures.size >= 20, 'accuracy page should carry measured figures');
  for (const figure of figures) {
    assert.ok(cards.includes(figure), `${figure} is not in docs/MODEL_CARDS.md`);
  }
  // Score levels quoted in plain words.
  for (const level of ['40', '25']) assert.ok(cards.includes(`${level}+`), `${level}+ should be defined in the model cards`);
});

test('/accuracy covers each check and states limits first', () => {
  for (const id of ["'email'", "'links'", "'images'", "'sms'", "'files'"]) assert.ok(accuracy.includes(`id: ${id}`), id);
  assert.ok(accuracy.indexOf('The limits, first') < accuracy.indexOf('CHECKS.map'));
  assert.match(accuracy, /helper, not a promise/);
  assert.match(accuracy, /Clear alarm/);
  assert.match(accuracy, /Be careful/);
  assert.match(accuracy, /MODEL_CARDS\.md/);
  assert.equal((accuracy.match(/What it cannot do/g) || []).length, 1);
});

test('public pages and the sales kit carry no prices or unsupported superlatives', () => {
  for (const [name, source] of [['accuracy', accuracy], ['plans', plans], ['sales kit', kit]]) {
    const text = source.replace(/\$\{/g, '{'); // template-literal syntax is not a currency symbol
    assert.doesNotMatch(text, /[$€£₹]/, `${name}: price symbol`);
    assert.doesNotMatch(text, /\b(?:Rs\.?|INR|USD|EUR)\s*\d/i, `${name}: price`);
    assert.doesNotMatch(text, /\/\s*(?:mo|month|year|user)\b/i, `${name}: price period`);
    assert.doesNotMatch(text, /\b99(?:\.\d+)?%|\b100%/, `${name}: near-perfect claim`);
    assert.doesNotMatch(text, /\bguarantee[ds]?\b/i, `${name}: guarantee`);
    assert.doesNotMatch(text, /\bbest\b/i, `${name}: best`);
    assert.doesNotMatch(text, /\b(?:perfect|flawless|unbeatable|world-class|never misses?|foolproof)\b/i, `${name}: superlative`);
  }
});

test('/plans has three plans, a contact link from the environment and an AGPL note', () => {
  for (const heading of ['Free', 'Team workspace', 'Self-hosted']) assert.match(plans, new RegExp(`>${heading}</h2>`));
  assert.match(plans, /process\.env\.NEXT_PUBLIC_SATARK_CONTACT_EMAIL/);
  assert.match(plans, /Contact address not set/);
  assert.match(plans, /mailto:\$\{CONTACT\}/);
  assert.doesNotMatch(plans, /mailto:[^$\s"'`]*@/, 'no hard-coded address');
  assert.doesNotMatch(plans, /[A-Za-z0-9._-]+@[A-Za-z0-9-]+\.[a-z]{2,}/, 'no invented email address');
  assert.match(plans, /Prices will be announced/);
  assert.match(plans, /AGPL/);
  assert.match(plans, /without warranty/);
});

test('sitemap lists public routes and robots hides account and API routes', async () => {
  const sitemap = (await load('../src/app/sitemap.ts')).default;
  const robots = (await load('../src/app/robots.ts')).default;
  const entries = sitemap();
  const urls = entries.map((e) => e.url);
  // Parse every entry and compare exact origins and paths (not substrings).
  const parsed = urls.map((u) => new URL(u));
  assert.ok(parsed.every((u) => u.origin === 'https://satark-rose.vercel.app'), 'every sitemap URL is on the SATARK origin');
  const paths = parsed.map((u) => u.pathname.replace(/\/$/, '') || '/');
  assert.ok(paths.includes('/'));
  for (const p of ['/accuracy', '/plans', '/investigate', '/privacy', '/terms']) assert.ok(paths.includes(p), p);
  assert.equal(new Set(urls).size, urls.length);
  for (const p of ['/login', '/reset-password', '/verify-email', '/accept-invitation', '/api']) {
    assert.ok(!paths.some((path) => path === p || path.startsWith(p + '/')), `${p} must not be in the sitemap`);
  }
  const r = robots();
  const rule = [].concat(r.rules)[0];
  assert.equal(rule.userAgent, '*');
  for (const p of ['/login', '/reset-password', '/verify-email', '/accept-invitation', '/api']) assert.ok(rule.disallow.includes(p), p);
  assert.equal(r.sitemap, 'https://satark-rose.vercel.app/sitemap.xml');
});

test('every sitemap route has a page in the app', async () => {
  const { existsSync } = await import('node:fs');
  const entries = (await load('../src/app/sitemap.ts')).default();
  for (const { url } of entries) {
    const path = new URL(url).pathname;
    const file = new URL(`../src/app${path === '/' ? '' : path}/page.tsx`, import.meta.url);
    assert.ok(existsSync(file), `${path} has no page.tsx`);
  }
});

test('root metadata has title template, description, openGraph, twitter, canonical and theme colour', () => {
  assert.match(layout, /template:\s*'%s · SATARK'/);
  assert.match(layout, /description:\s*SITE_DESCRIPTION/);
  assert.match(layout, /openGraph:/);
  assert.match(layout, /twitter:\s*\{/);
  assert.match(layout, /canonical:\s*'\.\/'/);
  assert.match(layout, /themeColor:\s*'#090714'/);
  assert.match(layout, /NEXT_PUBLIC_SATARK_PUBLIC_BASE_URL/);
});
