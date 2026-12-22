// Adversarial security review: hostile-input regressions for the live link survey, pickle scanner, media guard,
// evidence assistant and API proxy. Every timing bound is far above the fixed behaviour (milliseconds) and far
// below the pre-fix behaviour (seconds to minutes), so these tests fail loudly on a regression without being flaky.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkSurveyUrl, checkRedirectTarget, vetResolvedAddresses } from '../src/lib/link-survey-guard.mjs';
import { surveyFetch } from '../src/lib/link-survey-fetch.mjs';
import { analyzePageHtml, buildSurveyReport } from '../src/lib/link-survey-analysis.mjs';
import { classifyImport, inspectPickleFile, parseNpyHeader, readZipDirectory } from '../src/lib/pickle-guard.mjs';
import { inspectMedia } from '../src/lib/media-guard.mjs';
import * as ea from '../src/lib/evidence-assistant.mjs';

const enc = new TextEncoder();
function timed(fn) {
  const started = Date.now();
  const value = fn();
  return { value, ms: Date.now() - started };
}
async function timedAsync(fn) {
  const started = Date.now();
  const value = await fn();
  return { value, ms: Date.now() - started };
}
// Small deterministic PRNG so fuzz runs are reproducible.
function prng(seed) {
  let s = seed >>> 0;
  return () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; };
}
function randomBytes(rand, length) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) out[i] = Math.floor(rand() * 256);
  return out;
}
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

// ---------------------------------------------------------------- link survey: SSRF

test('survey guard refuses every spelling of a private or reserved target', () => {
  const hostile = [
    'http://127.0.0.1/', 'http://0x7f.0.0.1/', 'http://0177.0.0.1/', 'http://017700000001/', 'http://2130706433/', 'http://127.1/',
    'http://0/', 'http://0.0.0.0/', 'http://[::]/', 'http://[::1]/', 'http://[0:0:0:0:0:0:0:1]/', 'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:7f00:1]/', 'http://[0:0:0:0:0:ffff:7f00:1]/', 'http://[::ffff:169.254.169.254]/', 'http://[64:ff9b::7f00:1]/',
    'http://[2002:7f00:1::]/', 'http://[fe80::1]/', 'http://[fc00::1]/', 'http://169.254.169.254/latest/meta-data/',
    'http://100.64.0.1/', 'http://192.168.1.1/', 'http://172.31.255.255/', 'http://224.0.0.1/', 'http://255.255.255.255/',
    'http://１２７.0.0.1/', 'http://127。0。0。1/', 'http://localhost./', 'http://LOCALHOST/',
    'http://foo.localhost/', 'http://x.internal/', 'http://printer.local./', 'http://metadata/', 'http://example.com@127.0.0.1/',
    'http://127.0.0.1:80@example.com@127.0.0.1/', 'http://example.com%2f@127.0.0.1/',
    'https://example.com:8080/', 'https://example.com:0/', 'http://example.com:25/', 'http://example.com:65535/',
    'file:///etc/passwd', 'gopher://example.com/', 'ftp://example.com/', 'data:text/html,hi', 'javascript:alert(1)',
  ];
  for (const url of hostile) {
    const result = checkSurveyUrl(url);
    // Some spellings are rewritten by the URL parser into a public-looking host; those must then still be a real public host.
    if (result.ok) assert.fail(`${JSON.stringify(url)} was accepted as ${result.url.href}`);
  }
});

test('survey guard never lets a raw CR/LF or control byte reach the request line', () => {
  const result = checkSurveyUrl('https://example.com/a\r\nX-Injected: 1\r\n\r\nGET /evil HTTP/1.1?q=\r\n#x');
  if (result.ok) {
    assert.doesNotMatch(result.url.pathname + result.url.search, /[\r\n\0]/);
    assert.doesNotMatch(result.url.href, /[\r\n]/);
  }
  const split = checkSurveyUrl('https://exa\r\nmple.com/');
  if (split.ok) assert.doesNotMatch(split.url.hostname, /[\r\n]/);
});

test('every redirect hop is re-validated: private literals, rebinding and mixed DNS answers never reach the transport', async () => {
  const connections = [];
  const transport = async ({ url, address }) => {
    connections.push({ host: url.hostname, address });
    return { status: 200, headers: {}, body: new Uint8Array(0), truncated: false, tls: null };
  };
  // Redirect straight to a private literal.
  const redirectingTo = (location) => async ({ url, address }) => {
    connections.push({ host: url.hostname, address });
    return url.hostname === 'start.example.com'
      ? { status: 302, headers: { location }, body: new Uint8Array(0), truncated: false, tls: null }
      : { status: 200, headers: {}, body: new Uint8Array(0), truncated: false, tls: null };
  };
  const publicResolver = async () => [{ address: '93.184.216.34', family: 4 }];
  for (const location of ['http://169.254.169.254/latest/', 'http://[::ffff:10.0.0.1]/', 'http://0x7f000001/', 'https://start.example.com:8443/', 'http://user:pw@public.example.org/']) {
    connections.length = 0;
    const result = await surveyFetch('https://start.example.com/', { resolve: publicResolver, transport: redirectingTo(location) });
    assert.equal(connections.length, 1, `${location} must not be connected to`);
    assert.equal(result.stoppedReason, 'redirect_refused', location);
  }
  // Redirect to a name whose DNS answer mixes a public and an internal address (rebinding setup).
  connections.length = 0;
  const mixed = async (host) => (host === 'start.example.com'
    ? [{ address: '93.184.216.34', family: 4 }]
    : [{ address: '93.184.216.35', family: 4 }, { address: '10.1.2.3', family: 4 }]);
  const rebound = await surveyFetch('https://start.example.com/', { resolve: mixed, transport: redirectingTo('https://rebind.example.net/') });
  assert.equal(rebound.ok, false);
  assert.equal(rebound.code, 'redirect_private');
  assert.equal(connections.length, 1);
  // A resolver that answers with an IPv4-mapped or malformed address is refused up front.
  for (const address of ['::ffff:10.0.0.1', '::ffff:7f00:1', 'not-an-ip', '', '127.0.0.1', '::1', '0.0.0.0']) {
    assert.equal(vetResolvedAddresses([{ address, family: 4 }]).ok, false, address);
  }
  connections.length = 0;
  const direct = await surveyFetch('https://start.example.com/', { resolve: async () => [{ address: '::ffff:10.0.0.1', family: 6 }], transport });
  assert.equal(direct.ok, false);
  assert.equal(connections.length, 0);
});

test('redirect targets with odd forms are judged after URL normalisation', () => {
  const base = new URL('https://start.example.com/path');
  for (const location of ['//127.0.0.1/x', '\\\\127.0.0.1\\x', 'http:127.0.0.1', 'http:/\\127.0.0.1/', '  http://[::1]/  ', 'HTTP://0x7f.1/', '/\u0000//169.254.169.254/']) {
    const result = checkRedirectTarget(base, location);
    if (result.ok) assert.notEqual(result.host, '127.0.0.1', location);
    if (result.ok) assert.equal(result.ipLiteral && !/^\d+\.\d+\.\d+\.\d+$/.test(result.host), false, location);
  }
});

// ---------------------------------------------------------------- link survey: hostile pages (ReDoS)

test('hostile HTML with thousands of unclosed script, comment and style openers is analysed in linear time', () => {
  const cases = {
    scripts: '<script>'.repeat(30_000),
    comments: '<!--'.repeat(60_000),
    styles: '<style>'.repeat(30_000),
    scriptsWithAttrs: '<script src="x">'.repeat(15_000),
    mixed: '<!-- <script> <style> '.repeat(15_000),
  };
  for (const [name, html] of Object.entries(cases)) {
    const { ms } = timed(() => analyzePageHtml(html, 'https://example.com/'));
    assert.ok(ms < 1500, `${name} took ${ms} ms`);
  }
});

test('page analysis still reads a normal phishing page after the ReDoS fix', () => {
  const html = '<!-- c --><title>HDFC Bank NetBanking</title><style>.a{}</style><script>var a = 1;</script>'
    + '<form action="https://collect.example.net/p" method="post"><input type="password" name="pwd"></form>';
  const result = analyzePageHtml(html, 'https://secure-hdfc-login.example.org/');
  assert.equal(result.title, 'HDFC Bank NetBanking');
  assert.ok(result.findings.some((finding) => finding.code === 'CRED_FORM_CROSS_DOMAIN'));
});

test('a download whose name is not valid percent-encoding does not crash the report', async () => {
  const fetched = {
    ok: true, chain: [{ url: 'https://example.com/', host: 'example.com', status: 200 }], finalUrl: 'https://example.com/%E0%A4%A.apk',
    response: { status: 200, headers: { 'content-type': 'application/octet-stream' }, body: new Uint8Array([1, 2, 3]), truncated: false, tls: null },
  };
  const report = await buildSurveyReport('https://example.com/', fetched, {});
  assert.equal(report.ok, true);
});

// ---------------------------------------------------------------- pickle scanner

const op = (...bytes) => Uint8Array.from(bytes);
const text = (s) => enc.encode(s);
function binUnicode(s) { const b = enc.encode(s); const h = new Uint8Array(5); h[0] = 0x58; new DataView(h.buffer).setUint32(1, b.length, true); return concat(h, b); }
function shortUnicode(s) { const b = enc.encode(s); return concat(op(0x8c, b.length), b); }
const stackGlobal = (module, name) => concat(shortUnicode(module), shortUnicode(name), op(0x93));

test('classifyImport sees through dotted attribute names that walk to dangerous modules', () => {
  const evasions = [
    ['collections', 'abc.sys'], ['numpy', 'os.system'], ['numpy', 'lib.npyio.os.system'], ['functools', 'sys.modules'],
    ['joblib', 'subprocess.Popen'], ['torch', 'os.system'], ['x', 'a.builtins.eval'], ['pathlib', 'os.system'],
    ['posixpath', 'os.system'], ['_operator', 'attrgetter'], ['_operator', 'methodcaller'], ['builtins', 'map'],
    ['codecs', 'open'], ['pathlib', 'Path.write_text'], ['argparse', 'FileType'], ['numpy', 'save'], ['numpy', 'fromfile'], ['numpy', 'memmap'],
    ['pandas', 'read_csv'], ['pandas', 'eval'], ['torch', 'save'], ['huggingface_hub', 'hf_hub_download'],
    ['_posixsubprocess', 'fork_exec'], ['pydoc', 'pipepager'], ['builtins', '__build_class__'], ['numpy', '__builtins__'],
    ['sklearn.datasets', 'fetch_openml'], ['keras.layers', 'Lambda'], ['tensorflow.io', 'read_file'],
  ];
  for (const [module, name] of evasions) assert.equal(classifyImport(module, name).risk, 'dangerous', `${module}.${name}`);
});

test('classifyImport keeps ordinary model building blocks out of the dangerous group', () => {
  for (const [module, name] of [
    ['collections', 'OrderedDict'], ['torch._utils', '_rebuild_tensor_v2'], ['numpy.core.multiarray', '_reconstruct'],
    ['sklearn.linear_model._logistic', 'LogisticRegression'], ['scipy.signal._ltisys', 'TransferFunction'], ['scipy.sparse._csr', 'csr_matrix'],
    ['torch.nn.modules.linear', 'Linear'], ['builtins', 'set'], ['numpy.random._pickle', '__randomstate_ctor'], ['pandas.core.frame', 'DataFrame'],
  ]) {
    assert.notEqual(classifyImport(module, name).risk, 'dangerous', `${module}.${name}`);
  }
});

test('a pickle that reuses one enormous module name cannot exhaust memory or bloat the report', async () => {
  const big = 1024 * 1024;
  const header = new Uint8Array(5); header[0] = 0x58; new DataView(header.buffer).setUint32(1, big, true);
  const parts = [op(0x80, 4), header, new Uint8Array(big).fill(0x61), op(0x94)];
  for (let i = 0; i < 200; i += 1) parts.push(op(0x68, 0), shortUnicode('n' + i), op(0x93, 0x30));
  parts.push(op(0x4e, 0x2e));
  const { value, ms } = await timedAsync(() => inspectPickleFile(concat(...parts), 'model.pkl'));
  assert.ok(ms < 3000, `took ${ms} ms`);
  for (const item of value.details.imports) assert.ok(item.full.length <= 600 && item.module.length <= 300, 'imports are truncated');
  assert.ok(value.findings.some((finding) => finding.code === 'PICKLE_DANGEROUS_IMPORT' || finding.code === 'PICKLE_UNKNOWN_IMPORT'));
});

test('dotted-name evasion in a real STACK_GLOBAL stream is reported as dangerous', async () => {
  const bytes = concat(op(0x80, 4), stackGlobal('numpy', 'os.system'), shortUnicode('echo hi'), op(0x85, 0x52, 0x2e));
  const result = await inspectPickleFile(bytes, 'model.pkl');
  assert.ok(result.findings.some((finding) => finding.code === 'PICKLE_DANGEROUS_IMPORT' && finding.severity === 'high'));
});

test('a NumPy header cannot be used for catastrophic regex backtracking', () => {
  const headerText = "'descr':[".repeat(12_000);
  const header = enc.encode(headerText);
  const file = new Uint8Array(12 + header.length);
  file.set([0x93, 0x4e, 0x55, 0x4d, 0x50, 0x59, 2, 0]);
  new DataView(file.buffer).setUint32(8, header.length, true);
  file.set(header, 12);
  const { value, ms } = timed(() => parseNpyHeader(file));
  assert.ok(ms < 300, `took ${ms} ms`);
  assert.ok(value.error, 'an oversized header is refused');
  // A normal header still parses, including a structured dtype with nested brackets.
  const good = enc.encode("{'descr': [('a', '<i4'), ('b', '|O')], 'fortran_order': False, 'shape': (3,), }" + ' '.repeat(40) + '\n');
  const ok = new Uint8Array(10 + good.length);
  ok.set([0x93, 0x4e, 0x55, 0x4d, 0x50, 0x59, 1, 0]);
  new DataView(ok.buffer).setUint16(8, good.length, true);
  ok.set(good, 10);
  assert.equal(parseNpyHeader(ok).object, true);
});

test('pickle scanner survives random and mutated byte streams within its time box', async () => {
  const rand = prng(0xc0ffee);
  const started = Date.now();
  let runs = 0;
  const seeds = [
    concat(op(0x80, 4), stackGlobal('os', 'system'), shortUnicode('x'), op(0x85, 0x52, 0x2e)),
    concat(op(0x80, 2), text('cos\nsystem\n'), op(0x28, 0x58, 1, 0, 0, 0, 0x78, 0x74, 0x52, 0x2e)),
    concat(op(0x50, 0x4b, 0x03, 0x04), randomBytes(rand, 60)),
    concat(op(0x93, 0x4e, 0x55, 0x4d, 0x50, 0x59, 1, 0, 0x20, 0x00), randomBytes(rand, 40)),
  ];
  while (Date.now() - started < 4000 && runs < 600) {
    const base = rand() < 0.5 ? randomBytes(rand, 1 + Math.floor(rand() * 400)) : Uint8Array.from(seeds[Math.floor(rand() * seeds.length)]);
    for (let m = 0; m < 1 + Math.floor(rand() * 6); m += 1) base[Math.floor(rand() * base.length)] = Math.floor(rand() * 256);
    const name = ['a.pkl', 'a.pt', 'a.npz', 'a.npy', 'a.bin', 'a.joblib', 'a.gz'][Math.floor(rand() * 7)];
    const one = await timedAsync(() => inspectPickleFile(base, name));
    assert.ok(one.ms < 2500, `input ${runs} took ${one.ms} ms`);
    readZipDirectory(base);
    runs += 1;
  }
  assert.ok(runs > 50);
});

// ---------------------------------------------------------------- media guard

test('a PNG made of hundreds of thousands of empty chunks is cut off quickly', () => {
  const n = 600_000;
  const bytes = new Uint8Array(8 + n * 12);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  for (let i = 0; i < n; i += 1) bytes.set([0, 0, 0, 0, 0x74, 0x45, 0x58, 0x74, 0, 0, 0, 0], 8 + i * 12);
  const { value, ms } = timed(() => inspectMedia(bytes));
  assert.ok(ms < 600, `took ${ms} ms`);
  assert.ok(value.findings.some((finding) => finding.code === 'MEDIA_MALFORMED_STRUCTURE'));
});

test('SVG scanning is linear on whitespace floods and still sees javascript: links behind them', () => {
  const flood = timed(() => inspectMedia(enc.encode('<svg href=' + ' '.repeat(80_000) + ' a')));
  assert.ok(flood.ms < 800, `took ${flood.ms} ms`);
  const evasive = inspectMedia(enc.encode('<svg xmlns="http://www.w3.org/2000/svg"><a href=' + ' \n\t'.repeat(3000) + '"javascript:alert(1)"><text>x</text></a></svg>'));
  assert.ok(evasive.findings.some((finding) => finding.code === 'SVG_ACTIVE_CONTENT'));
  const eventFlood = timed(() => inspectMedia(enc.encode('<svg ' + ' on'.repeat(40_000))));
  assert.ok(eventFlood.ms < 800, `took ${eventFlood.ms} ms`);
});

test('media guard survives random and mutated image/video structures within its time box', () => {
  const rand = prng(0x5eed);
  const heads = [
    [0xff, 0xd8, 0xff, 0xe0], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], [0x47, 0x49, 0x46, 0x38, 0x39, 0x61],
    [0x52, 0x49, 0x46, 0x46, 0xff, 0xff, 0xff, 0xff, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x58],
    [0, 0, 0, 0x18, 0x66, 0x74, 0x79, 0x70], [0x42, 0x4d], [0x1a, 0x45, 0xdf, 0xa3], [0x3c, 0x73, 0x76, 0x67],
  ];
  const started = Date.now();
  let runs = 0;
  while (Date.now() - started < 3000 && runs < 3000) {
    const head = heads[Math.floor(rand() * heads.length)];
    const body = randomBytes(rand, 16 + Math.floor(rand() * 600));
    // Plant extreme length fields (integer-overflow style values) at random places.
    for (let k = 0; k < 4; k += 1) { const at = Math.floor(rand() * (body.length - 8)); body.set([0xff, 0xff, 0xff, 0xff, 0x80, 0, 0, 0].slice(0, Math.floor(rand() * 8)), at); }
    const one = timed(() => inspectMedia(concat(Uint8Array.from(head), body)));
    assert.ok(one.ms < 500, `input ${runs} took ${one.ms} ms`);
    runs += 1;
  }
  assert.ok(runs > 100);
});

// ---------------------------------------------------------------- evidence assistant

test('evidence text parsing is linear on hostile single-line input', () => {
  const started = (fn, limit, label) => { const r = timed(fn); assert.ok(r.ms < limit, `${label} took ${r.ms} ms`); };
  started(() => ea.splitSentences('a'.repeat(60_000) + '!b'), 800, 'splitSentences');
  started(() => ea.splitSentences(('a' + '!').repeat(30_000) + 'b'), 800, 'splitSentences bang run');
  started(() => ea.findEntities('1,'.repeat(40_000)), 800, 'amount entity');
  started(() => ea.findEntities('http://a' + '.'.repeat(80_000) + 'x'), 800, 'url entity');
  started(() => ea.findEntities('a'.repeat(200_000)), 800, 'email entity');
  started(() => ea.classifyDocument({ text: ('1,'.repeat(60_000) + '\n').repeat(3) + 'debit', format: 'text' }), 800, 'classify');
  started(() => ea.maskSensitive('1 '.repeat(100_000) + '4'.repeat(100_000)), 800, 'mask');
  started(() => ea.tokenize('x'.repeat(300_000)), 800, 'tokenize');
});

test('sentence splitting keeps its meaning for ordinary text', () => {
  const body = 'Caller said send Rs. 5,000 now! Then he hung up. Next line?\nSecond line without end';
  const spans = ea.splitSentences(body).map((s) => body.slice(s.start, s.end));
  assert.deepEqual(spans, ['Caller said send Rs. 5,000 now!', 'Then he hung up.', 'Next line?', 'Second line without end']);
});

test('CSV and JSON ingestion cannot multiply a small upload into a gigantic document', async () => {
  const header = Array.from({ length: 2000 }, (_, i) => 'h' + i).join(',');
  const csv = header + '\n' + 'x\n'.repeat(4000);
  const csvRun = await timedAsync(() => ea.ingestEvidence([{ name: 'wide.csv', text: csv }]));
  assert.ok(csvRun.ms < 1500, `csv took ${csvRun.ms} ms`);
  for (const doc of csvRun.value.documents) assert.ok(doc.text.length <= ea.LIMITS.maxDocumentChars, 'csv output is capped');
  const json = JSON.stringify({ ['k'.repeat(30_000)]: Array(5000).fill(0) });
  const jsonRun = await timedAsync(() => ea.ingestEvidence([{ name: 'deep.json', text: json }]));
  assert.ok(jsonRun.ms < 1500, `json took ${jsonRun.ms} ms`);
  for (const doc of jsonRun.value.documents) assert.ok(doc.text.length <= ea.LIMITS.maxDocumentChars, 'json output is capped');
});

test('JSON evidence cannot pollute prototypes and deeply nested JSON does not crash ingestion', async () => {
  const { documents } = await ea.ingestEvidence([
    { name: 'a.json', text: '{"__proto__":{"polluted":"yes"},"constructor":{"prototype":{"polluted2":"yes"}},"a":1}' },
    { name: 'b.json', text: '['.repeat(50_000) + ']'.repeat(50_000) },
  ]);
  assert.equal({}.polluted, undefined);
  assert.equal({}.polluted2, undefined);
  assert.equal(Object.prototype.polluted, undefined);
  assert.ok(documents.length >= 1);
});

test('Markdown export neutralises links, images, HTML and heading injection from hostile evidence', async () => {
  const hostile = 'Pay now [click](javascript:alert(1)) ![t](https://attacker.example/p.png?leak) <script>alert(1)</script> <img src=x onerror=alert(1)>';
  const { documents } = await ea.ingestEvidence([{ name: 'evil[x](https://attacker.example).txt', text: hostile }]);
  const report = {
    title: 'Title\n# injected heading <b>x</b>', status: 'draft', approval: null, documents: documents.map((d) => ({ id: d.id, name: d.name, sha256: d.sha256 })),
    sections: [{ title: 'Facts\n## injected', items: [{ id: 'i1', text: hostile, cites: [{ doc: 'E1', start: 0, end: 5 }], approved: true }] }],
  };
  const md = ea.renderReportMarkdown(report, documents, { mask: false });
  assert.doesNotMatch(md, /(?<!\\)[<>]/, 'raw HTML tags must not survive (every angle bracket is backslash-escaped)');
  assert.doesNotMatch(md, /(?<!\\)\]\(/, 'no live Markdown link or image syntax may survive');
  assert.doesNotMatch(md, /(?<!\\)\[[^\]]*(?<!\\)\]\s*[(\[]/, 'no reference-style or inline link may survive');
  assert.doesNotMatch(md, /^#{1,6} (?:injected|Facts\b.*\n.*injected)/m);
  assert.equal(md.split('\n').filter((line) => /^## /.test(line)).length, 2, 'only the real section heading and Sources are headings');
  const html = ea.renderReportHtml(report, documents, { mask: false });
  assert.doesNotMatch(html, /<script>alert|<img src=x/i);
});

test('evidence pipeline survives random hostile text within its time box', async () => {
  const rand = prng(0xbadf00d);
  const alphabet = ['a', '1', ',', '.', '!', '?', ' ', '\n', '@', ':', '/', 'Rs', '₹', 'http://', '[', ']', '(', ')', '<', '"', '\u0000', '‮'];
  const started = Date.now();
  let runs = 0;
  while (Date.now() - started < 4000 && runs < 400) {
    let s = '';
    const n = 20 + Math.floor(rand() * 4000);
    for (let i = 0; i < n; i += 1) s += alphabet[Math.floor(rand() * alphabet.length)];
    const one = await timedAsync(async () => {
      const { documents } = await ea.ingestEvidence([{ name: 'fuzz.txt', text: s }]);
      if (documents.length) { const index = ea.buildIndex(documents); ea.answerQuestion(index, 'how much money was paid'); ea.summarize(index); ea.understandDocument(documents[0]); }
    });
    assert.ok(one.ms < 1500, `input ${runs} took ${one.ms} ms`);
    runs += 1;
  }
  assert.ok(runs > 20);
});

// ---------------------------------------------------------------- survey guard fuzz

test('survey guard never throws and never accepts a private address on random hostile hosts', async () => {
  const { isPublicIpAddress } = await import('../src/lib/public-ip.mjs');
  const { isIP } = await import('node:net');
  const rand = prng(0x1234abcd);
  const pieces = ['127', '0', '10', '169', '254', '192', '168', '255', '0x7f', '0177', '1', '2130706433', '::', ':', 'ffff', 'fe80', 'fd00', '[', ']', '.', '..', '%', '@', '#', '?', '/', '\\', 'localhost', 'internal', 'local', 'example.com', ' ', '\t', '。', '．', 'a', '9', '-', '_', ':80', ':8080'];
  let accepted = 0;
  for (let n = 0; n < 4000; n += 1) {
    let host = '';
    for (let k = 0; k < 1 + Math.floor(rand() * 8); k += 1) host += pieces[Math.floor(rand() * pieces.length)];
    for (const url of ['http://' + host + '/', 'https://' + host + ':443/x', 'http://[' + host + ']/']) {
      const result = checkSurveyUrl(url);
      if (!result.ok) continue;
      accepted += 1;
      if (isIP(result.host)) assert.equal(isPublicIpAddress(result.host), true, url);
      assert.doesNotMatch(result.host, /^(?:localhost|.*\.(?:localhost|local|internal))$/, url);
    }
  }
  assert.ok(accepted >= 0);
  // isPublicIpAddress on random textual IPv6 forms never throws.
  for (let n = 0; n < 3000; n += 1) {
    const groups = Array.from({ length: 1 + Math.floor(rand() * 8) }, () => Math.floor(rand() * 65536).toString(16));
    const text = groups.join(':') + (rand() < 0.5 ? '::' : '') + (rand() < 0.3 ? ':1.2.3.4' : '');
    if (isIP(text)) assert.equal(typeof isPublicIpAddress(text), 'boolean');
  }
});
