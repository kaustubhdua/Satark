import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { checkSurveyUrl, checkRedirectTarget, vetResolvedAddresses, displayUrl } from '../src/lib/link-survey-guard.mjs';
import { surveyFetch, nodeTransport } from '../src/lib/link-survey-fetch.mjs';
import { analyzePageHtml, buildSurveyReport, combineVerdict } from '../src/lib/link-survey-analysis.mjs';
import { isPublicIpAddress } from '../src/lib/public-ip.mjs';
import { createRateLimiter } from '../src/lib/rate-limit.mjs';

// ---------- SSRF guard (no network) ----------

test('public-ip refuses metadata, CGNAT, mapped and special IPv6 addresses', () => {
  for (const ip of ['169.254.169.254', '100.100.100.200', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:a9fe:a9fe', '::127.0.0.1',
    '64:ff9b::a9fe:a9fe', 'fd00:ec2::254', 'fe80::1', 'ff02::1', '::', '::1', '0.0.0.0', '192.175.48.1', '192.31.196.1', '192.52.193.1']) {
    assert.equal(isPublicIpAddress(ip), false, ip);
  }
  assert.equal(isPublicIpAddress('93.184.216.34'), true);
  assert.equal(isPublicIpAddress('2606:4700::1111'), true);
});

test('survey URLs: only public http(s) on 80/443 without credentials', () => {
  const refused = {
    'ftp://files.example.com/': 'scheme',
    'javascript:alert(1)': 'scheme',
    'https://user:pw@bank.example.com/': 'credentials',
    'https://bank.example.com:8443/': 'port',
    'http://bank.example.com:22/': 'port',
    'http://127.0.0.1/': 'private_address',
    'http://0x7f000001/': 'private_address',
    'http://2130706433/': 'private_address',
    'http://127.1/': 'private_address',
    'http://10.0.0.8/admin': 'private_address',
    'http://169.254.169.254/latest/meta-data/': 'private_address',
    'http://[::1]/': 'private_address',
    'http://[::ffff:127.0.0.1]/': 'private_address',
    'http://[fd00::1]/': 'private_address',
    'http://localhost/': 'private_name',
    'http://intranet/': 'private_name',
    'http://router.local/': 'private_name',
    'http://metadata.google.internal/': 'private_name',
    'http://shop.example-login.test/': 'private_name',
  };
  for (const [url, code] of Object.entries(refused)) {
    const result = checkSurveyUrl(url);
    assert.equal(result.ok, false, url);
    assert.equal(result.code, code, url);
  }
  assert.equal(checkSurveyUrl('https://satark.example.com/x', { ownHosts: ['satark.example.com'] }).code, 'self');
  const ok = checkSurveyUrl('https://Bank-Verify.example.com:443/login?x=1#frag');
  assert.equal(ok.ok, true);
  assert.equal(ok.url.hash, '');
  assert.equal(checkSurveyUrl('http://93.184.216.34/').ok, true);
  assert.equal(displayUrl('https://a.example.com/p?token=secret#x'), 'https://a.example.com/p');
});

test('resolved addresses: any private answer refuses the whole name', () => {
  assert.equal(vetResolvedAddresses([]).ok, false);
  assert.equal(vetResolvedAddresses([{ address: '10.1.2.3', family: 4 }]).ok, false);
  assert.equal(vetResolvedAddresses([{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }]).ok, false);
  assert.equal(vetResolvedAddresses([{ address: '::ffff:192.168.0.1', family: 6 }]).ok, false);
  assert.deepEqual(vetResolvedAddresses([{ address: '93.184.216.34', family: 4 }]), { ok: true, address: '93.184.216.34', family: 4 });
});

test('redirect targets are re-validated', () => {
  const base = new URL('https://short.example.com/a');
  assert.equal(checkRedirectTarget(base, 'http://127.0.0.1:80/').code, 'private_address');
  assert.equal(checkRedirectTarget(base, 'https://evil.example.net:8080/').code, 'port');
  assert.equal(checkRedirectTarget(base, 'file:///etc/passwd').code, 'scheme');
  assert.equal(checkRedirectTarget(base, '//[::1]/').code, 'private_address');
  assert.equal(checkRedirectTarget(base, '/next').url.href, 'https://short.example.com/next');
});

// ---------- fetcher with fake resolver/transport ----------

function fakeNet(routes, dns) {
  const calls = [];
  return {
    calls,
    resolve: async host => { if (!(host in dns)) throw new Error('NXDOMAIN'); return dns[host].map(address => ({ address, family: address.includes(':') ? 6 : 4 })); },
    transport: async ({ url, address }) => {
      calls.push({ href: url.href, address });
      const route = routes[url.href];
      if (!route) return { status: 404, headers: { 'content-type': 'text/html' }, body: new TextEncoder().encode('<title>nf</title>'), truncated: false, tls: null };
      return { truncated: false, tls: null, body: new TextEncoder().encode(route.body || ''), headers: route.headers || {}, status: route.status || 200 };
    },
  };
}

test('surveyFetch refuses a name that resolves privately without connecting', async () => {
  const net = fakeNet({}, { 'rebind.example.com': ['192.168.1.1'] });
  const result = await surveyFetch('https://rebind.example.com/', net);
  assert.equal(result.ok, false);
  assert.equal(result.refused, true);
  assert.equal(result.code, 'private_address');
  assert.equal(net.calls.length, 0);
});

test('surveyFetch connects to the vetted address and follows redirects with per-hop checks', async () => {
  const net = fakeNet({
    'https://short.example.com/x': { status: 302, headers: { location: 'https://landing.example.net/login?id=1' } },
    'https://landing.example.net/login?id=1': { status: 200, headers: { 'content-type': 'text/html' }, body: '<title>Hi</title>' },
  }, { 'short.example.com': ['93.184.216.34'], 'landing.example.net': ['2606:4700::1111'] });
  const result = await surveyFetch('https://short.example.com/x', net);
  assert.equal(result.ok, true);
  assert.deepEqual(net.calls.map(call => call.address), ['93.184.216.34', '2606:4700::1111']);
  assert.equal(result.chain.length, 2);
  assert.equal(result.chain[1].url, 'https://landing.example.net/login');
  assert.equal(result.stoppedReason, null);
});

test('surveyFetch stops at redirects into private space, odd ports and non-web schemes', async () => {
  for (const location of ['http://127.0.0.1/', 'http://169.254.169.254/latest/', 'https://landing.example.net:8443/', 'http://[::ffff:10.0.0.1]/', 'file:///etc/passwd']) {
    const net = fakeNet({ 'https://short.example.com/x': { status: 301, headers: { location } } }, { 'short.example.com': ['93.184.216.34'] });
    const result = await surveyFetch('https://short.example.com/x', net);
    assert.equal(result.ok, true, location);
    assert.equal(result.stoppedReason, 'redirect_refused', location);
    assert.equal(net.calls.length, 1, location);
  }
  // A redirect to a public-looking name that resolves privately (DNS rebinding through a hop).
  const net = fakeNet({ 'https://short.example.com/x': { status: 302, headers: { location: 'https://inside.example.org/' } } },
    { 'short.example.com': ['93.184.216.34'], 'inside.example.org': ['10.0.0.7'] });
  const result = await surveyFetch('https://short.example.com/x', net);
  assert.equal(result.ok, false);
  assert.equal(result.code, 'redirect_private');
  assert.equal(net.calls.length, 1);
});

test('surveyFetch caps redirect hops and enforces its deadline', async () => {
  const routes = {};
  for (let i = 0; i < 12; i += 1) routes[`https://loop.example.com/${i}`] = { status: 302, headers: { location: `/${i + 1}` } };
  const net = fakeNet(routes, { 'loop.example.com': ['93.184.216.34'] });
  const looped = await surveyFetch('https://loop.example.com/0', { ...net, maxHops: 8 });
  assert.equal(looped.stoppedReason, 'too_many_redirects');
  assert.equal(net.calls.length, 9);

  const slow = await surveyFetch('https://slow.example.com/', {
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: () => new Promise(() => {}),
    deadlineMs: 50,
  });
  assert.equal(slow.ok, false);
  assert.equal(slow.code, 'timeout');
});

test('node transport refuses a socket whose peer is not a public address (loopback only, no outside network)', async () => {
  const server = http.createServer((_req, res) => res.end('should not be read'));
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const url = new URL(`http://pinned.example.com:${port}/`);
    await assert.rejects(nodeTransport({ url, address: '127.0.0.1', family: 4, deadline: Date.now() + 2000, maxBytes: 1024 }),
      error => error.code === 'private_address');
  } finally {
    server.close();
  }
});

test('survey limiter has its own namespace and budget', async () => {
  const survey = createRateLimiter({ env: {}, namespace: 'link-survey', maxRequests: 2 });
  const analysis = createRateLimiter({ env: {} });
  const request = new Request('https://satark.test/api/link-survey', { headers: { 'x-real-ip': '198.51.100.77' } });
  assert.equal((await survey(request)).limited, false);
  assert.equal((await survey(request)).limited, false);
  assert.equal((await survey(request)).limited, true);
  assert.equal((await analysis(request)).limited, false);
  assert.throws(() => createRateLimiter({ namespace: 'Bad Name' }));
});

// ---------- static page analysis (fixtures) ----------

const PHISH = `<!doctype html><html><head><title>SBI - Online Banking Login</title>
<link rel="icon" href="https://www.onlinesbi.sbi/favicon.ico">
<script>document.oncontextmenu=function(){return false};document.onkeydown=function(e){if(e.keyCode == 123)return false}</script>
</head><body><img src="logo.png" alt="State Bank of India">
<h1>Your account has been blocked. Update your KYC within 24 hours.</h1>
<form action="https://collect.drop-box-files.test/next.php" method="post">
<input name="userid" placeholder="Username"><input type="password" name="pass">
<input name="otp" placeholder="Enter OTP"></form>
<script>var u='https://api.telegram.org/bot123:abc/sendMessage';</script>
</body></html>`;

test('copied bank login posting elsewhere is likely phishing', () => {
  const result = analyzePageHtml(PHISH, 'https://sbi-kyc.example-login.test/index.html');
  const codes = result.findings.map(f => f.code);
  for (const code of ['SENSITIVE_FIELDS', 'CRED_FORM_CROSS_DOMAIN', 'BRAND_ASSETS_HOTLINKED', 'BRAND_CLAIM_WITH_CREDENTIALS', 'PHISHING_KIT_MARKERS', 'ANTI_INSPECTION', 'URGENCY_WORDING']) {
    assert.ok(codes.includes(code), code + ' in ' + codes.join(','));
  }
  assert.equal(result.title, 'SBI - Online Banking Login');
  assert.equal(combineVerdict(result.findings).verdict, 'likely_phishing');
  assert.ok(result.facts.formTargets.includes('drop-box-files.test'));
});

test('plain article page has no warning signs', () => {
  const html = `<html><head><title>Monsoon recipes</title><script src="/app.js"></script></head>
  <body><h1>Five monsoon recipes</h1><p>Hot pakoras and chai.</p><a href="/about">About</a>
  <form action="/search"><input name="q" type="search"></form>
  <noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-X" height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript></body></html>`;
  const result = analyzePageHtml(html, 'https://recipes.example.com/');
  assert.deepEqual(result.findings, []);
  assert.equal(combineVerdict(result.findings).verdict, 'no_warning_signs');
});

test('the brand on its own domain is not flagged for claiming itself', () => {
  const html = `<title>PayPal: Log in</title><form action="/signin" method="post"><input type="password" name="p"></form>
  <a href="https://www.paypal.com/a">a</a>`;
  const codes = analyzePageHtml(html, 'https://www.paypal.com/signin').findings.map(f => f.code);
  assert.ok(!codes.includes('BRAND_CLAIM_WITH_CREDENTIALS'));
  assert.ok(!codes.includes('CRED_FORM_CROSS_DOMAIN'));
});

test('hidden frames, data: documents, obfuscation and client redirects are recorded', () => {
  const html = `<title>Loading</title><meta http-equiv="refresh" content="0; url=https://other.example-login.test/x?t=1">
  <iframe src="https://tracker.example-bad.test/" width="1" height="1"></iframe>
  <a href="data:text/html;base64,PGgxPmhpPC9oMT4=">open</a>
  <script>eval(atob('YWxlcnQoMSk='));var s=String.fromCharCode(104,105)+String.fromCharCode(1)+String.fromCharCode(2);unescape('%41');window.location.href="https://jump.example-bad.test/go";</script>`;
  const result = analyzePageHtml(html, 'https://start.example.com/');
  const codes = result.findings.map(f => f.code);
  for (const code of ['HIDDEN_IFRAME', 'DATA_URL_DOCUMENT', 'OBFUSCATED_SCRIPT', 'META_REFRESH', 'SCRIPT_REDIRECT']) assert.ok(codes.includes(code), code);
  assert.deepEqual(result.facts.clientRedirects.map(r => r.target), ['https://other.example-login.test/x', 'https://jump.example-bad.test/go']);
});

test('mailto credential forms and insecure password forms are strong signs', () => {
  const mail = analyzePageHtml('<form action="mailto:x@example.com"><input type="password" name="p"></form>', 'https://a.example.com/');
  assert.ok(mail.findings.some(f => f.code === 'CRED_FORM_MAILTO'));
  const plain = analyzePageHtml('<form action="/login" method="post"><input name="card_number"><input name="cvv"></form>', 'http://shop.example.com/');
  assert.ok(plain.findings.some(f => f.code === 'CRED_FORM_INSECURE'));
});

test('a cloned page whose links all go to the real brand is flagged', () => {
  const links = Array.from({ length: 8 }, (_, i) => `<a href="https://www.amazon.in/p${i}">x</a>`).join('');
  const result = analyzePageHtml('<title>Deals</title>' + links + '<a href="/x">x</a>', 'https://amaz-deals.example-shop.test/');
  assert.ok(result.findings.some(f => f.code === 'LINKS_MOSTLY_TO_BRAND'));
});

test('analyser survives hostile markup quickly', () => {
  const start = Date.now();
  analyzePageHtml('<a'.repeat(200_000) + '<script>' + 'x'.repeat(300_000) + '<form ' + '"'.repeat(100_000), 'https://x.example.com/');
  assert.ok(Date.now() - start < 3000, 'took ' + (Date.now() - start) + 'ms');
});

// ---------- full report ----------

test('report combines chain, page and address checks and never returns the body', async () => {
  const net = fakeNet({
    'https://bit.ly/abc': { status: 301, headers: { location: 'https://sbi-kyc.example-login.com/index.html' } },
    'https://sbi-kyc.example-login.com/index.html': { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' }, body: PHISH },
  }, { 'bit.ly': ['93.184.216.34'], 'sbi-kyc.example-login.com': ['93.184.216.35'] });
  const fetched = await surveyFetch('https://bit.ly/abc', net);
  const report = await buildSurveyReport('https://bit.ly/abc', fetched);
  assert.equal(report.verdict, 'likely_phishing');
  assert.equal(report.page.opened, true);
  assert.equal(report.chain.length, 2);
  assert.ok(report.findings.some(f => f.code === 'REDIRECT_CROSS_DOMAIN'));
  assert.ok(report.findings.some(f => f.title.startsWith('Final address: ')));
  assert.ok(report.notChecked.length >= 3);
  const serialized = JSON.stringify(report);
  assert.ok(!serialized.includes('api.telegram.org'), 'raw page content must not leak');
  assert.ok(!serialized.includes('<form'), 'raw page content must not leak');
});

test('downloads are scanned with the injected file scanner and flagged', async () => {
  const net = fakeNet({
    'https://files.example.com/bank-update.apk': { status: 200, headers: { 'content-type': 'application/vnd.android.package-archive' }, body: 'PK\u0003\u0004fake' },
  }, { 'files.example.com': ['93.184.216.34'] });
  const fetched = await surveyFetch('https://files.example.com/bank-update.apk', net);
  let scannedName = '';
  const report = await buildSurveyReport('https://files.example.com/bank-update.apk', fetched, {
    scanFile: async (_buffer, name) => { scannedName = name; return { detected_type: 'ZIP container', verdict: 'Suspicious', risk_level: 'high', signals: [{ severity: 'high', detail: 'APK with risky permissions.' }] }; },
  });
  assert.equal(scannedName, 'bank-update.apk');
  assert.ok(report.findings.some(f => f.code === 'DOWNLOAD' && f.severity === 'high'));
  assert.ok(report.findings.some(f => f.code === 'FILE_GUARD'));
  assert.equal(report.verdict, 'likely_phishing');
});

test('an unreachable page reports what was and was not checked, without a safety claim', async () => {
  const report = await buildSurveyReport('https://gone.example.com/', { ok: false, refused: false, code: 'dns', error: 'The site’s name could not be looked up.', chain: [] });
  assert.equal(report.opened, false);
  assert.equal(report.verdict, 'no_warning_signs');
  assert.match(report.summary, /could not open the page/);
  assert.match(report.summary, /not a safety check/);
  assert.doesNotMatch(JSON.stringify(report), /\bis safe\b/i);
});

// Phishing kits on hacked websites mostly imitate global brands, not only the Indian ones the link checker lists.
test('a DocuSign copy on a hacked site that asks for a password is flagged as a brand claim with credentials', () => {
  const html = `<title>DocuSign - Review and sign</title><body><h1>DocuSign</h1><p>You have a document to review.</p>
  <form action="post.php" method="post"><input type="email" name="email"><input type="password" name="pass"></form></body>`;
  const codes = analyzePageHtml(html, 'https://congnghesgs.com/dec/docusign17/index.php').findings.map(f => f.code);
  assert.ok(codes.includes('BRAND_CLAIM_WITH_CREDENTIALS'), codes.join(','));
});

test('Chase, DHL, Dropbox, Wells Fargo and Bank of America copies are recognised by title or logo text', () => {
  const pages = [
    ['<title>Chase Online - Sign in</title>', 'jpmorgan chase'],
    ['<title>DHL Express - Track your parcel</title>', 'dhl'],
    ['<title>Dropbox - Sign in</title>', 'dropbox'],
    ['<title>Wells Fargo Sign On</title>', 'wellsfargo'],
    ['<title>Bank of America | Online Banking</title>', 'bankofamerica'],
  ];
  for (const [head] of pages) {
    const html = `${head}<form action="/p.php" method="post"><input type="password" name="pw"></form>`;
    const codes = analyzePageHtml(html, 'https://shop.example-hacked.test/wp-content/x/index.php').findings.map(f => f.code);
    assert.ok(codes.includes('BRAND_CLAIM_WITH_CREDENTIALS'), head + ' -> ' + codes.join(','));
  }
});

test('the real sites of the new brands are not flagged for claiming themselves', () => {
  const real = [
    ['<title>Sign in - DocuSign</title>', 'https://account.docusign.com/login'],
    ['<title>Chase Online - Sign in</title>', 'https://secure.chase.com/web/auth'],
    ['<title>DHL Express - Track</title>', 'https://www.dhl.de/login'],
    ['<title>Dropbox - Sign in</title>', 'https://www.dropbox.com/login'],
    ['<title>Wells Fargo Sign On</title>', 'https://connect.secure.wellsfargo.com/auth/login'],
    ['<title>Bank of America | Online Banking</title>', 'https://secure.bankofamerica.com/login'],
    ['<title>Sign in to LinkedIn</title>', 'https://www.linkedin.com/login'],
  ];
  for (const [head, url] of real) {
    const html = `${head}<form action="/login" method="post"><input type="password" name="pw"></form>`;
    const codes = analyzePageHtml(html, url).findings.map(f => f.code);
    assert.ok(!codes.includes('BRAND_CLAIM_WITH_CREDENTIALS') && !codes.includes('BRAND_CLAIM'), url + ' -> ' + codes.join(','));
  }
});

test('everyday words that are also brand names do not make a page a brand claim', () => {
  const html = `<title>Zoom lenses and steam cleaners</title><body><p>We chase ups and downs. Zoom zoom zoom. Steam steam steam.
  Chase chase chase. Adobe adobe adobe houses in the desert.</p><form action="/login" method="post"><input type="password" name="pw"></form></body>`;
  const codes = analyzePageHtml(html, 'https://craft-blog.example.com/members').findings.map(f => f.code);
  assert.ok(!codes.includes('BRAND_CLAIM_WITH_CREDENTIALS') && !codes.includes('BRAND_CLAIM') && !codes.includes('BRAND_MENTION'), codes.join(','));
});

test('a news article about a bank, with no password field, is only a mention at most', () => {
  const html = `<title>Wells Fargo reports earnings</title><body><p>Wells Fargo said on Tuesday that Bank of America and Wells Fargo
  results rose. Wells Fargo shares rose.</p><a href="/more">More</a></body>`;
  const codes = analyzePageHtml(html, 'https://news.example.com/business/earnings').findings.map(f => f.code);
  assert.ok(!codes.includes('BRAND_CLAIM_WITH_CREDENTIALS'), codes.join(','));
});
