// Adversarial checks for the same-origin API proxy: path escapes, look-alike origins and header smuggling.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

const { proxySatarkApi } = await import('../src/lib/satark-api-proxy.ts');

const seen = [];
const upstream = createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    seen.push({ method: req.method, url: req.url, headers: req.headers });
    res.writeHead(200, { 'content-type': 'application/json', 'x-internal-secret': 'leak', server: 'internal' });
    res.end('{"ok":true}');
  });
});
await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
process.env.SATARK_API_INTERNAL_URL = `http://127.0.0.1:${upstream.address().port}`;
delete process.env.SATARK_PUBLIC_ORIGIN;
test.after(() => upstream.close());

const ORIGIN = 'https://satark.example';

test('path tricks never reach an upstream route outside /api/', async () => {
  const before = seen.length;
  for (const path of ['/api/%2e%2e/admin', '/api/../admin', '/api/%2E%2E/%2E%2E/etc/passwd', '//evil.example/api/x', '/api/..%2f..%2fadmin', '/API/x', '/apix', '/%61pi/x']) {
    let response;
    try { response = await proxySatarkApi(new Request(ORIGIN + path)); } catch { continue; }
    if (response.status === 200) {
      const hit = seen[seen.length - 1];
      assert.ok(hit.url.startsWith('/api/'), `${path} reached ${hit.url}`);
      assert.doesNotMatch(hit.url, /\/\.\.(?:\/|$)|\/\/evil/i, path);
    }
  }
  assert.ok(seen.slice(before).every((hit) => hit.url.startsWith('/api/')));
});

test('look-alike and opaque origins are refused for state-changing requests', async () => {
  for (const origin of ['null', 'https://satark.example.evil.com', 'https://satark.example@evil.com', 'http://satark.example', 'https://SATARK.example:444', '', 'javascript:alert(1)']) {
    const headers = origin ? { origin, 'content-type': 'application/json' } : { 'content-type': 'application/json' };
    const response = await proxySatarkApi(new Request(ORIGIN + '/api/cases', { method: 'POST', headers, body: '{}' }));
    assert.equal(response.status, 403, JSON.stringify(origin));
  }
});

test('only an allowlist of headers is forwarded upstream and upstream-only headers are not relayed back', async () => {
  seen.length = 0;
  const response = await proxySatarkApi(new Request(ORIGIN + '/api/health', {
    headers: { accept: 'application/json', 'x-forwarded-for': '6.6.6.6', 'x-real-ip': '6.6.6.6', 'x-forwarded-host': 'evil.example', forwarded: 'for=6.6.6.6', 'x-original-url': '/admin', 'x-http-method-override': 'DELETE', 'proxy-authorization': 'Basic eA==', 'x-satark-internal': '1' },
  }));
  assert.equal(response.status, 200);
  const hit = seen[0];
  for (const name of ['x-forwarded-for', 'x-real-ip', 'x-forwarded-host', 'forwarded', 'x-original-url', 'x-http-method-override', 'proxy-authorization', 'x-satark-internal']) {
    assert.equal(hit.headers[name], undefined, `${name} must not be forwarded`);
  }
  assert.equal(response.headers.get('x-internal-secret'), null);
  assert.equal(response.headers.get('server'), null);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});
