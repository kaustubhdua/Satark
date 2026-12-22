import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const proxy = await readFile(new URL('../src/lib/satark-api-proxy.ts', import.meta.url), 'utf8');

test('self-hosted API proxy bounds requests and responses', () => {
  assert.match(proxy, /MAX_REQUEST_BYTES = 8 \* 1024 \* 1024/);
  assert.match(proxy, /MAX_RESPONSE_BYTES = 16 \* 1024 \* 1024/);
  assert.match(proxy, /request\.arrayBuffer\(\)/);
  assert.match(proxy, /upstream\.arrayBuffer\(\)/);
  assert.match(proxy, /AbortSignal\.timeout\(15000\)/);
});

test('self-hosted API proxy rejects redirects and untrusted upstreams', () => {
  assert.match(proxy, /redirect: 'error'/);
  assert.match(proxy, /url\.username \|\| url\.password/);
  assert.match(proxy, /local\.has\(url\.hostname\)/);
  assert.match(proxy, /target\.origin !== base\.origin/);
  assert.match(proxy, /incoming\.pathname\.startsWith\('\/\/'\)/);
  assert.doesNotMatch(proxy, /new URL\(incoming\.pathname \+ incoming\.search, base\)/);
});

test('mutating browser requests require a same-origin boundary', () => {
  assert.match(proxy, /let sameOrigin = false/);
  assert.match(proxy, /new URL\(origin\)\.origin === expectedOrigin\.origin/);
  assert.match(proxy, /if \(unsafe && !sameOrigin && !sensor\)/);
  // The only exemption: the three HMAC-signed sensor routes, matched on the normalised path, with no cookies.
  assert.match(proxy, /const sensor = isSensorRoute\(incoming\.pathname\)/);
  assert.match(proxy, /sensor \? \['accept', 'content-type', \.\.\.SENSOR_REQUEST_HEADERS\]/);
  assert.doesNotMatch(proxy, /&& !bearer/);
  assert.match(proxy, /Cross-origin API requests are not allowed/);
});

test('proxy forwards the browser scheme with the private upstream host for CSRF validation', () => {
  assert.match(proxy, /headers\.set\('origin', `\$\{expectedOrigin\.protocol\}\/\/\$\{target\.host\}`\)/);
  assert.match(proxy, /headers\.set\('x-forwarded-proto', expectedOrigin\.protocol\.slice\(0, -1\)\)/);
});

test('proxy supports a configured public origin for TLS-terminating ingress', () => {
  assert.match(proxy, /SATARK_PUBLIC_ORIGIN/);
  assert.match(proxy, /url\.pathname !==/);
  assert.match(proxy, /expectedOrigin\.origin/);
  assert.match(proxy, /expectedOrigin\.protocol/);
});
