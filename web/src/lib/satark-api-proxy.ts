const MAX_REQUEST_BYTES = 8 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
// Statuses whose responses must not carry a body (the Response constructor throws).
const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304]);

// Endpoint sensors authenticate every request with an HMAC signature, a nonce and a timestamp, not with a browser
// session. These three routes (matched on the normalised path) skip the browser same-origin rule, forward the
// signature headers both ways, and never carry cookies or Authorization in either direction.
const SENSOR_ROUTES = [
  /^\/api\/firstlight\/native-sensors\/events$/,
  /^\/api\/firstlight\/native-sensors\/commands\/next$/,
  /^\/api\/firstlight\/native-sensors\/commands\/[A-Za-z0-9-]{1,64}\/result$/,
];
const SENSOR_REQUEST_HEADERS = ['x-firstlight-agent', 'x-firstlight-timestamp', 'x-firstlight-nonce', 'x-firstlight-signature'];
const SENSOR_RESPONSE_HEADERS = ['x-firstlight-response-timestamp', 'x-firstlight-response-nonce', 'x-firstlight-response-signature'];

export function isSensorRoute(pathname: string): boolean {
  return SENSOR_ROUTES.some(route => route.test(pathname));
}

function jsonError(error: string, status: number): Response {
  return Response.json({ error }, { status, headers: { 'Cache-Control': 'no-store' } });
}

function expectedPublicOrigin(incoming: URL): URL | null {
  const raw = process.env.SATARK_PUBLIC_ORIGIN?.trim();
  if (!raw) return new URL(incoming.origin);
  try {
    const url = new URL(raw);
    if (url.username || url.password || url.pathname !== '/' || url.search || url.hash ||
        (url.protocol !== 'https:' && url.protocol !== 'http:')) return null;
    return url;
  } catch { return null; }
}

function upstreamBase(): URL | null {
  const raw = process.env.SATARK_API_INTERNAL_URL;
  if (!raw) return null;
  try {
    const url = new URL(raw);
    const local = new Set(['localhost', '127.0.0.1', '::1', 'firstlight-api']);
    if (url.username || url.password || url.search || url.hash ||
        (url.protocol !== 'https:' && !(url.protocol === 'http:' && local.has(url.hostname)))) return null;
    return url;
  } catch { return null; }
}

/** Parses a Content-Length header. Returns null when absent, NaN when malformed. */
function declaredLength(headers: Headers): number | null {
  const raw = headers.get('content-length');
  if (raw === null) return null;
  return /^\d{1,15}$/.test(raw.trim()) ? Number(raw.trim()) : Number.NaN;
}

/**
 * Reads a body stream, stopping as soon as it exceeds maxBytes. Used when no
 * trustworthy Content-Length is present (chunked transfer), so an unbounded
 * stream can never be buffered whole into memory.
 */
async function readStreamBounded(stream: ReadableStream<Uint8Array> | null, maxBytes: number): Promise<ArrayBuffer | 'too_large'> {
  if (!stream) return new ArrayBuffer(0);
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => undefined);
        return 'too_large';
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { out.set(chunk, offset); offset += chunk.byteLength; }
  return out.buffer;
}

/** Same-origin, bounded proxy to the private SATARK FastAPI service. */
export async function proxySatarkApi(request: Request): Promise<Response> {
  const base = upstreamBase();
  if (!base) return jsonError('The self-hosted SATARK API is not configured.', 503);
  const incoming = new URL(request.url);
  const expectedOrigin = expectedPublicOrigin(incoming);
  if (!expectedOrigin) return jsonError('The public SATARK origin is invalid.', 503);
  const unsafe = !['GET', 'HEAD', 'OPTIONS'].includes(request.method.toUpperCase());
  const origin = request.headers.get('origin');
  let sameOrigin = false;
  try { sameOrigin = Boolean(origin && new URL(origin).origin === expectedOrigin.origin); } catch { sameOrigin = false; }
  const sensor = isSensorRoute(incoming.pathname);
  if (unsafe && !sameOrigin && !sensor) {
    return jsonError('Cross-origin API requests are not allowed.', 403);
  }

  let body: ArrayBuffer | undefined;
  if (unsafe) {
    const declared = declaredLength(request.headers);
    if (Number.isNaN(declared)) return jsonError('The request Content-Length is invalid.', 400);
    if (declared !== null && declared > MAX_REQUEST_BYTES) return jsonError('Request body is too large.', 413);
    try {
      if (declared !== null) {
        // The HTTP server enforces a declared Content-Length, so this read is bounded.
        body = await request.arrayBuffer();
      } else {
        const streamed = await readStreamBounded(request.body, MAX_REQUEST_BYTES);
        if (streamed === 'too_large') return jsonError('Request body is too large.', 413);
        body = streamed;
      }
    } catch { return jsonError('The request body could not be read.', 400); }
    if (body.byteLength > MAX_REQUEST_BYTES) return jsonError('Request body is too large.', 413);
  }

  // Never let a request-target beginning with // reinterpret the upstream URL
  // as an authority. Keep the configured upstream origin immutable.
  if (!incoming.pathname.startsWith('/api/') || incoming.pathname.startsWith('//')) {
    return jsonError('Invalid API route.', 400);
  }
  const target = new URL(base.toString());
  target.pathname = incoming.pathname;
  target.search = incoming.search;
  if (target.origin !== base.origin) {
    return jsonError('Invalid API destination.', 400);
  }
  const headers = new Headers();
  for (const name of sensor ? ['accept', 'content-type', ...SENSOR_REQUEST_HEADERS] : ['accept', 'content-type', 'cookie', 'authorization']) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  // Match the forwarded browser scheme while targeting the private upstream host.
  // FastAPI validates Origin against Host and X-Forwarded-Proto at this boundary.
  if (unsafe && !sensor) headers.set('origin', `${expectedOrigin.protocol}//${target.host}`);
  headers.set('x-forwarded-proto', expectedOrigin.protocol.slice(0, -1));
  try {
    const upstream = await fetch(target, {
      method: request.method,
      headers,
      body,
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(15000),
    });
    const declared = declaredLength(upstream.headers);
    if (declared !== null && declared > MAX_RESPONSE_BYTES) return jsonError('The SATARK API response exceeded its limit.', 502);
    let bytes: ArrayBuffer;
    if (declared !== null && !Number.isNaN(declared)) {
      // fetch rejects a body that disagrees with its declared length.
      bytes = await upstream.arrayBuffer();
    } else {
      const streamed = await readStreamBounded(upstream.body, MAX_RESPONSE_BYTES);
      if (streamed === 'too_large') return jsonError('The SATARK API response exceeded its limit.', 502);
      bytes = streamed;
    }
    if (bytes.byteLength > MAX_RESPONSE_BYTES) return jsonError('The SATARK API response exceeded its limit.', 502);
    const responseHeaders = new Headers();
    for (const name of ['content-type', 'content-disposition', 'cache-control', 'x-content-type-options', 'content-security-policy',
      ...(sensor ? SENSOR_RESPONSE_HEADERS : [])]) {
      const value = upstream.headers.get(name);
      if (value) responseHeaders.set(name, value);
    }
    responseHeaders.set('Cache-Control', 'no-store');
    const setCookies = !sensor && typeof upstream.headers.getSetCookie === 'function' ? upstream.headers.getSetCookie() : [];
    for (const cookie of setCookies) responseHeaders.append('Set-Cookie', cookie);
    const nullBody = NULL_BODY_STATUSES.has(upstream.status) || request.method.toUpperCase() === 'HEAD';
    return new Response(nullBody ? null : bytes, { status: upstream.status, headers: responseHeaders });
  } catch {
    return jsonError('The self-hosted SATARK API is unavailable.', 503);
  }
}
