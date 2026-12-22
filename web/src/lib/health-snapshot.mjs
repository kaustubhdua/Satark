import { isAcceptableRedisRestUrl } from './redis-rest-url.mjs';
/**
 * Reports configuration only. It is not a dependency or security readiness
 * probe: model/database connectivity and actual limiter behavior are not tested.
 */
const hasValue = value => typeof value === 'string' && value.trim().length > 0;

function isFirstlightBackendUrl(value, allowLocalHttp = true) {
  if (!hasValue(value)) return false;
  try {
    const url = new URL(value.trim());
    const localHosts = new Set(['localhost', '127.0.0.1', '::1', 'firstlight-api']);
    const allowedProtocol = url.protocol === 'https:' || (allowLocalHttp && url.protocol === 'http:' && localHosts.has(url.hostname));
    return allowedProtocol && Boolean(url.hostname) && !url.username && !url.password && !url.search && !url.hash;
  } catch {
    return false;
  }
}

/**
 * True when this deployment has the hosted SATARK API (accounts, shared cases). The same rule as the health check's
 * persistentStorage.configured, so server-rendered pages and the browser's own check agree.
 * @param {Record<string, string | undefined>} [env={}]
 */
export function hostedApiConfigured(env = {}) {
  return isFirstlightBackendUrl(env.SATARK_API_INTERNAL_URL, env.VERCEL !== '1');
}

/** @param {Record<string, string | undefined>} [env={}] */
export function buildHealthSnapshot(env = {}) {
  const localModelConfigured = hasValue(env.SATARK_OLLAMA_BASE_URL) && hasValue(env.SATARK_OLLAMA_MODEL);
  // The FIRSTLIGHT investigation and native-sensor routes are proxied to the
  // self-hosted API through SATARK_API_INTERNAL_URL with the user's session, so
  // that URL is the only setting the web tier needs for them. The API's own
  // service token and sensor encryption keys stay on the API.
  const persistentStorageConfigured = hostedApiConfigured(env);
  const redisUrlPresent = hasValue(env.UPSTASH_REDIS_REST_URL);
  const redisTokenPresent = hasValue(env.UPSTASH_REDIS_REST_TOKEN);
  const redisUrlValid = isAcceptableRedisRestUrl(env.UPSTASH_REDIS_REST_URL);
  const sharedLimiterConfigured = redisUrlValid && redisTokenPresent;
  const limiterMisconfigured = redisUrlPresent !== redisTokenPresent || (redisUrlPresent && !redisUrlValid);
  const sharedLimiterRequired = env.VERCEL === '1' && !sharedLimiterConfigured && !limiterMisconfigured;

  return {
    status: 'configuration-only',
    checks: {
      analysis: { mode: 'deterministic-local', configured: true },
      localModel: { configured: localModelConfigured },
      firstlight: {
        investigationProxyConfigured: persistentStorageConfigured,
        nativeSensorProxyConfigured: persistentStorageConfigured,
      },
      rateLimit: {
        mode: sharedLimiterConfigured ? 'shared-upstash' : limiterMisconfigured ? 'misconfigured' : sharedLimiterRequired ? 'local-fallback' : 'in-process',
        configured: sharedLimiterConfigured || !limiterMisconfigured,
        sharedAcrossInstances: sharedLimiterConfigured,
        connectivityVerified: false,
      },
      persistentStorage: {
        configured: persistentStorageConfigured,
        provider: 'self-hosted',
        clientConfigured: false,
        serverClientMatch: false,
      },
    },
    note: 'Configuration snapshot only. This endpoint does not probe model, database, Redis, or FIRSTLIGHT API connectivity, prove tenant isolation, or validate rate-limit behavior. It reports whether the self-hosted database URL is configured without exposing connection details. Analysis works without any external service; without a shared limiter it is limited per server instance, which is weaker than a shared limit. Deterministic analysis requires no third-party AI API key.',
  };
}
