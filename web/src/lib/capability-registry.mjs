import { isAcceptableRedisRestUrl } from './redis-rest-url.mjs';
/**
 * Configuration-aware capability registry.
 * Configured dependencies are not healthy until a real runtime probe proves it.
 * Never include secret values in this response.
 */
const hasValue = value => typeof value === 'string' && value.trim().length > 0;
function isSelfHostedApiUrl(value, allowLocalHttp = true) {
  if (!hasValue(value)) return false;
  try {
    const url = new URL(value.trim());
    const localHosts = new Set(['localhost', '127.0.0.1', '::1', 'firstlight-api']);
    const allowed = url.protocol === 'https:' || (allowLocalHttp && url.protocol === 'http:' && localHosts.has(url.hostname));
    return allowed && !url.username && !url.password && !url.search && !url.hash;
  } catch { return false; }
}

/**
 * `fallback` describes what a user gets when the dependency is not configured:
 * 'local' = a working in-browser/per-instance substitute is active; 'optional' = a feature that
 * simply needs a connected backend. Neither is an error, so the UI does not render them as failures.
 */
function capability(id, name, configured, details, configuredStatus = 'configured', fallback = undefined) {
  const item = { id, name, status: configured ? configuredStatus : 'disabled', configured: Boolean(configured), healthVerified: false, details };
  if (!configured && fallback) item.fallback = fallback;
  return item;
}

/** @param {Record<string, string | undefined>} [env={}] */
export function buildCapabilityRegistry(env = {}) {
  const storageConfigured = isSelfHostedApiUrl(env.SATARK_API_INTERNAL_URL, env.VERCEL !== '1');
  const firstlightConfigured = storageConfigured;
  const nativeSensorConfigured = firstlightConfigured && (hasValue(env.FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS) || hasValue(env.FIRSTLIGHT_SENSOR_ENCRYPTION_KEY));
  const nativeResponseConfigured = env.SATARK_ENABLE_LIVE_RESPONSE === 'true' &&
    nativeSensorConfigured && hasValue(env.FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS);
  const redisConfigured = isAcceptableRedisRestUrl(env.UPSTASH_REDIS_REST_URL) && hasValue(env.UPSTASH_REDIS_REST_TOKEN);
  const modelConfigured = hasValue(env.SATARK_OLLAMA_BASE_URL) && hasValue(env.SATARK_OLLAMA_MODEL);
  const capabilities = [
    capability('analysis.deterministic', 'Deterministic analysis', true, 'Analysis code is present; this endpoint does not execute analysis requests.'),
    capability('storage.self_hosted', 'Self-hosted persistent storage', storageConfigured,
      storageConfigured
        ? 'Private SATARK FastAPI and database URL are configured; database connectivity, schema compatibility and tenant isolation are not probed.'
        : 'Browser-only mode is active: cases, evidence and reports are kept in this browser and never uploaded. Connect a self-hosted API for accounts and shared storage.',
      'configured', 'local'),
    capability('rate_limit.shared', 'Shared rate limiting', redisConfigured,
      redisConfigured ? 'Upstash settings are present; connectivity and enforcement are not probed.'
        : env.VERCEL === '1' ? 'Not configured; analysis stays available with a best-effort per-instance limit.'
          : 'Not configured; process-local limiting is not shared across instances.',
      'configured', 'local'),
    capability('ai.local_model', 'Local model inference', modelConfigured,
      modelConfigured ? 'Endpoint and model are configured; reachability and invocation are unverified.'
        : 'No local model endpoint/model pair is configured; do not substitute canned AI output.'),
    capability('firstlight.investigation', 'FIRSTLIGHT investigation API', firstlightConfigured,
      firstlightConfigured ? 'SATARK-owned investigation API is configured; reachability and execution are unverified.'
        : 'Runs in this browser with the same deterministic engine ("Run full investigation"). A connected API adds durable server-side jobs.',
      'configured', 'local'),
    capability('telemetry.native', 'FIRSTLIGHT native Linux telemetry', nativeSensorConfigured,
      nativeSensorConfigured ? 'Sensor key encryption is configured; endpoint enrollment, upload freshness, Linux coverage and hosted persistence remain unverified.'
        : 'Optional: configure the self-hosted API and FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS (or the legacy singular key), then enroll a Linux endpoint.', 'configured', 'optional'),
    capability('detection.rules', 'Deterministic detection rules', true,
      'Rule code exists; live coverage, regression corpus and alert delivery are unverified.', 'unverified'),
    capability('response.live', 'Native Linux response', nativeResponseConfigured,
      nativeResponseConfigured ? 'Feature flag, sensor encryption and protected-network exclusions are configured; nftables behavior and endpoint-side acceptance are still unverified.'
        : 'Disabled by default. Requires explicit enablement, sensor encryption and protected management-network exclusions.'),
    capability('notifications.delivery', 'Alert notification delivery', false,
      'No verified notification-provider delivery acknowledgement is represented.'),
  ];
  return {
    schemaVersion: 1,
    status: capabilities.some(item => item.status === 'degraded') ? 'degraded' : 'configuration-only',
    generatedAt: new Date().toISOString(),
    healthProbesRun: false,
    productionReady: false,
    capabilities,
    note: 'Configuration is not health. This endpoint performs no network probes, tenant-isolation tests, provider actions or production-readiness checks. "disabled" means not configured or intentionally disabled; "unverified" means implementation exists but end-to-end operation has not been proven.',
  };
}
