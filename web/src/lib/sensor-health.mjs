// Derives an operator-facing health state from fields the server already reports for a native sensor.
// "Seen" means the sensor authenticated and uploaded within the window; it does not prove the host is uncompromised.
export const HEALTHY_WINDOW_MS = 10 * 60 * 1000;
export const STALE_WINDOW_MS = 60 * 60 * 1000;

export function sensorHealth(sensor, now = Date.now()) {
  if (!sensor || typeof sensor !== 'object') return { state: 'unknown', label: 'Unknown', detail: 'No sensor record.' };
  if (sensor.status === 'revoked') return { state: 'revoked', label: 'Revoked', detail: 'This sensor can no longer upload or receive commands.' };
  if (sensor.status !== 'active') return { state: 'unknown', label: 'Unknown', detail: 'Unrecognised sensor status.' };
  const seen = sensor.last_seen_at ? Date.parse(sensor.last_seen_at) : NaN;
  if (!Number.isFinite(seen)) return { state: 'never', label: 'Never connected', detail: 'Enrolled but no telemetry has arrived yet. Install the one-time key on the endpoint.' };
  const age = now - seen;
  if (age < -60_000) return { state: 'unknown', label: 'Clock skew', detail: 'The last-seen time is in the future; check the server clock.' };
  if (age <= HEALTHY_WINDOW_MS) return { state: 'healthy', label: 'Reporting', detail: 'Telemetry received in the last 10 minutes.' };
  if (age <= STALE_WINDOW_MS) return { state: 'stale', label: 'Quiet', detail: 'No telemetry for over 10 minutes. The agent may be stopped or the host offline.' };
  return { state: 'silent', label: 'Silent', detail: 'No telemetry for over an hour. Check the agent service and network path, or revoke the sensor.' };
}
