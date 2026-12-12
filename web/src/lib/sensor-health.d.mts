export type SensorHealthState = 'healthy' | 'stale' | 'silent' | 'never' | 'revoked' | 'unknown';
export function sensorHealth(sensor: { status?: string; last_seen_at?: string | null } | null | undefined, now?: number): { state: SensorHealthState; label: string; detail: string };
export const HEALTHY_WINDOW_MS: number;
export const STALE_WINDOW_MS: number;
