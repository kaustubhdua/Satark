'use client';

import { useEffect, useState } from 'react';
import { authenticatedFetch } from '../../lib/satark-auth';
import { sensorHealth } from '../../lib/sensor-health.mjs';

type Sensor = {
  sensor_id: string; tenant_id: string; case_id: string; name: string;
  key_fingerprint: string; status: string; last_seen_at?: string | null; created_at: string;
};

type Props = { tenantId: string; caseId: string; role: string; localOnly?: boolean };

async function readJson(response: Response) {
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof payload.detail === 'string' ? payload.detail : 'Native sensor request failed.');
  return payload;
}

export default function NativeSensorsPanel({ tenantId, caseId, role, localOnly = false }: Props) {
  const [sensors, setSensors] = useState<Sensor[]>([]);
  const [name, setName] = useState('');
  const [oneTimeKey, setOneTimeKey] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const canEnroll = role === 'owner' || role === 'analyst';

  useEffect(() => {
    if (localOnly) return;
    const timer = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(timer);
  }, [localOnly]);

  async function refresh() {
    const response = await authenticatedFetch('/api/firstlight/native-sensors/enrollments?tenant_id=' + encodeURIComponent(tenantId));
    const payload = await readJson(response);
    setSensors(Array.isArray(payload.sensors) ? payload.sensors : []);
  }

  useEffect(() => {
    if (localOnly) return;
    let active = true;
    void authenticatedFetch('/api/firstlight/native-sensors/enrollments?tenant_id=' + encodeURIComponent(tenantId))
      .then(readJson).then(payload => { if (active) setSensors(Array.isArray(payload.sensors) ? payload.sensors : []); })
      .catch(e => { if (active) setError(e instanceof Error ? e.message : 'Native sensor list is unavailable.'); });
    return () => { active = false; };
  }, [tenantId, localOnly]);

  async function run(operation: () => Promise<void>) {
    setBusy(true); setError(''); setNotice('');
    try { await operation(); }
    catch (e) { setError(e instanceof Error ? e.message : 'Native sensor operation failed.'); }
    finally { setBusy(false); }
  }

  async function enroll() {
    if (!canEnroll) throw new Error('Only workspace owners and analysts can enroll sensors.');
    if (name.trim().length < 2) throw new Error('Enter a descriptive sensor name.');
    const response = await authenticatedFetch('/api/firstlight/native-sensors/enrollments', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenant_id: tenantId, case_id: caseId, name: name.trim() }),
    });
    const payload = await readJson(response);
    setOneTimeKey(String(payload.sensor_key || ''));
    setName('');
    setNotice('Sensor enrolled. Copy the one-time key now; it cannot be retrieved again.');
    await refresh();
  }

  async function rotate(sensorId: string) {
    if (!canEnroll) throw new Error('Only workspace owners and analysts can rotate sensor keys.');
    const response = await authenticatedFetch('/api/firstlight/native-sensors/enrollments/' + encodeURIComponent(sensorId) + '/rotate', { method: 'POST' });
    const payload = await readJson(response);
    setOneTimeKey(String(payload.sensor_key || ''));
    setNotice('Sensor key rotated. The previous key is invalid immediately; install the new key on the endpoint.');
    await refresh();
  }

  async function revoke(sensorId: string) {
    if (!canEnroll) throw new Error('Only workspace owners and analysts can revoke sensors.');
    if (!window.confirm('Revoke this sensor now? It will no longer be able to upload telemetry or receive commands.')) return;
    const response = await authenticatedFetch('/api/firstlight/native-sensors/enrollments/' + encodeURIComponent(sensorId) + '/revoke', { method: 'POST' });
    await readJson(response);
    setNotice('Sensor revoked. Existing evidence is retained.');
    await refresh();
  }

  if (localOnly) {
    return <section className="private-upload" aria-labelledby="native-sensors-heading">
      <strong id="native-sensors-heading">First-party Linux sensors</strong>
      <p className="hint">Sensor enrollment needs a signed-in workspace on the SATARK server. This case is stored only in this browser, so no sensors can be enrolled for it.</p>
    </section>;
  }

  return <section className="private-upload" aria-labelledby="native-sensors-heading">
    <div className="panel-heading">
      <strong id="native-sensors-heading">First-party Linux sensors</strong>
      <button className="mini-btn" type="button" disabled={busy} onClick={()=>void run(refresh)}>Refresh</button>
    </div>
    <p className="hint">Enroll a Linux endpoint into this case. Sensors collect configured authentication logs, bounded process and network snapshots, and selected file-integrity metadata. This is not kernel-level EDR and does not support Windows or macOS yet.</p>
    {canEnroll && <>
      <label className="field-label" htmlFor="native-sensor-name">Endpoint name</label>
      <input id="native-sensor-name" maxLength={120} value={name} onChange={e=>setName(e.target.value)} disabled={busy} placeholder="Linux production host 01" />
      <button className="btn btn-secondary" type="button" disabled={busy || name.trim().length < 2} onClick={()=>void run(enroll)}>Enroll Linux sensor</button>
    </>}
    {oneTimeKey && <div className="gap-card">
      <strong>One-time sensor key</strong>
      <p>Copy this key into the endpoint's protected secret file. It is shown only once and cannot be retrieved later.</p>
      <textarea aria-label="One-time sensor key" readOnly rows={2} value={oneTimeKey} />
      <button className="mini-btn" type="button" onClick={()=>void navigator.clipboard?.writeText(oneTimeKey)}>Copy key</button>
      <button className="mini-btn" type="button" onClick={()=>setOneTimeKey('')}>Hide key</button>
    </div>}
    {sensors.length === 0 ? <p className="empty-state">No native sensors are enrolled in this workspace.</p> : <div className="case-notes-list">
      {sensors.map(sensor=>{ const health = sensorHealth(sensor, now); return <article className="case-note" key={sensor.sensor_id}>
        <p><strong>{sensor.name}</strong> · {sensor.status} · <span className="safe-chip" data-health={health.state}>{health.label}</span></p>
        <small>{health.detail}</small>
        <small>Sensor {sensor.sensor_id} · key fingerprint {sensor.key_fingerprint.slice(0,12)} · last seen {sensor.last_seen_at ? new Date(sensor.last_seen_at).toLocaleString() : 'Never'}</small>
        {canEnroll && sensor.status === 'active' && <div className="actions">
          <button className="mini-btn" type="button" disabled={busy} onClick={()=>void run(()=>rotate(sensor.sensor_id))}>Rotate key</button>
          <button className="mini-btn" type="button" disabled={busy} onClick={()=>void run(()=>revoke(sensor.sensor_id))}>Revoke</button>
        </div>}
      </article>; })}
    </div>}
    {notice && <p className="success-message" role="status">{notice}</p>}
    {error && <p className="error-message" role="alert">{error}</p>}
  </section>;
}
