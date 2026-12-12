'use client';

import { useEffect, useState } from 'react';

type Capability = {
  id: string;
  name: string;
  status: string;
  configured: boolean;
  healthVerified: boolean;
  fallback?: 'local' | 'optional';
  details: string;
};
type Snapshot = {
  generatedAt: string;
  healthProbesRun: boolean;
  productionReady: boolean;
  capabilities: Capability[];
  note: string;
};

const priority = [
  'telemetry.native',
  'firstlight.investigation',
  'storage.self_hosted',
  'detection.rules',
  'response.live',
];

function label(status: string, fallback?: 'local' | 'optional') {
  if (status === 'disabled' && fallback === 'local') return 'On · built in';
  if (status === 'disabled' && fallback === 'optional') return 'Not connected';
  if (status === 'configured') return 'Configured';
  if (status === 'unverified') return 'Available';
  if (status === 'degraded') return 'Needs attention';
  return 'Off';
}

export default function FirstlightReadiness() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 5000);
    fetch('/api/capabilities', { cache: 'no-store', signal: controller.signal })
      .then(async response => {
        if (!response.ok) throw new Error('Capability endpoint unavailable');
        const value = await response.json();
        if (!value || !Array.isArray(value.capabilities) || typeof value.productionReady !== 'boolean') {
          throw new Error('Unexpected capability response');
        }
        return value as Snapshot;
      })
      .then(value => { setSnapshot(value); setUnavailable(false); })
      .catch(() => setUnavailable(true))
      .finally(() => window.clearTimeout(timeout));
    return () => { window.clearTimeout(timeout); controller.abort(); };
  }, []);

  const capabilities = snapshot?.capabilities ?? [];
  const ordered = priority.map(id => capabilities.find(item => item.id === id)).filter((item): item is Capability => Boolean(item));

  return (
    <section className="fl-readiness" aria-labelledby="fl-readiness-title">
      <div className="fl-readiness-heading">
        <div>
          <div className="panel-kicker">Service status</div>
          <h2 id="fl-readiness-title">What this workspace can use right now.</h2>
        </div>
        <span className="fl-readiness-state">{unavailable ? 'STATUS UNAVAILABLE' : !snapshot ? 'CHECKING…' : snapshot.healthProbesRun ? 'HEALTH CHECKED' : 'FROM SETTINGS'}</span>
      </div>
      {unavailable ? (
        <p className="fl-readiness-note" role="status">Status could not be loaded. Do not assume telemetry, storage or response services are available.</p>
      ) : !snapshot ? (
        <p className="fl-readiness-note" role="status">Reading this deployment's settings. No secrets are shown.</p>
      ) : (
        <>
          <div className="fl-capability-grid">
            {ordered.map(item => (
              <article className="fl-capability" key={item.id}>
                <div className="fl-capability-top">
                  <strong>{item.name}</strong>
                  <span className={'fl-capability-status ' + item.status}>{label(item.status, item.fallback)}</span>
                </div>
                <p>{item.details}</p>
              </article>
            ))}
          </div>
          <p className="fl-readiness-note">
            Read {new Date(snapshot.generatedAt).toLocaleString('en-IN')}. {snapshot.healthProbesRun
              ? 'The server ran a health check.'
              : 'Statuses come from settings, not live probes.'} A connected service is confirmed only when you use it.
          </p>
        </>
      )}
    </section>
  );
}
