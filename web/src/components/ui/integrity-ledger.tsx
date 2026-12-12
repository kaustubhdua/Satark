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

const featured = [
  'storage.self_hosted',
  'detection.rules',
  'firstlight.investigation',
  'telemetry.native',
];

function statusLabel(item: Capability) {
  if (item.status === 'degraded') return 'Needs attention';
  if (item.healthVerified) return 'Healthy';
  if (item.configured) return 'Configured';
  if (item.fallback === 'local') return 'On · built in';
  if (item.fallback === 'optional') return 'Not connected';
  return 'Off';
}

/** Homepage status panel backed by the server's capability registry, never sample evidence. */
export default function IntegrityLedger() {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [unavailable, setUnavailable] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 4500);
    fetch('/api/capabilities', { cache: 'no-store', signal: controller.signal })
      .then(async response => {
        if (!response.ok) throw new Error('Capability endpoint unavailable');
        const value: unknown = await response.json();
        if (!value || typeof value !== 'object' || !('capabilities' in value) ||
            !Array.isArray(value.capabilities) || typeof (value as Snapshot).productionReady !== 'boolean') {
          throw new Error('Invalid capability snapshot');
        }
        return value as Snapshot;
      })
      .then(value => { setSnapshot(value); setUnavailable(false); })
      .catch(() => setUnavailable(true))
      .finally(() => window.clearTimeout(timeout));
    return () => { window.clearTimeout(timeout); controller.abort(); };
  }, []);

  const storage = snapshot?.capabilities.find(item => item.id === 'storage.self_hosted');
  const browserMode = Boolean(storage && !storage.configured && storage.fallback === 'local');
  const items = snapshot
    ? featured.map(id => snapshot.capabilities.find(item => item.id === id)).filter((item): item is Capability => Boolean(item))
    : [];

  return (
    <section className="ledger border-beam" aria-labelledby="ledger-title">
      <div className="ledger-head">
        <div>
          <strong id="ledger-title">What is running</strong>
          <small>Read from this deployment's settings</small>
        </div>
        <span className={unavailable || (!browserMode && !snapshot?.productionReady) ? 'risk-chip' : 'review-chip'}>
          {unavailable ? 'Status unavailable' : !snapshot ? 'Checking…' : browserMode ? 'Runs in your browser' : snapshot.productionReady ? 'Server ready' : 'Setup incomplete'}
        </span>
      </div>
      {unavailable ? (
        <div className="ledger-foot" role="status">
          <p><b className="bad">Status could not be loaded.</b> Nothing is assumed to be working.</p>
        </div>
      ) : !snapshot ? (
        <div className="ledger-foot" role="status"><p>Reading this deployment's settings…</p></div>
      ) : (
        <>
          <ul className="ledger-rows">
            {items.map((item, index) => (
              <li key={item.id} className="ledger-row">
                <span className="ledger-id">{String(index + 1).padStart(2, '0')}</span>
                <span className="ledger-text">{item.name}</span>
                <span className="ledger-hash" title={item.details}>{item.details}</span>
                <span className="ledger-state">
                  <span className={item.status === 'degraded' || (!item.configured && !item.fallback) ? 'risk-chip' : 'review-chip'}>
                    {statusLabel(item)}
                  </span>
                </span>
              </li>
            ))}
          </ul>
          <div className="ledger-foot">
            <p aria-live="polite">{browserMode
              ? <><b>Your cases and evidence stay on this device.</b> Connect a server to share cases with a team.</>
              : snapshot.healthProbesRun
                ? <><b>A health check ran.</b> Connected services are still confirmed one by one when used.</>
                : <><b className="bad">Configured, not health-checked.</b> Connected services are confirmed when first used.</>}</p>
          </div>
        </>
      )}
    </section>
  );
}
