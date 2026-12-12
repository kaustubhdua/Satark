'use client';

import { useState } from 'react';
import { correlateEvidence } from '../../lib/firstlight-correlation.mjs';

type Ev = { id: string; time: string; kind: string; source?: string; summary: string; tampered?: boolean; details?: Record<string, unknown> };
type Fd = { title: string; severity: string; refs: string[] };

/** Tremor-style summaries for the findings view: findings by severity and evidence integrity. */
export function FindingsInsights({ findings, evidence }: { findings: Fd[]; evidence: Ev[] }) {
  const counts = new Map<string, number>();
  for (const f of findings) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  const rows = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...rows.map(r => r[1]));
  const verified = evidence.filter(e => !e.tampered).length;
  const quarantined = evidence.length - verified;
  const pct = (n: number) => (evidence.length ? (n / evidence.length) * 100 : 0);
  const correlations = correlateEvidence(evidence);
  const [selectedIndicator, setSelectedIndicator] = useState<string | null>(null);
  const activeCorrelation = correlations.find(c => `${c.indicator_type}:${c.indicator_value}` === selectedIndicator) || correlations[0] || null;
  const visibleEvidenceIds = [...new Set(correlations.slice(0, 6).flatMap(c => c.evidence_ids))].slice(0, 8);
  const graphHeight = Math.max(160, Math.max(correlations.slice(0, 6).length, visibleEvidenceIds.length) * 34 + 24);
  return (
    <div className="fl-insights">
      <section className="fl-insight" aria-label="Findings by severity">
        <h3>Findings by severity</h3>
        {rows.length ? (
          <ul className="bar-list">
            {rows.map(([severity, count]) => (
              <li key={severity} className={/high|critical/i.test(severity) ? 'tone-danger' : 'tone-warn'}>
                <i style={{ width: (count / max) * 100 + '%' }} aria-hidden="true" />
                <span>{severity}</span><span>{count}</span>
              </li>
            ))}
          </ul>
        ) : <p className="hint">No local pattern matched.</p>}
      </section>
      <section className="fl-insight" aria-label="Evidence integrity">
        <h3>Evidence integrity</h3>
        <div className="kpi-value" style={{ marginTop: 0 }}>{verified}<small>of {evidence.length} records verified</small></div>
        <div className="category-bar" style={{ marginTop: 12 }} aria-hidden="true">
          {verified > 0 && <span style={{ width: pct(verified) + '%', background: 'var(--ok)' }} />}
          {quarantined > 0 && <span style={{ width: pct(quarantined) + '%', background: 'var(--danger)' }} />}
        </div>
        <div className="category-bar-labels"><span>{verified} verified</span><span>{quarantined} quarantined</span></div>
      </section>
      {correlations.length > 0 && (
        <section className="fl-insight" aria-label="Indicator correlations">
          <h3>Connected indicators &amp; relationship graph ({correlations.length})</h3>
          <div style={{ overflowX: 'auto', marginBottom: '12px' }}>
            <svg width="100%" viewBox={`0 0 640 ${graphHeight}`} role="img" aria-label="Interactive indicator correlation graph" style={{ maxHeight: '280px', background: 'rgba(8,10,16,0.45)', borderRadius: '8px' }}>
              {correlations.slice(0, 6).map((ind, i) => {
                const iy = 28 + i * 34;
                const key = `${ind.indicator_type}:${ind.indicator_value}`;
                const isActive = activeCorrelation && `${activeCorrelation.indicator_type}:${activeCorrelation.indicator_value}` === key;
                return ind.evidence_ids.map((eid: string) => {
                  const eIdx = visibleEvidenceIds.indexOf(eid);
                  if (eIdx < 0) return null;
                  const ey = 28 + eIdx * 34;
                  return (
                    <line
                      key={`${key}->${eid}`}
                      x1={210} y1={iy} x2={430} y2={ey}
                      stroke={isActive ? '#8cf5d4' : '#3a465c'}
                      strokeWidth={isActive ? 2 : 1}
                      strokeOpacity={isActive ? 0.95 : 0.6}
                    />
                  );
                });
              })}
              {correlations.slice(0, 6).map((ind, i) => {
                const iy = 28 + i * 34;
                const key = `${ind.indicator_type}:${ind.indicator_value}`;
                const isActive = activeCorrelation && `${activeCorrelation.indicator_type}:${activeCorrelation.indicator_value}` === key;
                return (
                  <g key={key} role="button" tabIndex={0} style={{ cursor: 'pointer' }}
                    aria-label={`Select indicator ${ind.indicator_type} ${ind.indicator_value}`}
                    onClick={() => setSelectedIndicator(key)}
                    onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setSelectedIndicator(key); } }}>
                    <rect x={12} y={iy - 12} width={198} height={24} rx={6} fill={isActive ? '#261b4a' : '#11151f'} stroke={isActive ? '#8cf5d4' : '#9a82ff'} strokeWidth={1.2} />
                    <text x={20} y={iy + 4} fill="#f4f7fc" fontSize="11" fontFamily="monospace">
                      {`${ind.indicator_type.toUpperCase()}: ${ind.indicator_value}`.slice(0, 26)}
                    </text>
                  </g>
                );
              })}
              {visibleEvidenceIds.map((eid, i) => {
                const ey = 28 + i * 34;
                const linked = activeCorrelation?.evidence_ids.includes(eid);
                return (
                  <g key={eid}>
                    <rect x={430} y={ey - 12} width={198} height={24} rx={6} fill={linked ? '#142b29' : '#11151f'} stroke={linked ? '#8cf5d4' : '#3a465c'} strokeWidth={1.2} />
                    <text x={438} y={ey + 4} fill="#f4f7fc" fontSize="11" fontFamily="monospace">
                      {eid.slice(0, 26)}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
          {activeCorrelation && (
            <div className="notice-panel" style={{ marginBottom: '10px' }}>
              <strong>{activeCorrelation.indicator_type.toUpperCase()}: {activeCorrelation.indicator_value}</strong>{' '}
              <span className="pill">{activeCorrelation.cross_source ? 'CROSS-SOURCE' : 'MULTI-ITEM'}</span>
              <p>{activeCorrelation.reason}</p>
            </div>
          )}
          <ul className="result-list">
            {correlations.slice(0, 6).map(item => (
              <li key={item.indicator_type + ':' + item.indicator_value}>
                <strong>{item.indicator_type.toUpperCase()}: {item.indicator_value}</strong>{' '}
                <span className="pill">{item.cross_source ? 'CROSS-SOURCE' : 'MULTI-ITEM'}</span>
                <p>{item.reason}</p>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

/** Tremor-style tracker: one block per event, coloured by what we know about it. */
export function EventTracker({ timeline, findings }: { timeline: Ev[]; findings: Fd[] }) {
  const flagged = new Set(findings.flatMap(f => f.refs));
  return (
    <div className="fl-insight" style={{ margin: '18px 0 8px' }}>
      <h3>Event sequence</h3>
      <div className="tracker" role="img" aria-label={timeline.length + ' events; ' + timeline.filter(e => e.tampered).length + ' changed after sealing, ' + timeline.filter(e => !e.tampered && flagged.has(e.id)).length + ' linked to findings'}>
        {timeline.map(e => (
          <span key={e.id} className={e.tampered ? 'danger' : flagged.has(e.id) ? 'warn' : 'ok'}
            title={e.id + ' · ' + new Date(e.time).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' }) + ' · ' + (e.tampered ? 'changed after sealing' : flagged.has(e.id) ? 'linked to a finding' : 'no finding')} />
        ))}
      </div>
      <div className="tracker-legend">
        <span><i style={{ background: 'var(--ok)' }} />No finding</span>
        <span><i style={{ background: 'var(--warn)' }} />Linked to a finding</span>
        <span><i style={{ background: 'var(--danger)' }} />Changed after sealing</span>
      </div>
    </div>
  );
}
