'use client';

import SiteHeader from '../site-header';
import { useState } from 'react';
import { investigate, parseEventInput } from '../../lib/causal-engine.mjs';
import { simulate } from '../../lib/script-simulator.mjs';
import { EXAMPLE_EVENTS, EXAMPLE_SCRIPT, EXAMPLE_LISTING } from '../../lib/causal-examples.mjs';

type Investigation = ReturnType<typeof investigate>;
type Simulation = ReturnType<typeof simulate>;

const MAX_INPUT_BYTES = 20 * 1024 * 1024;

const recoveryCommands = [
  { label: '1. Take a trusted snapshot while the folder is known to be good', command: 'python -m file_guard.recovery snapshot --folder ~/Documents --store ~/.satark/recovery' },
  { label: '2. After an incident, make a plan scoped to what the attack touched', command: 'python -m file_guard.recovery plan --folder ~/Documents --store ~/.satark/recovery --investigation satark-investigation.json --out plan.json' },
  { label: '3. Read the plan, then approve and apply it (replaced files go to quarantine)', command: 'python -m file_guard.recovery apply --store ~/.satark/recovery --plan plan.json' },
  { label: 'Check the snapshots and journal for tampering', command: 'python -m file_guard.recovery status --store ~/.satark/recovery' },
];

function download(name: string, value: unknown) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const confidenceLabel: Record<string, string> = { high: 'High confidence', medium: 'Medium confidence', low: 'Low confidence' };

export default function CausalPage() {
  const [eventText, setEventText] = useState('');
  const [format, setFormat] = useState('');
  const [result, setResult] = useState<Investigation | null>(null);
  const [traceError, setTraceError] = useState('');
  const [script, setScript] = useState('');
  const [listing, setListing] = useState('');
  const [home, setHome] = useState('/home/user');
  const [simulation, setSimulation] = useState<Simulation | null>(null);
  const [simError, setSimError] = useState('');

  function trace(text: string) {
    setTraceError('');
    setResult(null);
    if (!text.trim()) {
      setTraceError('Paste events or choose a file first. You can also load the example.');
      return;
    }
    const parsed = parseEventInput(text);
    if (!parsed.events.length) {
      setTraceError('No events were found. Use a JSON array or JSON lines of SATARK events, a Sysmon export, or a FIRSTLIGHT sensor journal.');
      return;
    }
    setFormat(parsed.format);
    setResult(investigate(parsed.events));
  }

  async function handleFile(file?: File) {
    if (!file) return;
    if (file.size > MAX_INPUT_BYTES) {
      setTraceError('That file is larger than 20 MB. Split it and trace one part at a time.');
      return;
    }
    const text = await file.text();
    setEventText(text);
    trace(text);
  }

  function exportInvestigation() {
    if (!result) return;
    download('satark-investigation.json', {
      format: 'satark.investigation.v1', created: new Date().toISOString(), source_format: format,
      chains: result.chains.map((chain, index) => ({
        confidence: chain.confidence, confidence_reason: chain.confidenceReason, root_program: chain.rootProgram,
        findings: chain.findings.map(f => ({ code: f.code, title: f.title, strength: f.strength, evidence: f.evidence, explanation: f.explanation })),
        affected: { files_changed: chain.affected.filesChanged, files_deleted: chain.affected.filesDeleted, files_read: chain.affected.filesRead,
          programs_run: chain.affected.programsRun, network_peers: chain.affected.networkPeers, startup_locations: chain.affected.startupLocations },
        timeline: chain.timeline, prevention: result.prevention[index]?.plan.chosen, rule_proposals: result.prevention[index]?.rules,
      })),
      unattributed_notable: result.unattributedNotable,
    });
  }

  function runSimulation(text: string, paths: string, homeDir: string) {
    setSimError('');
    setSimulation(null);
    if (!text.trim()) {
      setSimError('Paste a shell script first, or load the example.');
      return;
    }
    try {
      setSimulation(simulate(text, { listing: paths.split(/\r?\n/).map(p => p.trim()).filter(Boolean), home: homeDir.trim() || '/home/user' }));
    } catch (error) {
      setSimError(error instanceof Error ? error.message : 'The script could not be simulated.');
    }
  }

  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Causal investigation</div>
        <h1>Trace an attack from cause to damage.</h1>
        <p className="lead">See which program did what, which files and connections it touched, and the smallest step that stops it happening again. Everything runs in this page; your logs are not uploaded.</p>

        <section className="form-panel" aria-labelledby="trace-title">
          <h2 id="trace-title">Trace events</h2>
          <p className="muted">SATARK events (JSON or JSON lines), a Sysmon export, or a FIRSTLIGHT Linux sensor journal, up to 20 MB. Links come only from recorded process ids, file paths and connections, never from timing alone.</p>
          <label className="field-label" htmlFor="causal-file">Event file</label>
          <input id="causal-file" type="file" accept=".json,.jsonl,.txt" onChange={e => { void handleFile(e.currentTarget.files?.[0]); e.currentTarget.value = ''; }} />
          <label className="field-label" htmlFor="causal-events">Or paste events</label>
          <textarea id="causal-events" rows={6} value={eventText} onChange={e => setEventText(e.target.value)} placeholder='[{"id":"1","type":"process_start","time":"2026-12-21T10:00:00Z","process":{"pid":100,"ppid":1,"image":"/usr/bin/bash"}}]' />
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={() => trace(eventText)}>Trace the attack</button>
            <button type="button" className="btn btn-secondary" onClick={() => { const text = JSON.stringify(EXAMPLE_EVENTS, null, 1); setEventText(text); trace(text); }}>Load the example</button>
            {result && result.chains.length > 0 && <button type="button" className="btn btn-secondary" onClick={exportInvestigation}>Export investigation</button>}
          </div>
          {traceError && <p className="error-message" role="alert">{traceError}</p>}
          {result && (
            <div aria-label="Attack chains" className="causal-results">
              <p className="muted" role="status">
                Read {result.nodes} entities and {result.edges} links from {format}. {result.chains.length === 0 ? 'No suspicious chain was found. That does not prove the machine is clean.' : `${result.chains.length} chain${result.chains.length > 1 ? 's' : ''} found.`}
                {result.unattributedEvents > 0 && ` ${result.unattributedEvents} event${result.unattributedEvents > 1 ? 's' : ''} named no process and were kept apart.`}
                {result.rejectedEvents > 0 && ` ${result.rejectedEvents} malformed event${result.rejectedEvents > 1 ? 's were' : ' was'} skipped.`}
              </p>
              {result.chains.map((chain, index) => {
                const prevention = result.prevention[index];
                const affected = chain.affected;
                return (
                  <article className="panel causal-chain" key={chain.root} aria-labelledby={`chain-${index}`}>
                    <h3 id={`chain-${index}`}>{confidenceLabel[chain.confidence]}: started from {chain.rootProgram || 'an unrecorded program'}</h3>
                    <p className="muted">{chain.confidenceReason}. {chain.note}</p>
                    <h4>What happened</h4>
                    <ul>
                      {chain.findings.map((f, i) => (
                        <li key={f.code + i}><strong>{f.title}</strong> ({f.strength}). {f.explanation} <small>Evidence: {f.evidence.slice(0, 6).join(', ')}{f.evidence.length > 6 ? ` and ${f.evidence.length - 6} more` : ''}</small></li>
                      ))}
                    </ul>
                    <h4>What it touched</h4>
                    <ul aria-label="Affected resources">
                      <li>{affected.filesChanged.length} file(s) changed{affected.filesChanged.length ? ': ' + affected.filesChanged.slice(0, 5).join(', ') + (affected.filesChanged.length > 5 ? ' and more' : '') : ''}</li>
                      {affected.filesDeleted.length > 0 && <li>{affected.filesDeleted.length} file(s) deleted</li>}
                      {affected.filesRead.length > 0 && <li>{affected.filesRead.length} file(s) read: {affected.filesRead.slice(0, 5).join(', ')}</li>}
                      <li>Programs run: {affected.programsRun.join(', ') || 'none recorded'}</li>
                      <li>Connections: {affected.networkPeers.join(', ') || 'none recorded'}</li>
                      {affected.startupLocations.length > 0 && <li>Start-up entries: {affected.startupLocations.join(', ')}</li>}
                    </ul>
                    {prevention && (
                      <>
                        <h4>Smallest step that stops it</h4>
                        <p className="muted">Proposals only. Nothing has been run. Each step needs your approval in FIRSTLIGHT or on the computer.</p>
                        <ul aria-label="Prevention proposals">
                          {prevention.plan.chosen.map((o, i) => <li key={o.kind + i}><strong>{o.kind.replace(/_/g, ' ')}</strong>: {o.program || o.target}. {o.sideEffects}.</li>)}
                          {prevention.rules.map((r, i) => <li key={'rule' + i}>Rule to approve: {r.kind.replace(/_/g, ' ')} {r.path_prefix || r.path || r.peer}</li>)}
                        </ul>
                      </>
                    )}
                    <details>
                      <summary>Timeline ({chain.timeline.length} steps)</summary>
                      <div className="table-wrap">
                        <table className="evidence-table">
                          <thead><tr><th>Time (UTC)</th><th>Event</th><th>What happened</th></tr></thead>
                          <tbody>
                            {chain.timeline.slice(0, 100).map((row, i) => <tr key={row.eventId + i}><td><small>{row.time}</small></td><td><small>{row.eventId}</small></td><td>{row.what}</td></tr>)}
                          </tbody>
                        </table>
                      </div>
                    </details>
                  </article>
                );
              })}
              {result.unattributedNotable.length > 0 && (
                <section className="panel" aria-labelledby="notable-title">
                  <h3 id="notable-title">Changes no process could be blamed for</h3>
                  <ul>{result.unattributedNotable.slice(0, 20).map(n => <li key={n.eventId}>{n.path} ({n.why}, {n.type.replace('_', ' ')})</li>)}</ul>
                </section>
              )}
            </div>
          )}
        </section>

        <section className="form-panel" aria-labelledby="simulate-title">
          <h2 id="simulate-title">Check a script before you run it</h2>
          <p className="muted">Nothing is run. SATARK reads the script and predicts what it would delete, change, start at login or send, against placeholder copies of the file names you list.</p>
          <label className="field-label" htmlFor="sim-script">Shell script</label>
          <textarea id="sim-script" rows={6} value={script} onChange={e => setScript(e.target.value)} placeholder={'curl -o /tmp/x https://example.invalid/x\nchmod +x /tmp/x'} />
          <label className="field-label" htmlFor="sim-listing">File names to mirror (optional, one per line)</label>
          <textarea id="sim-listing" rows={3} value={listing} onChange={e => setListing(e.target.value)} placeholder="/home/user/Documents/report.docx" />
          <label className="field-label" htmlFor="sim-home">Home folder</label>
          <input id="sim-home" type="text" value={home} onChange={e => setHome(e.target.value)} />
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={() => runSimulation(script, listing, home)}>Simulate</button>
            <button type="button" className="btn btn-secondary" onClick={() => { setScript(EXAMPLE_SCRIPT); setListing(EXAMPLE_LISTING); runSimulation(EXAMPLE_SCRIPT, EXAMPLE_LISTING, home); }}>Load an example script</button>
          </div>
          {simError && <p className="error-message" role="alert">{simError}</p>}
          {simulation && (
            <div aria-label="Simulation result" className="causal-results">
              <p className="notice-panel"><strong>{simulation.label}</strong></p>
              <p role="status"><strong>Risk: {simulation.risk}.</strong> Would delete {simulation.affected.deleted.length}, create {simulation.affected.created.length} and change permissions on {simulation.affected.permissions_changed.length} file(s).</p>
              <ul>
                {simulation.persistence.length > 0 && <li>Starts again automatically through: {simulation.persistence.join(', ')}</li>}
                {simulation.destructive.length > 0 && <li>Destructive: {simulation.destructive.map(s => `line ${s.line} (${s.why})`).join('; ')}</li>}
                {simulation.needs_admin.length > 0 && <li>Needs administrator rights: lines {simulation.needs_admin.map(s => s.line).join(', ')}</li>}
                {simulation.network.length > 0 && <li>Uses the network: lines {simulation.network.map(s => s.line).join(', ')}</li>}
                {simulation.affected.sensitive.length > 0 && <li>Touches keys or credentials: {simulation.affected.sensitive.join(', ')}</li>}
              </ul>
              <h3>What to do</h3>
              <ul>{simulation.containment.map(advice => <li key={advice}>{advice}</li>)}</ul>
              {simulation.not_simulated.length > 0 && (
                <>
                  <h3>Not simulated</h3>
                  <p className="muted">These lines run programs SATARK cannot model. Check them yourself.</p>
                  <ul>{simulation.not_simulated.map(item => <li key={item.line + item.command}>Line {item.line}: <code>{item.command}</code></li>)}</ul>
                </>
              )}
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="recover-title">
          <h2 id="recover-title">Recover damaged files</h2>
          <p className="muted">Restoring files has to happen on the computer, so it runs in File Guard, not in this page. Snapshots are encrypted and tamper-evident, a restore needs your approval for that exact plan, replaced files go to quarantine, and every restored file is verified. Export the investigation above to scope the plan to what the attack touched.</p>
          <div className="sensor-commands">
            {recoveryCommands.map(item => <div key={item.label}><h3>{item.label}</h3><pre><code>{item.command}</code></pre></div>)}
          </div>
        </section>

        <section className="panel" aria-labelledby="limits-title">
          <h2 id="limits-title">What this cannot tell you</h2>
          <ul>
            <li>It sees only the events you give it. A Linux machine needs the FIRSTLIGHT sensor (process starts and attributed connections), Windows needs Sysmon.</li>
            <li>The rules were written by hand and tested on constructed scenarios, not measured on real incidents yet. A quiet result is not proof that nothing happened.</li>
            <li>Sync and backup tools, <code>git clone</code> and editing your own start-up files can look like attacks; they show as low confidence.</li>
          </ul>
        </section>
      </div>
    </main>
  );
}
