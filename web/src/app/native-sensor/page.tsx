'use client';

import SiteHeader from '../site-header';
import { useState } from 'react';
import { analyzeLogText, RULES } from '../../lib/detection-engine.mjs';

type DetectionAlert = ReturnType<typeof analyzeLogText>['alerts'][number];

const MAX_LOG_BYTES = 2 * 1024 * 1024;

const steps = [
  { title: 'Collect local authentication signals', text: 'Read a bounded portion of an operator-selected Linux auth log. The sensor classifies failed and successful logins, privilege use and session changes.' },
  { title: 'Watch important files', text: 'Create a bounded file manifest for paths you explicitly select. Later scans identify additions, modifications and missing files.' },
  { title: 'Preserve traceable observations', text: 'Each event records its source, SHA-256 digest and stable identifier. A local JSONL hash chain detects ordinary journal edits.' },
  { title: 'Verify before investigating', text: 'Check the journal chain and use the records as evidence for a human-led investigation. These observations are signals, not a verdict.' },
];

const commands = [
  { label: 'Collect authentication events', command: 'python satark_native_sensor.py auth-log --path /var/log/auth.log --journal ./state/native-events.jsonl' },
  { label: 'Scan explicitly selected paths', command: 'python satark_native_sensor.py file-scan --paths /etc/ssh /etc/sudoers.d --state ./state/file-manifest.json --journal ./state/native-events.jsonl' },
  { label: 'Verify the journal', command: 'python satark_native_sensor.py verify-journal --journal ./state/native-events.jsonl' },
  { label: 'Run the sensor tests', command: 'python -m unittest -v tests.test_satark_native_sensor' },
];

type ParsedSensorEvent = {
  id: string;
  timestamp: string;
  source: string;
  kind: string;
  summary: string;
};

function parseSensorText(raw: string): ParsedSensorEvent[] {
  const lines = raw.split(/\r?\n/).map(l => l.trim()).filter(Boolean).slice(0, 2000);
  const events: ParsedSensorEvent[] = [];
  const nowYear = new Date().getUTCFullYear();

  lines.forEach((line, idx) => {
    if (line.startsWith('{')) {
      try {
        const obj = JSON.parse(line) as Record<string, unknown>;
        events.push({
          id: String(obj.event_id || obj.id || `SENSOR-${idx + 1}`),
          timestamp: String(obj.timestamp || obj.time || new Date().toISOString()),
          source: String(obj.source || 'satark_native_sensor'),
          kind: String(obj.kind || obj.event_type || 'sensor_event'),
          summary: String(obj.summary || obj.message || line.slice(0, 240)),
        });
        return;
      } catch {
        // fall through to syslog parsing
      }
    }
    let kind = '';
    if (/Failed password|authentication failure|Invalid user/i.test(line)) kind = 'auth_failure';
    else if (/Accepted (?:password|publickey)/i.test(line)) kind = 'auth_success';
    else if (/\bsudo\b.*COMMAND=/i.test(line)) kind = 'privilege_escalation';
    else if (/useradd|usermod|groupadd/i.test(line)) kind = 'account_change';
    if (!kind) return;

    const isoMatch = line.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))/);
    const syslogMatch = line.match(/^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/);
    let timestamp = new Date().toISOString();
    if (isoMatch) {
      timestamp = isoMatch[1];
    } else if (syslogMatch) {
      const parsed = Date.parse(`${syslogMatch[1]} ${nowYear} UTC`);
      if (Number.isFinite(parsed)) timestamp = new Date(parsed).toISOString();
    }
    events.push({
      id: `LOG-${String(idx + 1).padStart(5, '0')}`,
      timestamp,
      source: 'linux-auth-log',
      kind,
      summary: line.slice(0, 400),
    });
  });
  return events;
}

export default function NativeSensorPage() {
  const [logText, setLogText] = useState('');
  const [parsedEvents, setParsedEvents] = useState<ParsedSensorEvent[]>([]);
  const [logError, setLogError] = useState('');
  const [alerts, setAlerts] = useState<DetectionAlert[]>([]);


  function analyzeLog(text: string) {
    setLogError('');
    if (!text.trim()) {
      setLogError('Paste auth.log lines or upload a native sensor JSONL journal first.');
      setParsedEvents([]);
      setAlerts([]);
      return;
    }
    const events = parseSensorText(text);
    const found = analyzeLogText(text).alerts;
    setParsedEvents(events);
    setAlerts(found);
    if (!events.length && !found.length) {
      setLogError('No recognized auth.log or JSONL sensor events were found in the input.');
    }
  }

  async function handleLogUpload(file?: File) {
    if (!file) return;
    setLogError('');
    if (file.size > MAX_LOG_BYTES) {
      setLogError('Log file exceeds the 2 MiB browser limit.');
      return;
    }
    const text = await file.text();
    setLogText(text.slice(0, 100_000));
    analyzeLog(text);
  }

  function exportFirstlightJson() {
    if (!parsedEvents.length) return;
    const blob = new Blob([JSON.stringify(parsedEvents, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'firstlight-sensor-events.json';
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportAlertsJson() {
    if (!alerts.length) return;
    const blob = new Blob([JSON.stringify(alerts, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'satark-detection-alerts.json';
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Endpoint sensor</div>
        <h1>Inspect endpoint logs locally.</h1>
        <p className="lead">Analyze Linux auth logs or sensor JSONL journals right in your browser, or run SATARK’s first-party Python collector on your host.</p>
        <div className="actions">
          <a className="btn btn-primary" href="https://github.com/kaustubhdua/Satark/blob/main/satark_native_sensor.py">View sensor source <span aria-hidden="true">↗</span></a>
        </div>

        <section className="form-panel" aria-labelledby="browser-sensor-title">
          <div className="panel-kicker">Works in-browser</div>
          <h2 id="browser-sensor-title">Linux Auth-Log &amp; Sensor Journal Analyzer</h2>
          <p className="muted">Upload or paste <code>/var/log/auth.log</code> or <code>native-events.jsonl</code>. SATARK’s own rule engine ({RULES.length} rules) flags brute force, root logins, privilege changes and persistence locally, then exports FIRSTLIGHT-ready JSON.</p>
          <label className="field-label" htmlFor="sensor-log-file">Upload log or JSONL file (max 2 MiB)</label>
          <input id="sensor-log-file" type="file" accept=".log,.txt,.jsonl,.json" onChange={e => { void handleLogUpload(e.currentTarget.files?.[0]); e.currentTarget.value = ''; }} />
          <label className="field-label" htmlFor="sensor-log-text" style={{ marginTop: '12px' }}>Or paste log lines</label>
          <textarea id="sensor-log-text" rows={5} value={logText} onChange={e => setLogText(e.target.value)} placeholder="Nov 28 10:14:02 host sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2" />
          <div className="actions">
            <button type="button" className="btn btn-primary" onClick={() => analyzeLog(logText)}>Parse events locally</button>
            {parsedEvents.length > 0 && (
              <button type="button" className="btn btn-secondary" onClick={exportFirstlightJson}>Export for FIRSTLIGHT ({parsedEvents.length})</button>
            )}
            {alerts.length > 0 && (
              <button type="button" className="btn btn-secondary" onClick={exportAlertsJson}>Export alerts ({alerts.length})</button>
            )}
          </div>
          {logError && <p className="error-message" role="alert">{logError}</p>}
          {alerts.length > 0 && (
            <div className="table-wrap" style={{ marginTop: '14px' }} aria-label="Detection alerts">
              <table className="evidence-table">
                <thead><tr><th>Severity</th><th>Rule</th><th>What it means</th><th>Lines</th></tr></thead>
                <tbody>
                  {alerts.slice(0, 50).map(a => (
                    <tr key={a.alert_id}>
                      <td><strong>{a.severity}</strong></td>
                      <td>{a.title}<br /><small>{a.rule_id} · {a.attack_techniques.join(', ')}</small></td>
                      <td>{a.explanation}<br /><small>{a.limitation}</small></td>
                      <td><small>{a.event_refs.join(', ')}</small></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {parsedEvents.length > 0 && (
            <div className="table-wrap" style={{ marginTop: '14px' }}>
              <table className="evidence-table">
                <thead><tr><th>ID</th><th>Kind</th><th>Timestamp</th><th>Summary</th></tr></thead>
                <tbody>
                  {parsedEvents.slice(0, 50).map(ev => (
                    <tr key={ev.id}><td><strong>{ev.id}</strong></td><td>{ev.kind}</td><td><small>{ev.timestamp}</small></td><td>{ev.summary}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="pipeline-title">
          <h2 id="pipeline-title">How the host sensor works</h2>
          <p>A small, auditable collection path with explicit limits.</p>
          <ol className="sensor-steps">
            {steps.map((step) => <li key={step.title}><h3>{step.title}</h3><p>{step.text}</p></li>)}
          </ol>
        </section>

        <section className="panel" aria-labelledby="commands-title">
          <h2 id="commands-title">Operator commands</h2>
          <p>Run from a local checkout with Python 3.12 or later.</p>
          <div className="sensor-commands">
            {commands.map(item => <div key={item.label}><h3>{item.label}</h3><pre><code>{item.command}</code></pre></div>)}
          </div>
        </section>

        <div className="workspace-grid">
          <section className="workspace-card" aria-labelledby="safety-title">
            <h2 id="safety-title">Safety boundaries</h2>
            <ul><li>Reads only local paths the operator selects; symlinks and non-regular files are skipped.</li><li>Bounded log, file and scan sizes reduce accidental resource exhaustion.</li><li>Does not execute commands, contact providers, elevate privileges or isolate hosts.</li><li>Use least privilege and protect the journal and manifest.</li></ul>
          </section>
          <section className="workspace-card" aria-labelledby="limits-title">
            <h2 id="limits-title">Limitations</h2>
            <ul><li>This is a pull-based Linux sensor, not a resident daemon or a full EDR.</li><li>A local hash chain can be recomputed by a privileged attacker who rewrites the whole journal; external anchoring is needed for stronger assurance.</li><li>Local unit tests do not prove live host coverage or production readiness.</li><li>Central ingestion and automated response remain separate acceptance gates.</li></ul>
          </section>
        </div>

        <section className="panel" aria-labelledby="next-title">
          <h2 id="next-title">Next: investigate what it found</h2>
          <p>Import the exported JSON journal as evidence in FIRSTLIGHT. Treat sensor events as signals that need context, not as a verdict.</p>
          <a className="btn btn-secondary" href="/firstlight">Open FIRSTLIGHT <span aria-hidden="true">→</span></a>
        </section>
      </div>
    </main>
  );
}
