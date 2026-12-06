'use client';

import SiteHeader from '../site-header';
import { useState } from 'react';
import { ShieldCheck, ShieldAlert, Fingerprint, Download, RotateCcw } from '../../components/icons';

type Signal = { code: string; severity: string; detail: string; rule_id?: string };
type Report = {
  filename: string; size_bytes: number; sha256: string; detected_type: string; extension: string;
  verdict: string; risk_level: 'low' | 'medium' | 'high' | 'critical'; score: number; signals: Signal[];
  entropy: number; is_apk: boolean; permissions: string[]; archive_entries: string[];
  embedded_urls: { url: string; band: string }[]; hash_intelligence: string;
};

const MAX_BYTES = 64 * 1024 * 1024;

function formatSize(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

export default function FileGuardPage() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [report, setReport] = useState<Report | null>(null);
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState('');

  async function inspect(file?: File) {
    setError(''); setCopyError(''); setReport(null); setCopied(false);
    if (!file) return;
    if (file.size === 0) { setError('This file is empty, so there is nothing to inspect.'); return; }
    if (file.size > MAX_BYTES) { setError(`Files are limited to 64 MiB. This one is ${formatSize(file.size)}.`); return; }
    setBusy(true);
    try {
      const [{ scanBuffer }, models] = await Promise.all([
        import('../../lib/file-guard.mjs'),
        import('../../lib/learned-models.mjs'),
      ]);
      const buffer = await file.arrayBuffer();
      const result = await scanBuffer(buffer, file.name, { scoreHost: models.scoreHost });
      setReport(result as Report);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'This file could not be inspected.');
    } finally {
      setBusy(false);
    }
  }

  function exportJson() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `file-guard-${report.sha256.slice(0, 12)}.json`; a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function copyHash() {
    if (!report) return;
    setCopyError('');
    try { await navigator.clipboard.writeText(report.sha256); setCopied(true); } catch { setCopyError('Copy is blocked by this browser. Select the hash and copy it by hand.'); }
  }

  const risky = report && (report.risk_level === 'high' || report.risk_level === 'critical');

  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">File Guard</div>
        <h1>Check a file before you open it.</h1>
        <p className="lead">Pick any file. SATARK reads it inside this tab, never opens or runs it, and never uploads it. You get its SHA-256, what it really is, and the specific reasons it looks risky or not.</p>

        <section className="form-panel" aria-labelledby="guard-pick">
          <div className="panel-kicker">Insert file</div>
          <h2 id="guard-pick">Choose a file</h2>
          <label className="field-label" htmlFor="file-guard-input">File to inspect (up to 64 MiB)</label>
          <input id="file-guard-input" type="file" disabled={busy} onChange={e => { void inspect(e.currentTarget.files?.[0]); e.currentTarget.value = ''; }} />
          {busy && <p className="hint" role="status">Reading the file locally…</p>}
          {error && <p className="error-message" role="alert">{error}</p>}
        </section>

        {report && (
          <section className="panel" aria-labelledby="guard-result" data-risk={report.risk_level}>
            <div className="panel-kicker">Result</div>
            <h2 id="guard-result">
              {risky ? <ShieldAlert aria-hidden="true" /> : <ShieldCheck aria-hidden="true" />} {report.verdict}
            </h2>
            <p className="muted">
              {risky
                ? 'Several independent checks disagree with what this file claims to be. Do not open it unless you know exactly where it came from.'
                : report.risk_level === 'medium'
                  ? 'One structural or content check looks off. Confirm the source before opening.'
                  : 'None of the checks below matched. That is not a guarantee of safety, only that nothing known was found.'}
            </p>
            <dl className="kv">
              <div><dt>Name</dt><dd>{report.filename}</dd></div>
              <div><dt>Size</dt><dd>{formatSize(report.size_bytes)}</dd></div>
              <div><dt>Really is</dt><dd>{report.detected_type}{report.is_apk ? ' (Android app)' : ''}</dd></div>
              <div><dt>Risk score</dt><dd>{report.score} / 100</dd></div>
              <div><dt>Randomness</dt><dd>{report.entropy} of 8 bits per byte</dd></div>
              <div><dt>SHA-256</dt><dd><code>{report.sha256}</code></dd></div>
            </dl>

            <h3>Why</h3>
            {report.signals.length === 0 ? <p>No signals fired.</p> : (
              <ul>
                {report.signals.map((s, i) => (
                  <li key={`${s.code}-${i}`}><strong>{s.severity}</strong> · {s.detail} <small>{s.rule_id ?? s.code}</small></li>
                ))}
              </ul>
            )}

            {report.permissions.length > 0 && (
              <><h3>Sensitive Android permissions</h3><ul>{report.permissions.map(p => <li key={p}><code>{p}</code></li>)}</ul></>
            )}
            {report.embedded_urls.length > 0 && (
              <><h3>Links found inside the file</h3>
                <ul>{report.embedded_urls.map(u => <li key={u.url}><code>{u.url}</code> · host looks <strong>{u.band}</strong> risk</li>)}</ul></>
            )}
            {report.archive_entries.length > 0 && (
              <details><summary>Files inside ({report.archive_entries.length})</summary>
                <ul>{report.archive_entries.map(e => <li key={e}><code>{e}</code></li>)}</ul></details>
            )}

            <p className="hint">Known-bad hash lookup is not loaded in the browser, so a clean result never means the hash is known safe. Paste the SHA-256 into a trusted checker such as VirusTotal if the file matters.</p>
            {copyError && <p className="error-message" role="alert">{copyError}</p>}
            <div className="actions">
              <button type="button" className="btn btn-primary" onClick={copyHash}><Fingerprint aria-hidden="true" /> {copied ? 'Copied' : 'Copy SHA-256'}</button>
              <button type="button" className="btn btn-secondary" onClick={exportJson}><Download aria-hidden="true" /> Save report</button>
              <button type="button" className="btn btn-secondary" onClick={() => { setReport(null); setCopied(false); }}><RotateCcw aria-hidden="true" /> Check another</button>
            </div>
          </section>
        )}

        <section className="panel" aria-labelledby="guard-checks">
          <h2 id="guard-checks">What it checks</h2>
          <ul>
            <li>File signature against the name, so a program renamed to look like a PDF is caught.</li>
            <li>Tricks in the name: <code>invoice.pdf.exe</code> and hidden text-direction characters.</li>
            <li>PDF auto-run actions, Office auto-open macros, download-and-run scripts, obfuscated JavaScript and dynamic Android code loading.</li>
            <li>Program headers (Windows PE, Linux ELF, Android DEX) that are broken or inconsistent.</li>
            <li>Packed or encrypted programs, shown by near-random content.</li>
            <li>Android apps: sensitive permissions and bundled native libraries.</li>
            <li>Links inside the file, scored by the same learned host model as the URL page.</li>
          </ul>
        </section>
      </div>
    </main>
  );
}
