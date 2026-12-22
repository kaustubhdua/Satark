'use client';

import Link from 'next/link';
import SiteHeader from '../site-header';
import { LatticeLoader, ThoughtLine } from '../../components/react-bits';
import { useEffect, useRef, useState } from 'react';
import { getActiveTenant, getSession, listCases, listMyTenants } from '../../lib/satark-auth';
import { SESSION_LOG_KEY, appendEntry, parseLog } from '../../lib/session-log.mjs';
import { parseEmlWithHashes } from '../../lib/eml-parser.mjs';
import ReportIt from '../../components/report-it';
import ResultFeedback from '../../components/result-feedback';
import { buildReportSummary, shouldOfferReport } from '../../lib/report-summary.mjs';

const LAST_ANALYSIS_KEY = 'satark:last-analysis:v1';

type ThreatIntel = { status: string; source: string; detail: string; reference?: string };
type Analysis = {
  threat_category: string;
  risk_score: number;
  summary: string;
  key_indicators: string[];
  recommendations: string[];
  limitations: string[];
  deterministic_signals: string[];
  evidence?: Array<{ label: string; explanation: string; severity?: string }>;
  model: string;
  notice: string;
  model_suggestions?: {
    summary: string;
    key_indicators: string[];
    recommendations: string[];
    verification_status: 'unverified';
    model: string;
  };
  threat_intel?: ThreatIntel;
  ip_threat_intel?: ThreatIntel;
  local_ioc_cache?: {
    status: string;
    fresh_sources: number;
    stale_sources: number;
    matches: Array<{
      type: string;
      evidence: string;
      source: string;
      source_id: string;
      source_url: string;
      source_license: string;
      source_version: string;
      last_successful_sync: string;
    }>;
  };
};

type HeaderFinding = { id: string; label: string; severity: string; evidence: string; note: string };
type Hop = { index: number; from: string; helo: string; rdns: string; ip: string; by: string; time: string | null; gapSeconds: number | null; heloMismatch: boolean };
type HeaderChecks = {
  received: { hops: Hop[]; firstExternal: { index: number; ip: string; host: string } | null; outOfOrder: number[]; largeGaps: number[] };
  arc: { present: boolean; sets: number; chain: string; results: Array<{ instance: number; spf: string; dkim: string; dmarc: string }> };
  identity: Array<{ field: string; domain: string; matchesFrom: boolean | null }>;
  findings: HeaderFinding[];
};

const MAX_EML_BYTES = 256 * 1024;
const MAX_MSG_BYTES = 10 * 1024 * 1024;

function formatGap(seconds: number | null) {
  if (seconds === null) return '';
  const sign = seconds < 0 ? '-' : '+';
  const abs = Math.abs(seconds);
  return sign + (abs < 120 ? abs + 's' : abs < 7200 ? Math.round(abs / 60) + 'm' : Math.round(abs / 3600) + 'h');
}

type EmlSummary = {
  sourceFormat: 'eml' | 'msg';
  headerChecks: HeaderChecks | null;
  from: string;
  replyTo: string;
  subject: string;
  replyToMismatch: boolean;
  authResults: { spf: string; dkim: string; dmarc: string };
  authBoundaryNote: string;
  attachments: Array<{ filename: string; contentType?: string; sizeBytes?: number; sha256?: string; riskyExtension: boolean }>;
  urls: string[];
  cues: string[];
};

export default function InvestigatePage() {
  const [input, setInput] = useState('');
  const [sender, setSender] = useState('');
  const [emlInfo, setEmlInfo] = useState<EmlSummary | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<Analysis | null>(null);
  const resultRef = useRef<HTMLElement | null>(null);
  // Bring a new result into view when it lands below the fold (phones); instant under reduced motion.
  useEffect(() => {
    const el = resultRef.current;
    if (!result || !el) return;
    const box = el.getBoundingClientRect();
    if (box.top >= 0 && box.top < window.innerHeight * 0.6) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    el.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
  }, [result]);
  const [caseTenantId, setCaseTenantId] = useState('');
  const [caseOptions, setCaseOptions] = useState<Array<{ id: string; title: string; status: string }>>([]);
  const [selectedCaseId, setSelectedCaseId] = useState('');
  const [casesLoading, setCasesLoading] = useState(false);
  const [savingCase, setSavingCase] = useState(false);
  const [saveCaseError, setSaveCaseError] = useState('');
  const [savedCaseId, setSavedCaseId] = useState('');

  useEffect(() => {
    if (!result) return;
    let cancelled = false;
    setCasesLoading(true);
    setSaveCaseError('');
    void (async () => {
      try {
        const tenants = await listMyTenants();
        if (cancelled) return;
        const active = getActiveTenant();
        const chosenTenant = (active && tenants.some((t) => t.id === active) ? active : tenants[0]?.id) || '';
        setCaseTenantId(chosenTenant);
        if (!chosenTenant) {
          setCaseOptions([]);
          setSelectedCaseId('');
          return;
        }
        const cases = (await listCases(chosenTenant)) as Array<{ id: string; title: string; status: string }>;
        if (cancelled) return;
        setCaseOptions(cases);
        setSelectedCaseId((prev) => (prev && cases.some((c: { id: string }) => c.id === prev) ? prev : cases[0]?.id || ''));
      } catch (err) {
        if (!cancelled) setSaveCaseError(err instanceof Error ? err.message : 'Unable to load FIRSTLIGHT cases.');
      } finally {
        if (!cancelled) setCasesLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [result]);

  async function saveToCase() {
    if (!result || !caseTenantId || !selectedCaseId || savingCase) return;
    setSavingCase(true);
    setSaveCaseError('');
    setSavedCaseId('');
    try {
      const session = await getSession();
      const lines = [
        `[Investigate] ${result.threat_category} (Risk ${result.risk_score}/100 · Model: ${result.model})`,
        `Summary: ${result.summary}`,
      ];
      if (result.key_indicators.length > 0) {
        lines.push(`Key indicators: ${result.key_indicators.slice(0, 6).join('; ')}`);
      }
      if (result.deterministic_signals.length > 0) {
        lines.push(`Deterministic signals: ${result.deterministic_signals.slice(0, 6).join('; ')}`);
      }
      if (emlInfo) {
        lines.push(`EML headers: From=${emlInfo.from || '(unknown)'}, Subject=${emlInfo.subject || '(none)'}, SPF=${emlInfo.authResults.spf}, DKIM=${emlInfo.authResults.dkim}, DMARC=${emlInfo.authResults.dmarc}`);
      }
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (session?.access_token) headers.Authorization = `Bearer ${session.access_token}`;
      const res = await fetch('/api/cases/notes', {
        method: 'POST',
        headers,
        cache: 'no-store',
        body: JSON.stringify({
          tenant_id: caseTenantId,
          case_id: selectedCaseId,
          body: lines.join('\n'),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `Failed to save note (${res.status})`);
      }
      setSavedCaseId(selectedCaseId);
    } catch (err) {
      setSaveCaseError(err instanceof Error ? err.message : 'Unable to save analysis to case.');
    } finally {
      setSavingCase(false);
    }
  }

  async function loadEmlFile(file: File | null) {
    if (!file) return;
    setError('');
    setResult(null);
    setEmlInfo(null);
    const isMsg = /\.msg$/i.test(file.name) || file.type === 'application/vnd.ms-outlook';
    if (file.size > (isMsg ? MAX_MSG_BYTES : MAX_EML_BYTES)) {
      setError(isMsg ? 'Outlook .msg files must be 10 MB or smaller.' : 'EML files must be 256 KiB or smaller.');
      return;
    }
    let parsed;
    try {
      if (isMsg) {
        // The .msg reader is downloaded only when a .msg file is chosen.
        const { parseMsgWithHashes } = await import('../../lib/msg-parser.mjs');
        parsed = await parseMsgWithHashes(await file.arrayBuffer());
      } else {
        parsed = await parseEmlWithHashes(await file.text());
      }
    } catch {
      setError('Could not read the email file.');
      return;
    }
    if (!parsed.ok || !('from' in parsed)) {
      setError(('error' in parsed && parsed.error) || 'Could not parse the email file.');
      return;
    }
    setEmlInfo({
      sourceFormat: isMsg ? 'msg' : 'eml',
      headerChecks: (parsed.headerChecks as HeaderChecks | undefined) ?? null,
      from: parsed.from || '',
      replyTo: parsed.replyTo || '',
      subject: parsed.subject || '',
      replyToMismatch: Boolean(parsed.replyToMismatch),
      authResults: parsed.authResults || { spf: 'unknown', dkim: 'unknown', dmarc: 'unknown' },
      authBoundaryNote: parsed.authBoundaryNote || '',
      attachments: parsed.attachments || [],
      urls: parsed.urls || [],
      cues: parsed.cues || [],
    });
    setInput(parsed.bodyText || '');
  }

  async function run() {
    const trimmed = input.trim();
    setError('');
    setResult(null);
    if (!trimmed) {
      setError('Add a suspicious URL or message before starting the analysis.');
      return;
    }

    setBusy(true);
    try {
      // Analysed in this browser; the text is not sent anywhere.
      const { analyzeInBrowser } = await import('../../lib/analyze-in-browser.mjs');
      const data: unknown = await analyzeInBrowser(trimmed, { sender });
      if (!data || typeof data !== 'object') {
        throw new Error('The checker returned an unreadable result. Please retry.');
      }
      const candidate = data as Partial<Analysis>;
      if (
        typeof candidate.threat_category !== 'string' ||
        typeof candidate.risk_score !== 'number' ||
        typeof candidate.summary !== 'string' ||
        !Array.isArray(candidate.key_indicators) ||
        !Array.isArray(candidate.recommendations) ||
        !Array.isArray(candidate.limitations) ||
        !Array.isArray(candidate.deterministic_signals) ||
        typeof candidate.model !== 'string' ||
        typeof candidate.notice !== 'string' ||
        (candidate.model_suggestions !== undefined && (!candidate.model_suggestions || typeof candidate.model_suggestions !== 'object' || typeof candidate.model_suggestions.summary !== 'string' || !Array.isArray(candidate.model_suggestions.key_indicators) || !Array.isArray(candidate.model_suggestions.recommendations) || candidate.model_suggestions.verification_status !== 'unverified' || typeof candidate.model_suggestions.model !== 'string')) ||
        (candidate.threat_intel !== undefined && (!candidate.threat_intel || typeof candidate.threat_intel !== 'object' || typeof candidate.threat_intel.status !== 'string' || typeof candidate.threat_intel.detail !== 'string')) ||
        (candidate.ip_threat_intel !== undefined && (!candidate.ip_threat_intel || typeof candidate.ip_threat_intel !== 'object' || typeof candidate.ip_threat_intel.status !== 'string' || typeof candidate.ip_threat_intel.detail !== 'string'))
      ) {
        throw new Error('The checker returned an incomplete result. Please retry.');
      }
      const verifiedResult = candidate as Analysis;
      setResult(verifiedResult);
      // Session-only snapshot: never persist the submitted source text.
      try {
        window.sessionStorage.setItem(LAST_ANALYSIS_KEY, JSON.stringify({
          schema_version: 1,
          created_at: new Date().toISOString(),
          // Keep model-generated suggestions out of the session snapshot.
          analysis: { ...verifiedResult, model_suggestions: undefined },
        }));
      } catch {
        // Keep the analysis usable if browser storage is blocked or full.
      }
      // Classroom summary input: category, score and time only, never the content.
      try {
        const log = parseLog(window.sessionStorage.getItem(SESSION_LOG_KEY));
        window.sessionStorage.setItem(SESSION_LOG_KEY, JSON.stringify(
          appendEntry(log, { category: verifiedResult.threat_category, score: verifiedResult.risk_score })));
      } catch {
        // The session log is optional; analysis must never depend on it.
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not complete analysis.');
    } finally {
      setBusy(false);
    }
  }

  // One entry per kind of warning sign, even when a rule matched several times.
  const signs = (result?.evidence ?? []).filter((sign, index, all) => all.findIndex(other => other.label === sign.label) === index);

  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Investigate</div>
        <h1>Start with the evidence.</h1>
        <p className="lead">Paste a suspicious message, email or link to see the warning signs behind it.</p>
        <section className="form-panel" aria-labelledby="investigation-title">
          <h2 id="investigation-title">New investigation</h2>
          <p className="field-note">Your text is never sent to an outside AI or reputation service.</p>
          <label htmlFor="content">Suspicious URL or message</label>
          <textarea id="content" value={input} onChange={event => { setInput(event.target.value); setError(''); setResult(null); }}
            onKeyDown={event => { if (event.key === 'Enter' && (event.ctrlKey || event.metaKey) && !busy && input.trim()) { event.preventDefault(); void run(); } }}
            maxLength={12000} placeholder="Paste a suspicious URL or message here…" aria-describedby="content-hint" />
          <label htmlFor="sender">Sender (optional)</label>
          <input id="sender" type="text" value={sender} maxLength={40} autoComplete="off" spellCheck={false}
            onChange={event => { setSender(event.target.value); setResult(null); }}
            placeholder="AD-HDFCBK-S or a phone number" aria-describedby="sender-hint" />
          <p className="hint" id="sender-hint">For an SMS, copy who it is from as your phone shows it.</p>
          <label htmlFor="eml-file">Or upload an email (.eml or .msg)</label>
          <input id="eml-file" type="file" accept=".eml,.msg,message/rfc822,application/vnd.ms-outlook" disabled={busy} onChange={event => void loadEmlFile(event.target.files?.[0] ?? null)} />
          {emlInfo && (
            <div className="notice-panel" aria-label="Parsed email headers">
              <strong>Email headers</strong>
              <p className="hint">From: {emlInfo.from || 'Missing'} · Reply-To: {emlInfo.replyTo || 'None'} · SPF: {emlInfo.authResults.spf} · DKIM: {emlInfo.authResults.dkim} · DMARC: {emlInfo.authResults.dmarc}</p>
              {emlInfo.authBoundaryNote && <p className="hint">{emlInfo.authBoundaryNote}</p>}
              {emlInfo.attachments.length > 0 && <p className="hint">Attachments ({emlInfo.attachments.length}): {emlInfo.attachments.map(a => `${a.filename}${a.riskyExtension ? ' (risky file type)' : ''}${a.sha256 ? ` (${a.sha256.slice(0, 12)}…)` : ''}`).join(', ')}</p>}
              {emlInfo.cues.length > 0 && <ul className="result-list">{emlInfo.cues.map((c, i) => <li key={i}>{c}</li>)}</ul>}
              {emlInfo.headerChecks && <EmailHeaderDetails checks={emlInfo.headerChecks} />}
              {emlInfo.urls.length > 0 && <p className="hint">Extracted URLs ({emlInfo.urls.length}): {emlInfo.urls.slice(0, 5).join(', ')}</p>}
            </div>
          )}
          <div className="form-bottom">
            <span className="hint" id="content-hint" aria-live="polite">{input.length.toLocaleString()} / 12,000 characters · Ctrl+Enter to analyze</span>
            <div className="form-actions">
              <button type="button" className="btn btn-secondary" onClick={() => { setInput(''); setSender(''); setEmlInfo(null); setError(''); setResult(null); }} disabled={busy || (!input && !sender && !emlInfo)}>
                Clear
              </button>
              <button type="button" className="btn btn-primary" onClick={run} disabled={busy || !input.trim()}>
                {busy ? 'Analyzing…' : 'Analyze content →'}
              </button>
            </div>
          </div>
          {busy && <div className="analysis-progress" aria-label="Analysis in progress"><LatticeLoader status="working" label="Analyzing" pattern="orbit" grid={3} color="#c4b5fd" showTimer /><ThoughtLine label="Reviewing submitted content" doneLabel="Analysis complete" steps={["Reading the text", "Checking for warning signs"]} working={busy} color="#c4b5fd" fontSize={13} shimmer /></div>}
          {error && <p className="error-message" role="alert">{error}</p>}
          {result && <section ref={resultRef} className="analysis-result" aria-live="polite" aria-labelledby="analysis-result-title">
            <div className="result-top">
              <span className="pill">{result.threat_category}</span>
              <strong id="analysis-result-title">Triage score: {result.risk_score}/100</strong>
            </div>
            <div className="risk-meter-track" role="meter" aria-label="Triage score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.max(0, Math.min(100, result.risk_score))}>
              <span className="risk-meter-fill" style={{ width: Math.max(0, Math.min(100, result.risk_score)) + '%' }} />
            </div>
            <p>{result.summary}</p>
            {result.model_suggestions && <div className="notice-panel" aria-label="Unverified local-model suggestions">
              <h3>Unverified local-model suggestions</h3>
              <p>These suggestions come from this site’s private AI model and are not verified findings. The warning signs, summary and next steps above take priority.</p>
              <p>{result.model_suggestions.summary}</p>
              {result.model_suggestions.key_indicators.length > 0 && <ul>{result.model_suggestions.key_indicators.map((item, index) => <li key={'model-indicator-' + index}>{item}</li>)}</ul>}
              {result.model_suggestions.recommendations.length > 0 && <ul>{result.model_suggestions.recommendations.map((item, index) => <li key={'model-recommendation-' + index}>{item}</li>)}</ul>}
              <p className="hint">Source: {result.model_suggestions.model} · Status: unverified</p>
            </div>}
            {result.threat_intel && result.threat_intel.status !== 'not_configured' && <div className="notice-panel" aria-label="Known-bad list check">
              <h3>Known-bad list check</h3>
              <p><strong>Status: {result.threat_intel.status.replace(/_/g, ' ')}</strong> — {result.threat_intel.detail}</p>
              {result.local_ioc_cache && <p className="hint">{result.local_ioc_cache.fresh_sources} fresh source(s) · {result.local_ioc_cache.stale_sources} stale source(s)</p>}
              {result.local_ioc_cache?.matches.map((match, index) => <div className="evidence" key={match.source_id + ':' + match.type + ':' + index}>
                <div className="evidence-icon" aria-hidden="true">!</div>
                <div className="evidence-copy">
                  <strong>{match.source} · {match.type} match</strong>
                  <small>Indicator: {match.evidence} · Version: {match.source_version} · Last sync: {match.last_successful_sync}</small>
                  <small>License: {match.source_license} · Source: {match.source_url}</small>
                </div>
              </div>)}
            </div>}
            <h3>Warning signs</h3>
            {signs.length > 0
              ? <ul className="result-list">{signs.map(sign => <li key={sign.label}><strong>{sign.label}</strong><p>{sign.explanation}</p></li>)}</ul>
              : <p>None of the checks flagged this content. That does not mean it is safe.</p>}
            {result.recommendations.length > 0 && <><h3>What to do</h3>
              <ul>{result.recommendations.map((item, index) => <li key={index}>{item}</li>)}</ul></>}
            {shouldOfferReport(result.threat_category) && <ReportIt idPrefix="investigate" summary={buildReportSummary({ kind: 'message', content: input, verdict: result.threat_category, signs: signs.map(sign => sign.label) })} />}
            <ResultFeedback idPrefix="investigate" verdict={result.threat_category} score={result.risk_score}
              signs={signs.map(sign => sign.label)} text={input} sender={sender} />
            {result.limitations.length > 0 && <details className="result-details">
              <summary>About this result</summary>
              <ul>
                <li>The triage score reflects how many warning signs were found and how serious they are. It is not a probability or a verdict.</li>
                {result.limitations.map((item, index) => <li key={index}>{item}</li>)}
              </ul>
            </details>}

            <section className="result-save" aria-labelledby="save-case-title">
              <h3 id="save-case-title">Save to a case</h3>
              {casesLoading ? (
                <p className="hint">Loading cases…</p>
              ) : caseOptions.length > 0 ? (
                <div className="actions">
                  <label htmlFor="investigate-case-select" className="field-label">Case</label>
                  <select id="investigate-case-select" value={selectedCaseId}
                    onChange={(e) => { setSelectedCaseId(e.target.value); setSavedCaseId(''); }}>
                    {caseOptions.map((c) => <option key={c.id} value={c.id}>{c.title} ({c.status})</option>)}
                  </select>
                  <button type="button" className="btn btn-secondary" disabled={savingCase || !selectedCaseId} onClick={saveToCase}>
                    {savingCase ? 'Saving…' : 'Save note to case'}
                  </button>
                  {savedCaseId && (
                    <span className="hint" role="status">
                      Saved. <Link href={`/firstlight?case_id=${encodeURIComponent(savedCaseId)}`}>Open in FIRSTLIGHT</Link>
                    </span>
                  )}
                </div>
              ) : (
                <p className="hint">No cases yet. <Link href="/cases">Create a case</Link> to keep this result.</p>
              )}
              {saveCaseError && <p className="error-message" role="alert">{saveCaseError}</p>}
            </section>
          </section>}
        </section>
      </div>
    </main>
  );
}

function EmailHeaderDetails({ checks }: { checks: HeaderChecks }) {
  const { received, arc, identity, findings } = checks;
  const others = identity.filter(row => row.field !== 'From' && row.domain);
  return (
    <>
      {findings.length > 0 && <>
        <strong>Header checks</strong>
        <ul className="result-list">{findings.map((f, i) => <li key={f.id + i}><strong>{f.label}</strong> ({f.severity}) · {f.evidence}<p>{f.note}</p></li>)}</ul>
        <p className="hint">Review signals, not proof.</p>
      </>}
      <p className="hint">
        Sender match: {others.length ? others.map(row => `${row.field} ${row.matchesFrom === false ? 'differs' : 'matches'}`).join(' · ') : 'only From present'}
        {' · '}ARC: {arc.present ? `${arc.sets} set(s), chain ${arc.chain}` : 'none'}
        {received.firstExternal && <> · First outside server: {received.firstExternal.ip}{received.firstExternal.host ? ` (${received.firstExternal.host})` : ''}</>}
      </p>
      {received.hops.length > 0 && <details className="result-details">
        <summary>Mail route ({received.hops.length} hop{received.hops.length === 1 ? '' : 's'}, oldest first)</summary>
        <table className="hop-table">
          <thead><tr><th scope="col">#</th><th scope="col">From</th><th scope="col">IP</th><th scope="col">By</th><th scope="col">Time (UTC)</th><th scope="col">Gap</th></tr></thead>
          <tbody>{received.hops.map(hop => {
            const flagged = hop.heloMismatch || received.outOfOrder.includes(hop.index) || received.largeGaps.includes(hop.index);
            return <tr key={hop.index}>
              <td>{hop.index}{flagged ? ' !' : ''}</td>
              <td>{hop.helo || hop.from || '?'}{hop.rdns && hop.rdns !== hop.helo ? ` (${hop.rdns})` : ''}</td>
              <td>{hop.ip || '?'}</td>
              <td>{hop.by || '?'}</td>
              <td>{hop.time ? hop.time.replace('T', ' ').slice(0, 19) : '?'}</td>
              <td>{formatGap(hop.gapSeconds)}</td>
            </tr>;
          })}</tbody>
        </table>
      </details>}
    </>
  );
}
