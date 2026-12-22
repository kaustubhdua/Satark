'use client';

import SiteHeader from '../site-header';
import ReportIt from '../../components/report-it';
import { useState } from 'react';
import { formatInr, inspectUpi, isUpiUri, presetAmount } from '../../lib/upi.mjs';
import { buildReportSummary, shouldOfferReport } from '../../lib/report-summary.mjs';

const MAX_FILE_BYTES = 10 * 1024 * 1024;
const MAX_PIXELS = 12_000_000;

type DetectedBarcode = { rawValue: string; format?: string };
type BarcodeDetectorLike = { detect(source: ImageBitmap): Promise<DetectedBarcode[]> };
type BarcodeDetectorConstructor = new (options?: { formats?: string[] }) => BarcodeDetectorLike;
type LocalAnalysis = {
  threat_category: string;
  risk_score: number;
  summary: string;
  key_indicators: string[];
  recommendations: string[];
  limitations: string[];
  notice: string;
  model: string;
};

function getDetector(): BarcodeDetectorConstructor | null {
  const browserWindow = window as Window & { BarcodeDetector?: BarcodeDetectorConstructor };
  return browserWindow.BarcodeDetector ?? null;
}

function classifyPayload(value: string) {
  if (isUpiUri(value)) {
    return { kind: 'UPI payment', isWebUrl: false, note: 'Read locally. SATARK did not open your UPI app.' };
  }
  try {
    const parsed = new URL(value);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return { kind: 'URL', isWebUrl: true, note: 'Destination decoded only. The local analysis below inspects the URL text; it does not visit the destination.' };
    }
    return { kind: 'Non-web URI', isWebUrl: false, note: 'Do not open this value unless you understand its scheme and trust its source.' };
  } catch {
    return { kind: 'Text payload', isWebUrl: false, note: 'This QR code contains text rather than a directly recognized HTTP/HTTPS URL.' };
  }
}

export default function QrPage() {
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [analyzingPayload, setAnalyzingPayload] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [analysisError, setAnalysisError] = useState('');
  const [payloads, setPayloads] = useState<string[]>([]);
  const [analyses, setAnalyses] = useState<Record<string, LocalAnalysis>>({});
  const [notice, setNotice] = useState('');
  const [copyNotice, setCopyNotice] = useState('');

  async function decode() {
    setError('');
    setAnalysisError('');
    setNotice('');
    setPayloads([]);
    setAnalyses({});
    if (!file) { setError('Choose a QR-code image first.'); return; }
    if (file.size > MAX_FILE_BYTES) { setError('Image exceeds the 10 MiB processing limit.'); return; }
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) { setError('Use a JPEG, PNG or WebP image.'); return; }
    const Detector = getDetector();

    setBusy(true);
    let bitmap: ImageBitmap | null = null;
    try {
      bitmap = await createImageBitmap(file);
      if (bitmap.width * bitmap.height > MAX_PIXELS) throw new Error('Image dimensions exceed the 12-million-pixel processing limit.');

      let values: string[] = [];
      let usedFallback = false;
      if (Detector) {
        try {
          const detector = new Detector({ formats: ['qr_code'] });
          const results = await detector.detect(bitmap);
          values = results.map(item => item.rawValue.trim()).filter(Boolean);
        } catch {
          // Native decoding differs across browsers and image formats. Fall through
          // to the bundled decoder instead of making browser support a hard blocker.
          usedFallback = true;
        }
      } else {
        usedFallback = true;
      }

      if (!values.length) {
        usedFallback = true;
        const canvas = document.createElement('canvas');
        canvas.width = bitmap.width;
        canvas.height = bitmap.height;
        const context = canvas.getContext('2d', { willReadFrequently: true });
        if (!context) throw new Error('This browser could not prepare the image for local decoding.');
        context.drawImage(bitmap, 0, 0);
        const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
        const { default: jsQR } = await import('jsqr');
        const fallback = jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: 'attemptBoth' });
        values = fallback?.data.trim() ? [fallback.data.trim()] : [];
        canvas.width = 0;
        canvas.height = 0;
      }

      values = [...new Set(values.filter(Boolean))];
      if (!values.length) setNotice('No QR payload was decoded. This does not mean the image or any embedded destination is safe.');
      else {
        setPayloads(values);
        setNotice(usedFallback
          ? 'Decoded locally with the bundled cross-browser decoder. SATARK did not upload the image or open the payload.'
          : 'Decoded locally with the browser decoder. SATARK did not upload the image or open the payload.');
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not decode this image.');
    } finally {
      bitmap?.close();
      setBusy(false);
    }
  }

  async function copyPayload(payload: string) {
    setCopyNotice('');
    try {
      if (!navigator.clipboard?.writeText) throw new Error('Clipboard access is unavailable in this browser.');
      await navigator.clipboard.writeText(payload);
      setCopyNotice('Payload copied to clipboard.');
    } catch {
      setCopyNotice('Could not access the clipboard. Select and copy the payload text above instead.');
    }
  }

  async function analyzePayload(payload: string) {
    setAnalysisError('');
    setAnalyzingPayload(payload);
    try {
      // Analysed in this browser; the decoded code is not sent anywhere.
      const { analyzeInBrowser } = await import('../../lib/analyze-in-browser.mjs');
      const data: unknown = await analyzeInBrowser(payload);
      if (!data || typeof data !== 'object') throw new Error('The local analyzer returned an unreadable response.');
      const result = data as Partial<LocalAnalysis>;
      if (typeof result.threat_category !== 'string' || typeof result.risk_score !== 'number' ||
          typeof result.summary !== 'string' || !Array.isArray(result.key_indicators) ||
          !Array.isArray(result.recommendations) || !Array.isArray(result.limitations) ||
          typeof result.notice !== 'string' || typeof result.model !== 'string') {
        throw new Error('The local analyzer returned an incomplete result.');
      }
      setAnalyses(current => ({ ...current, [payload]: result as LocalAnalysis }));
    } catch (cause) {
      setAnalysisError(cause instanceof Error ? cause.message : 'Local analysis could not complete.');
    } finally {
      setAnalyzingPayload(null);
    }
  }

  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">QR investigation</div>
        <h1>Decode first. Inspect locally.</h1>
        <p className="lead">Scan or upload a QR code to see what it contains before your phone opens it.</p>
        <section className="panel" aria-labelledby="upload-heading">
          <div className="eyebrow">Local processing</div>
          <h2 id="upload-heading">Choose a QR-code image</h2>
          <p className="muted">JPEG, PNG or WebP, up to 10 MB.</p>
          <label className="field-label" htmlFor="qr-image">QR image</label>
          <input id="qr-image" type="file" accept="image/jpeg,image/png,image/webp" disabled={busy} onChange={(event) => { setFile(event.target.files?.[0] ?? null); setError(''); setAnalysisError(''); setNotice(''); setPayloads([]); setAnalyses({}); }} />
          {file && <p className="muted">{file.name} · {(file.size / 1024).toFixed(1)} KiB</p>}
          <div className="actions">
            <button className="btn btn-primary" type="button" disabled={busy || !file} onClick={decode}>{busy ? 'Decoding…' : 'Decode QR locally'}</button>
          </div>
          {error && <p role="alert" className="error-message">{error}</p>}
          {notice && <p role="status" className="notice">{notice}</p>}
        </section>
        {payloads.length > 0 && (
          <section className="panel" aria-labelledby="results-heading">
            <div className="eyebrow">Observations · not a verdict</div>
            <h2 id="results-heading">Decoded payloads</h2>
            {payloads.map((payload, index) => {
              const classification = classifyPayload(payload);
              const analysis = analyses[payload];
              const upi = classification.kind === 'UPI payment' ? inspectUpi(payload) : null;
              const upiAmount = upi ? presetAmount(upi.parsed) : null;
              const reportSummary = upi?.scamSigns
                ? buildReportSummary({
                  kind: 'qr', content: payload, verdict: 'Scam signs in UPI QR',
                  signs: upi.warnings.filter(warning => warning.severity === 'high').map(warning => warning.title),
                  upi: { address: upi.parsed.vpa?.address, name: upi.parsed.fields.pn, amount: upiAmount !== null ? formatInr(upiAmount) : undefined, note: upi.parsed.fields.tn },
                })
                : analysis && shouldOfferReport(analysis.threat_category)
                  ? buildReportSummary({ kind: 'qr', content: payload, verdict: analysis.threat_category, signs: analysis.key_indicators })
                  : '';
              return (
                <article className="workspace-card" key={payload + ':' + index}>
                  <h3>Payload {index + 1} · {classification.kind}</h3>
                  <pre className="code-output">{payload}</pre>
                  <p>{classification.note}</p>
                  <div className="actions">
                    <button className="btn btn-secondary" type="button" onClick={() => { void copyPayload(payload); }}>Copy payload</button>
                    {classification.isWebUrl && <button className="btn btn-primary" type="button" disabled={analyzingPayload !== null} onClick={() => { void analyzePayload(payload); }}>{analyzingPayload === payload ? 'Inspecting locally…' : analysis ? 'Run local inspection again' : 'Inspect URL locally'}</button>}
                  </div>
                  {upi && <section className="analysis-result upi-result" aria-label="UPI payment details">
                    <dl className="upi-fields">
                      <dt>Pays to (UPI ID)</dt><dd>{upi.parsed.vpa?.address || upi.parsed.fields.pa || 'Missing'}</dd>
                      <dt>Payee name</dt><dd>{upi.parsed.fields.pn || 'Not given'}</dd>
                      <dt>Amount</dt><dd>{upiAmount !== null ? formatInr(upiAmount) : 'Not set'}</dd>
                      <dt>Note</dt><dd>{upi.parsed.fields.tn || 'None'}</dd>
                      {upi.parsed.fields.mc && <><dt>Merchant code</dt><dd>{upi.parsed.fields.mc}</dd></>}
                      {upi.parsed.fields.tr && <><dt>Reference</dt><dd>{upi.parsed.fields.tr}</dd></>}
                      {upi.parsed.fields.url && <><dt>Link in QR</dt><dd>{upi.parsed.fields.url}</dd></>}
                    </dl>
                    <h4>Warning signs</h4>
                    <ul className="result-list">{upi.warnings.map(warning => <li key={warning.id} data-severity={warning.severity}><strong>{warning.title}</strong><p>{warning.detail}</p></li>)}</ul>
                    <p className="hint">Fewer warnings does not mean safe. Pay only people you know.</p>
                  </section>}
                  {reportSummary && <ReportIt summary={reportSummary} idPrefix={'qr-' + index} />}
                  {copyNotice && <p role="status" className="export-feedback">{copyNotice}</p>}
                  {analysisError && analyzingPayload === null && <p role="alert" className="error-message">{analysisError}</p>}
                  {analysis && <section className="analysis-result" aria-live="polite" aria-label="Local URL inspection result">
                    <div className="result-top"><span className="pill">{analysis.threat_category}</span><strong>Triage score: {analysis.risk_score}/100</strong></div>
                    <p>{analysis.summary}</p>
                    <p className="field-note">{analysis.notice}</p>
                    <h4>Observed signals</h4>
                    {analysis.key_indicators.length ? <ul>{analysis.key_indicators.map((item, signalIndex) => <li key={signalIndex}>{item}</li>)}</ul> : <p>No configured signals detected. This is not evidence that the URL is safe.</p>}
                    <h4>Recommended next steps</h4>
                    <ul>{analysis.recommendations.map((item, recommendationIndex) => <li key={recommendationIndex}>{item}</li>)}</ul>
                    <details><summary>Method and limitations</summary><p>Analysis method: {analysis.model}. {analysis.limitations.join(' ')}</p></details>
                  </section>}
                </article>
              );
            })}
            <p className="muted">A decoded URL is never opened automatically. This inspection evaluates the URL as text; it does not fetch pages, resolve redirects, or check live reputation.</p>
          </section>
        )}
      </div>
    </main>
  );
}
