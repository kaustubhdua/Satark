import SiteHeader from '../site-header';

const capabilities = [
  { id: 'text', number: '01', title: 'Text & message triage', status: 'Available · works without a backend', detail: 'The Next.js API runs deterministic local checks and can optionally use a self-hosted Ollama model. Without a shared rate limiter it applies a per-instance limit.', href: '/investigate', action: 'Open investigation' },
  { id: 'url', number: '02', title: 'URL inspection', status: 'Available · local format review, destination never fetched', detail: 'Review URL structure in the browser: hostname, scheme, path, query keys and format-based cues. The destination is not visited, so reputation and page content are not assessed.', href: '/url', action: 'Open URL inspector' },
  { id: 'image', number: '03', title: 'Image metadata & integrity', status: 'Available · local inspection', detail: 'Inspect supported metadata and calculate a local SHA-256 fingerprint. This is not a deepfake verdict or a visual threat scan.', href: '/image-review', action: 'Open image review' },
  { id: 'qr', number: '04', title: 'QR-code investigation', status: 'Available · cross-browser local decoding; destination checks limited', detail: 'Decode QR payloads locally with the browser BarcodeDetector and bundled jsQR fallback. HTTP/HTTPS destination text can be submitted to SATARK analysis when you choose; the destination is never fetched or opened automatically.', href: '/qr', action: 'Open QR decoder' },
  { id: 'pdf', number: '05', title: 'PDF & text document review', status: 'Available · bounded local extraction and heuristics', detail: 'Extract selectable PDF text (up to 50 pages/15 MiB) and TXT, Markdown, CSV or LOG text (up to 2 MiB), fingerprint the source and review transparent local patterns. Optional English OCR covers up to 10 low-text pages per run; encrypted PDFs and Office files are not supported.', href: '/pdf-review', action: 'Open document review' },
  { id: 'video', number: '06', title: 'Video frame sampling', status: 'Available · browser-local sampling', detail: 'Read MP4/WebM metadata and sample up to six representative frames from clips up to 50 MiB/120 seconds. The workflow does not analyze audio, detect all edits or certify authenticity.', href: '/media-review', action: 'Open media review' },
  { id: 'intel', number: '07', title: 'Reputation lookups', status: 'Not included · by design', detail: 'SATARK never sends your links or files to outside reputation services. Its checks are structural and learned from public datasets, so a clean result never means safe.', href: '/investigate', action: 'Open triage' },
  { id: 'firstlight', number: '08', title: 'FIRSTLIGHT incident command', status: 'Available · runs in your browser; backend adds durable jobs', detail: 'Import logs or CSV evidence, verify SHA-256 seals, and run the versioned deterministic detection and correlation workflow to get findings, a timeline, gaps and a sealed report. Response simulation never executes real containment; live endpoint response is disabled by default and requires a separately approved, allowlisted lab.', href: '/firstlight', action: 'Open FIRSTLIGHT' },
  { id: 'cases', number: '09', title: 'Persistent case workspace', status: 'Available · stored in this browser, or on the self-hosted API', detail: 'Create cases, add notes, attach evidence, update status and severity, and back up or restore everything from “This device”. A connected self-hosted API adds accounts and shared, tenant-isolated storage.', href: '/cases', action: 'Open case workspace' },
  { id: 'reports', number: '10', title: 'Reports & saved cases', status: 'Available · direct PDF/TXT/JSON downloads', detail: 'Generate a readable PDF locally, or export notes/session findings as TXT/JSON. Authenticated case reports are retrieved only after the server verifies their SHA-256 digest. These are review records, not certified forensic reports.', href: '/reports', action: 'Open reports' },
  { id: 'learn', number: '11', title: 'Security learning', status: 'Available · educational only', detail: 'Academy lessons, a 100-level Scam Challenge of practice scenarios, and a Classroom session summary that stores counts only. Educational only; scenarios are practice material, not real incidents.', href: '/learn', action: 'Open learning' },
];

export default function ToolsPage() {
  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Capability directory</div>
        <h1>Every tool, with its real status.</h1>
        <p className="lead">Each entry states what you can open today, what runs locally in your browser, and what depends on a configured backend. Statuses describe implementation, not independent verification of every deployment.</p>
        <div className="workspace-grid capability-grid">
          {capabilities.map((item) => (
            <article className="workspace-card" id={item.id} key={item.id}>
              <h2>{item.title}</h2>
              <p className="status-line"><strong>{item.status}</strong></p>
              <p>{item.detail}</p>
              <a className="btn btn-secondary" href={item.href}>{item.action} <span aria-hidden="true">↗</span></a>
            </article>
          ))}
        </div>
      </div>
    </main>
  );
}
