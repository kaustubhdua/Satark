import SiteHeader from '../site-header';

const capabilities = [
  { id: 'text', title: 'Message & link check', detail: 'Paste a message, email or link and see each warning sign in plain words. Works with SMS sender IDs and .eml or Outlook .msg files.', href: '/investigate', action: 'Check a message' },
  { id: 'url', title: 'Link inspector', detail: 'Take a link apart and catch lookalike and borrowed-brand domains. The page itself is never opened.', href: '/url', action: 'Inspect a link' },
  { id: 'image', title: 'Image check', detail: 'Metadata, a fingerprint and a signal for AI-generated pictures. A signal, not a deepfake verdict.', href: '/image-review', action: 'Check an image' },
  { id: 'qr', title: 'QR code decoder', detail: 'See what a QR code holds before your phone acts on it. UPI payment QRs show who you would pay and how much.', href: '/qr', action: 'Decode a QR code' },
  { id: 'pdf', title: 'Document review', detail: 'Extract text, flag pressure and payment requests, and list links, scripts and launch actions. Optional English OCR covers up to 10 low-text pages per run.', href: '/pdf-review', action: 'Review a document' },
  { id: 'video', title: 'Video frames', detail: 'Sample six frames from an MP4 or WebM clip and score each for AI generation. It does not analyze audio.', href: '/media-review', action: 'Open video frames' },
  { id: 'causal', title: 'Attack trace and script check', detail: 'Trace which program did what from process, file and network events, and see what a shell script would do before you run it. Nothing is uploaded or run.', href: '/causal', action: 'Trace an attack' },
  { id: 'firstlight', title: 'FIRSTLIGHT incident investigation', detail: 'Import logs and evidence, verify nothing changed, and get findings, a timeline and a sealed report. Response actions stay off until an admin enables them.', href: '/firstlight', action: 'Open FIRSTLIGHT' },
  { id: 'cases', title: 'Cases', detail: 'Track cases with notes, evidence, status and severity. Back up or restore everything.', href: '/cases', action: 'Open cases' },
  { id: 'reports', title: 'Reports', detail: 'Readable PDF, TXT and JSON reports with a fingerprint checked every time they are opened.', href: '/reports', action: 'Open reports' },
  { id: 'learn', title: 'Security training', detail: 'Short lessons, a 100-level Scam Challenge and a Classroom mode for groups.', href: '/learn', action: 'Start learning' },
];

export default function ToolsPage() {
  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage" id="main-content" tabIndex={-1}>
        <div className="eyebrow">All tools</div>
        <h1>Every tool, and what it can tell you.</h1>
        <p className="lead">Everything SATARK can check, and where each check stops.</p>
        <div className="workspace-grid capability-grid">
          {capabilities.map((item) => (
            <article className="workspace-card" id={item.id} key={item.id}>
              <h2>{item.title}</h2>
              <p>{item.detail}</p>
              <a className="btn btn-secondary" href={item.href}>{item.action} <span aria-hidden="true">→</span></a>
            </article>
          ))}
        </div>
      </div>
    </main>
  );
}
