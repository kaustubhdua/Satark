import type { Metadata } from 'next';
import SiteHeader from '../site-header';

export const metadata: Metadata = {
  title: 'Plans',
  description: 'Use SATARK free in your browser, ask for a shared team workspace, or run the open-source code yourself.',
  alternates: { canonical: '/plans' },
};

const CONTACT = (process.env.NEXT_PUBLIC_SATARK_CONTACT_EMAIL || '').trim();
const REPO_URL = 'https://github.com/kaustubhdua/Satark';

function mailto(subject: string) {
  return `mailto:${CONTACT}?subject=${encodeURIComponent(subject)}`;
}

function Ask({ subject, label }: { subject: string; label: string }) {
  if (!CONTACT) return <p className="sales-note">Contact address not set on this deployment yet, so there is no request link here.</p>;
  return <a className="btn btn-primary" href={mailto(subject)}>{label}</a>;
}

export default function PlansPage() {
  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage sales-page" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Plans</div>
        <h1>Pick how you want to use SATARK.</h1>
        <p className="lead">Three plain options. Prices for the team workspace will be announced; nothing here is for sale yet.</p>

        <div className="sales-grid">
          <section className="info-panel sales-plan" aria-labelledby="plan-free">
            <div className="sales-tag">Open now</div>
            <h2 id="plan-free">Free</h2>
            <p>Every browser check, with nothing uploaded.</p>
            <ul>
              <li>Messages, emails, links, QR codes, images, documents and video frames.</li>
              <li>Files and text stay on your device. No account needed.</li>
              <li>Cases and notes you keep without signing in live in this browser only; you can export or delete them.</li>
            </ul>
            <div className="actions"><a className="btn btn-primary" href="/investigate">Start a check</a></div>
          </section>

          <section className="info-panel sales-plan" aria-labelledby="plan-team">
            <div className="sales-tag">Request access</div>
            <h2 id="plan-team">Team workspace</h2>
            <p>For a group that investigates together.</p>
            <ul>
              <li>Shared cases and notes, kept per workspace.</li>
              <li>FIRSTLIGHT incident investigation: import logs and evidence and get findings and a timeline.</li>
              <li>An audit trail of actions taken in the workspace.</li>
              <li>Sealed reports with a fingerprint checked each time they are opened.</li>
            </ul>
            <p>Prices will be announced. Ask now and we will tell you when they are set.</p>
            <div className="actions"><Ask subject="SATARK team workspace access" label="Request access by email" /></div>
          </section>

          <section className="info-panel sales-plan" aria-labelledby="plan-self">
            <div className="sales-tag">Run it yourself</div>
            <h2 id="plan-self">Self-hosted</h2>
            <p>The source code is open under the GNU Affero General Public License v3 (AGPL).</p>
            <ul>
              <li>Read it, run it on your own servers and change it.</li>
              <li>Your data stays on systems you control.</li>
              <li>You look after updates, backups and security yourself.</li>
            </ul>
            <div className="actions"><a className="btn btn-secondary" href={REPO_URL}>View the source</a></div>
          </section>
        </div>

        <section className="info-panel" aria-labelledby="plans-agpl">
          <h2 id="plans-agpl">About the licence</h2>
          <p>AGPL means you may use and change SATARK freely. If you run a modified version as a service that other people use over a network, you must offer those people the source code of your version. The licence covers SATARK’s own code; datasets and third-party components keep their own licences, listed in the repository’s NOTICE file. The software comes without warranty. We do not describe any other licence terms here, so ask us if you need something different.</p>
          <p>Not sure which fits? <a href="/accuracy">Read how accurate the checks are</a> before you decide, and see the <a href="/privacy">privacy policy</a> for what the hosted service stores.</p>
          <div className="actions"><Ask subject="Question about SATARK plans" label="Ask a question by email" /></div>
        </section>
      </div>
    </main>
  );
}
