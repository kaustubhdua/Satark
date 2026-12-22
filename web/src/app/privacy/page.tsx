import SiteHeader from '../site-header';
import { LEGAL_UPDATED, CONTACT_EMAIL, contactLabel, operatorLabel } from '../../lib/legal.mjs';

export const metadata = { title: 'Privacy policy' };

export default function PrivacyPage() {
  const contact = CONTACT_EMAIL ? <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a> : contactLabel();
  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage legal-page" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Privacy</div>
        <h1>Privacy policy.</h1>
        <p className="lead">Last updated {LEGAL_UPDATED}. This service is run by {operatorLabel()}.</p>

        <section aria-labelledby="privacy-browser">
          <h2 id="privacy-browser">Checks that stay in your browser</h2>
          <p>Message, link, QR, image, document and video checks run inside your browser. The text and files you check are not uploaded to SATARK or sent to any outside AI or reputation service. Cases and notes you keep without signing in are stored in this browser only, and you can export or delete them from the Cases page. If you mark a result as wrong, that report is also kept only in this browser; the message text is included only when you tick the box for it, and you choose whether to download and send it.</p>
        </section>

        <section aria-labelledby="privacy-survey">
          <h2 id="privacy-survey">The one check that contacts a site for you</h2>
          <p>On the Link inspector, the button <strong>Open and inspect the page</strong> is optional and only runs when you press it. It sends the link you typed to SATARK’s server, which visits it once (no scripts are run, no cookies are kept, nothing is downloaded to you or stored) and sends back a report. The site you checked will see a visit from SATARK’s server. SATARK does not keep the link, the page or the report; only a request count tied to your network address is kept for a minute to stop abuse. Do not use it on links that contain private information. The operator can switch this feature off.</p>
        </section>

        <section aria-labelledby="privacy-account">
          <h2 id="privacy-account">If you use a SATARK account</h2>
          <p>When you sign in to the hosted service, we store:</p>
          <ul>
            <li>your account: email address, a salted hash of your password, your workspace and role;</li>
            <li>a sign-in session, kept in a secure, HTTP-only cookie named <code>satark_session</code>;</li>
            <li>the cases, notes, evidence files and reports you or your team save;</li>
            <li>an audit trail of actions taken in the workspace, so changes can be traced.</li>
          </ul>
          <p>Each workspace sees only its own cases. We use this data only to provide the service, keep it secure and meet legal duties. We do not sell it or use it for advertising, and the site has no advertising or tracking scripts.</p>
        </section>

        <section aria-labelledby="privacy-firstlight">
          <h2 id="privacy-firstlight">FIRSTLIGHT and the sensor</h2>
          <p>Logs and evidence imported into FIRSTLIGHT, and events sent by the SATARK sensor, can contain personal data about people on your systems. Your organisation decides what to import and is responsible for having a lawful reason to process it; we process it on your organisation’s instructions.</p>
        </section>

        <section aria-labelledby="privacy-rights">
          <h2 id="privacy-rights">Keeping, deleting and your rights</h2>
          <p>Workspace data is kept until it is deleted by the workspace or the account is closed, then removed from backups as they expire. Under India’s Digital Personal Data Protection Act, 2023 you can ask to see, correct or erase your personal data, withdraw consent, and raise a grievance. Contact {contact}. If we cannot resolve a grievance, you can complain to the Data Protection Board of India.</p>
        </section>

        <section aria-labelledby="privacy-changes">
          <h2 id="privacy-changes">Changes</h2>
          <p>We will update this page and its date when this policy changes, and tell account holders about significant changes.</p>
        </section>
      </div>
    </main>
  );
}
