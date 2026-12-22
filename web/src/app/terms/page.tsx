import SiteHeader from '../site-header';
import { LEGAL_UPDATED, CONTACT_EMAIL, contactLabel, operatorLabel } from '../../lib/legal.mjs';

export const metadata = { title: 'Terms of service' };

export default function TermsPage() {
  const contact = CONTACT_EMAIL ? <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a> : contactLabel();
  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage legal-page" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Terms</div>
        <h1>Terms of service.</h1>
        <p className="lead">Last updated {LEGAL_UPDATED}. These terms cover your use of this SATARK service, run by {operatorLabel()}.</p>

        <section aria-labelledby="terms-guidance">
          <h2 id="terms-guidance">Results are guidance</h2>
          <p>SATARK points out warning signs; it does not prove that something is safe or that it is a scam. A message with no warning signs can still be fraudulent. Before you pay, share a code or open a file, confirm with the sender through a channel you already trust. If you have lost money, call 1930 or report at cybercrime.gov.in straight away.</p>
        </section>

        <section aria-labelledby="terms-use">
          <h2 id="terms-use">Using the service</h2>
          <ul>
            <li>Only check, import or store content you are allowed to handle.</li>
            <li>Do not use SATARK to attack, monitor or deceive anyone, or to break the law.</li>
            <li>Keep your sign-in details private. You are responsible for what happens in your account.</li>
            <li>FIRSTLIGHT response actions change your machines. Only enable them for systems you manage, and review each action before approving it.</li>
          </ul>
        </section>

        <section aria-labelledby="terms-data">
          <h2 id="terms-data">Your content</h2>
          <p>You keep ownership of what you check and store. You let us host and process it only to run the service for you. How we handle personal data is described in the <a href="/privacy">privacy policy</a>.</p>
        </section>

        <section aria-labelledby="terms-liability">
          <h2 id="terms-liability">Availability and liability</h2>
          <p>The service is provided as it is. We work to keep it available and accurate but cannot promise it will be uninterrupted or catch every threat. To the extent the law allows, we are not liable for losses that come from relying on a result.</p>
        </section>

        <section aria-labelledby="terms-source">
          <h2 id="terms-source">Source code</h2>
          <p>SATARK is free software under the GNU Affero General Public License v3. You can get the source code of the version this service runs from the <a href="https://github.com/kaustubhdua/Satark">SATARK repository</a>.</p>
        </section>

        <section aria-labelledby="terms-contact">
          <h2 id="terms-contact">Changes and contact</h2>
          <p>We may update these terms; the date above shows the latest version. Questions: {contact}. These terms are governed by the laws of India.</p>
        </section>
      </div>
    </main>
  );
}
