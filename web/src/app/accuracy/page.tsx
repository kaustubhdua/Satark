import type { Metadata } from 'next';
import SiteHeader from '../site-header';

export const metadata: Metadata = {
  title: 'How accurate is SATARK?',
  description: 'Measured results for each SATARK check, how often it raises a false alarm, and what it cannot do. Every number comes from the published model cards.',
  alternates: { canonical: '/accuracy' },
};

const MODEL_CARDS_URL = 'https://github.com/kaustubhdua/Satark/blob/main/docs/MODEL_CARDS.md';

type Check = {
  id: string;
  name: string;
  model: string;
  catches: string;
  caught: Array<[string, string]>;
  alarms: Array<[string, string]>;
  cannot: string[];
};

// Every figure below is copied from docs/MODEL_CARDS.md. web/tests/sales-pages.test.mjs fails if one is not found there.
const CHECKS: Check[] = [
  {
    id: 'email',
    name: 'Email',
    model: 'satark-email-v3 plus the link and wording rules',
    catches: 'Phishing and advance-fee fraud wording in English email text.',
    caught: [
      ['Phishing emails from 2019 to 2022 that reached a clear alarm (score 40 or more)', '80.4%'],
      ['Advance-fee fraud emails that reached a clear alarm', '97.5%'],
    ],
    alarms: [
      ['Genuine CEAS emails that still reached a clear alarm', '2.95%'],
      ['Genuine Enron emails that reached a clear alarm', '0.12%'],
      ['25,162 further genuine emails, never used to build or tune it', '0.88%'],
    ],
    cannot: [
      'The genuine mail in the tests is 2001 to 2008 business and mailing-list mail. Modern bank, delivery and shopping notifications were not tested, and those are the likeliest false alarms.',
      'The phishing in the tests comes from one collector and one fraud family, so a modern, targeted lure may score lower.',
      'English only. It does not check who really sent the mail (SPF, DKIM or DMARC). A low score is no signal, not a sign the email is safe.',
    ],
  },
  {
    id: 'links',
    name: 'Links',
    model: 'satark-url-full-v3 and satark-url-host-v6, plus the lookalike-domain check',
    catches: 'Web addresses that read like phishing links, and lookalikes of well-known brands. The page behind the link is never opened.',
    caught: [
      ['Live phishing links held out from training that reached a clear alarm', '66.2%'],
    ],
    alarms: [
      ['Genuine less-popular links that reached a clear alarm', '0.21%'],
      ['Genuine popular deep and sign-in links', '0.23%'],
      ['Genuine homepages of popular sites', '0.31%'],
      ['Genuine homepages with a subdomain', '0.58%'],
      ['Lookalike check on the top 10,000 sites: domains flagged, mostly genuine neighbours of a brand name', '0.17%'],
    ],
    cannot: [
      'It reads the text of the address only. It does not visit the page or check a reputation list, so a phishing page hosted on a popular site is not caught by the models.',
      'The 1,037 most popular domains get no learned link score at all. The lookalike check covers copies of them instead.',
      'Links that did not reach a clear alarm are not safe. They stay at be careful or lower.',
    ],
  },
  {
    id: 'images',
    name: 'Images',
    model: 'satark-image-v3',
    catches: 'A weak signal that a picture may be AI-generated, from low-level pixel patterns.',
    caught: [
      ['AI images from three generators the model had never seen, caught at 1% false alarms on real photos', '31.1%'],
      ['Those same images that reached the high band', '43.1%'],
    ],
    alarms: [
      ['Real photos from unseen photographers that reached the high band', '1.33%'],
    ],
    cannot: [
      'More than half of images from a generator the model has not seen do not reach the high band. A low band never means an image is genuine.',
      'Resized or screenshotted real photos are flagged more often.',
      'It does not detect edits, face swaps or splicing, and it is not a deepfake or authenticity verdict. Video is scored frame by frame and was not tested on video.',
    ],
  },
  {
    id: 'sms',
    name: 'SMS and short messages',
    model: 'satark-message-v2, Indian SMS rules and the sender-header check',
    catches: 'Scam wording in short texts, such as fee demands, KYC and OTP pressure, parcel and power-cut threats, and sender IDs that do not fit the brand.',
    caught: [
      ['Scams in the LLM-written Indian test set that reached a clear alarm', '47.1%'],
      ['Scams in that set that showed any warning', '92.1%'],
      ['Real Bangladesh scam texts that reached a clear alarm', '4.8%'],
    ],
    alarms: [
      ['Real genuine texts (9,884) that reached a clear alarm', '0%'],
      ['Genuine look-alike messages in the Indian test set that reached a clear alarm', '1.0%'],
      ['Genuine look-alike messages in that set that showed any warning at all', '46.6%'],
    ],
    cannot: [
      'No openly licensed set of real Indian scam SMS was found, so the Indian figures come from messages written by a language model. Real messages will differ.',
      'On real scam texts from Bangladesh, only 4.8% reached a clear alarm. A missing warning on an SMS is not reassurance.',
      'Nearly half of genuine look-alike messages show some warning, so read the reasons rather than the colour alone.',
    ],
  },
  {
    id: 'files',
    name: 'Files (PDF and Windows programs)',
    model: 'satark-pdf-v2 and satark-pe-static-v1, plus the File Guard rules',
    catches: 'Structural cues in PDFs (scripts, launch actions) and statistical cues in Windows programs. Files are read in your browser and never run.',
    caught: [
      ['PDF: share of malicious test files caught at the high band (a fraction of 1)', '0.8874'],
      ['Windows program: share of malicious test files caught at the high band (a fraction of 1)', '0.9625'],
    ],
    alarms: [
      ['PDF: share of clean test files wrongly flagged at the high band (a fraction of 1)', '0.0033'],
      ['Windows program: the same share on the test weeks (it drifted above its 1% target in later weeks)', '0.0140'],
      ['6,618 genuine Windows system files from one computer that reached the high band', '0.06%'],
      ['The same files at elevated or high', '0.41%'],
    ],
    cannot: [
      'The PDF model has been tested on one public dataset only, not yet on independently collected PDFs.',
      'The Windows program model was trained on late-2024 data and will drift. Packed or signed installers, game engines and unusual compilers can look suspicious, and new malware can look ordinary.',
      'This is not a malware scanner. Nothing is run or detonated, and a low band never means a file is safe.',
    ],
  },
];

export default function AccuracyPage() {
  return (
    <main className="shell">
      <SiteHeader />
      <div className="container subpage sales-page" id="main-content" tabIndex={-1}>
        <div className="eyebrow">Accuracy</div>
        <h1>How accurate is SATARK?</h1>
        <p className="lead">SATARK is a helper, not a promise. It points out warning signs so you can look twice. It can miss real scams, and it can raise an alarm on genuine messages.</p>

        <section className="info-panel sales-limits" aria-labelledby="acc-limits">
          <h2 id="acc-limits">The limits, first</h2>
          <ul>
            <li><strong>Clear alarm</strong> means the combined warning signs reach a score of 40 or more. <strong>Be careful</strong> means 25 or more. Anything lower is not a clean bill of health.</li>
            <li>The scores are advisory triage signals. They are not probabilities, malware verdicts or proof that someone is lying to you.</li>
            <li>The tests use public datasets, some of them years old, or messages written by a language model. Real traffic will differ, and new tricks appear all the time.</li>
            <li>If something asks for money, a code or a password, check with the real organisation through a number or app you already trust, whatever SATARK says.</li>
          </ul>
        </section>

        <p className="sales-note">The figures below are measured on examples the models did not train on. “Caught” counts scams that reached the stated level. “False alarm” counts genuine items that were wrongly flagged. A rate of 0% on a test set only means none were flagged in that set.</p>

        <div className="sales-stack">
          {CHECKS.map((check) => (
            <section key={check.id} className="info-panel sales-check" aria-labelledby={`acc-${check.id}`}>
              <h2 id={`acc-${check.id}`}>{check.name}</h2>
              <p className="sales-model">{check.model}</p>
              <h3>What it catches</h3>
              <p>{check.catches}</p>
              <div className="sales-cols">
                <div>
                  <h3>How much it caught</h3>
                  <dl className="sales-facts">
                    {check.caught.map(([label, value]) => (
                      <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
                    ))}
                  </dl>
                </div>
                <div>
                  <h3>How often it raises a false alarm</h3>
                  <dl className="sales-facts">
                    {check.alarms.map(([label, value]) => (
                      <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
                    ))}
                  </dl>
                </div>
              </div>
              <h3>What it cannot do</h3>
              <ul>
                {check.cannot.map((line) => <li key={line}>{line}</li>)}
              </ul>
            </section>
          ))}
        </div>

        <section className="info-panel" aria-labelledby="acc-sources">
          <h2 id="acc-sources">Where these numbers come from</h2>
          <p>Each figure is copied from the <a href={MODEL_CARDS_URL}>SATARK model cards</a>, which also list the training data, how the tests were split, the licences, and the models that were tried and withdrawn. If a figure is not in the model cards, it is not on this page.</p>
          <p>If a result looks wrong, use “Is this result wrong?” on the check page. Reports from real people are what will make these numbers better.</p>
          <div className="actions"><a className="btn btn-primary" href="/investigate">Try a check</a> <a className="btn btn-secondary" href="/plans">See the plans</a></div>
        </section>
      </div>
    </main>
  );
}
