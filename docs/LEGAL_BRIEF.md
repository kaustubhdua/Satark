# Brief for the lawyer

This is preparation for a lawyer, not legal advice. It states what SATARK does so the lawyer can answer the questions in section 5 quickly. Facts were checked against the code on 2026-12-16; the lawyer should check anything that matters to them.

## 1. What the product is
SATARK checks messages, links, QR codes, PDFs, images, videos and files for scam and attack signs, and has an optional team workspace (FIRSTLIGHT) for cases, evidence and reports. It is written in Next.js and Python and published under the **GNU AGPL v3** (`LICENSE`). Production site: https://satark-rose.vercel.app. Operator: the owner (business name and contact email are set by `NEXT_PUBLIC_SATARK_OPERATOR_NAME` and `NEXT_PUBLIC_SATARK_CONTACT_EMAIL`; until set, the legal pages use generic wording).

## 2. Where personal data goes (the data-flow map)
| Feature | What leaves the user's device | Where it goes | Kept? |
|---|---|---|---|
| Message, link, QR, image, PDF, video, file checks | Nothing. They run in the browser. (Until 2026-12-16 the message and QR text was sent to SATARK's server; that was fixed and is now pinned by a test, `web/tests/browser-only-analysis.test.mjs`.) | none | Cases and notes saved without an account stay in the browser's storage |
| "Open and inspect the page" (optional, user presses a button) | The link the user typed | SATARK's server, which visits the link and returns a report | No. Only a per-network-address request counter, for about a minute |
| Accounts and the hosted workspace | Email address, password hash, sessions (one cookie, `satark_session`), cases, notes, evidence files, reports, an audit trail | The operator's own server, PostgreSQL and (optionally) S3-compatible storage | Until the workspace deletes it or the account closes; removed from backups as they expire |
| Email (sign-up verification, password reset, invitations) | Recipient address and the message | The operator's SMTP provider | Per the provider |
| FIRSTLIGHT and the native Linux sensor | Logs and events an organisation chooses to import or the sensor sends, which can name people | The operator's server | As above |
| Third parties | No analytics, advertising or tracking scripts; fonts are bundled; no outside AI or reputation service is called | none | n/a |

Models run locally; training and evaluation used public datasets whose licences are listed in `NOTICE.md` (several are CC BY, which requires attribution).

## 3. What already exists
- Draft privacy policy (`/privacy`) and terms (`/terms`), including the DPDP Act 2023 rights and a contact route.
- `docs/LICENCE_REVIEW.md`: licences of all runtime dependencies (no GPL/AGPL dependencies; LGPL only in unmodified `psycopg` and `sharp-libvips`; one MPL-2.0 package, unmodified).
- `docs/THREAT_MODEL.md`, `docs/MODEL_CARDS.md` (measured accuracy and limits), `docs/SALES_KIT.md` (the claims SATARK does and does not make).

## 4. Facts the lawyer will want
- **Copyright holders.** About 5,000 commits are by the owner under several identities. Two other people wrote part of the code: Aarush (about 90 commits) and Harshil Gupta (about 50). There is **no contributor licence agreement** (`CONTRIBUTING`/`CLA` files do not exist). Part of the code was written with an AI coding assistant (commit trailers say so).
- **AGPL section 13:** users who interact with a modified version over a network must be offered its source. The Terms page links to the repository. The project is run unmodified from the repository's own commits.
- **Claims:** every accuracy statement on `/accuracy` is copied from the measured results in `MODEL_CARDS.md`, and a test fails if a number or an absolute word ("guarantee", "99%", "best", "perfect") appears that is not backed.
- **Scam reporting guidance:** the product points to India's cybercrime helpline 1930 and cybercrime.gov.in; it does not report anything itself.

## 5. Questions for the lawyer
1. **Licence and selling.** Can the owner sell access to the hosted AGPL service? What exactly must be published for users (section 13), and when? Is a separate commercial licence possible, and what do Aarush and Harshil (and any AI-assisted code) need to sign for that? Should a contributor licence agreement be added now?
2. **DPDP Act 2023 (and rules).** Is the operator a data fiduciary or processor in each case (the free browser checks; team workspaces where the customer is the fiduciary)? What notice and consent text is needed, how should the grievance officer and contact be shown, what breach-notification process is required, and what about children's data and cross-border transfer given a hosting region?
3. **Terms of service.** Limitation of liability and disclaimer wording for a tool that can miss scams; acceptable use (SATARK's optional link survey visits third-party sites on a user's behalf: any risk from that?); governing law, jurisdiction and dispute resolution; refund and cancellation terms once billing exists.
4. **Consumer and e-commerce rules.** Pricing display, subscription auto-renewal and cancellation rules, invoices and GST (registration threshold, SAC code for software services, whether SaaS to individuals vs businesses differs).
5. **Payments.** Anything required of the merchant beyond the gateway's own KYC; storing no card data (the plan is that SATARK never sees card numbers).
6. **Security-product liability.** Any need for cyber insurance, a responsible-disclosure policy (`SECURITY.md` already exists at the repository root; the lawyer can review it), or certifications customers may ask for.
7. **Third-party material.** Attribution requirements for the CC BY datasets and the bundled OFL fonts; trademark use of bank and brand names in the product's examples and lookalike detection lists.
8. **Pilots.** A short pilot agreement and consent text (see `docs/PILOT_KIT.md`): is a signed letter enough?

## 6. What the owner must supply
Business name and structure, registered address, a grievance and support email, the hosting region, and which customers (individuals, schools, companies) the first sales target.
