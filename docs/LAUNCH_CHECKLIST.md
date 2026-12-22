# Launch checklist: before charging customers

This checklist tracks owner-controlled launch gates. It is not a claim that every feature is complete or production-accepted. Check `RELEASE_ACCEPTANCE_MATRIX.md` for evidence and limitations, and rerun the relevant gates against the exact candidate SHA before release.

## 1. Ship the current build

- [ ] Review the intended release branch against `main`, open a PR for the approved candidate, and wait for exact-SHA CI evidence before merging. Branch names and tracking refs can diverge; do not assume `integ/all` is current. Vercel deploys `main`.
- [ ] Decide whether to keep the optional **Link survey** (SATARK's server visits a link the user submits). It is on by default; set `SATARK_LINK_SURVEY=off` to disable it.
- [ ] Open https://satark-rose.vercel.app and check the home page shows the example result card and the footer shows Privacy and Terms.
- [ ] Run the production smoke test against the live site:
  `cd web; $env:SATARK_WEB_URL='https://satark-rose.vercel.app'; node tests/browser-smoke.mjs`
- [ ] Close the superseded PRs #290, #291 and #292.

## 2. Hosted service (accounts, team cases, FIRSTLIGHT)

Live since PR #297: the website forwards account and case requests to the `satark-api` Vercel project, which stores
everything in the Neon PostgreSQL project `satark-production` (Singapore). Setup and limits: `HOSTED_VERCEL_NEON.md`.

- [x] PostgreSQL with tenant row-level security, restricted runtime and worker roles (Neon).
- [x] MFA encryption key set; MFA is required for every account.
- [x] Evidence stored in PostgreSQL (`SATARK_EVIDENCE_BACKEND=database`); no S3 needed.
- [ ] **Worker:** add the GitHub repository secret `SATARK_WORKER_DATABASE_URL` (value in `~/.satark/github-worker-secret.env`). Until then, investigations stay queued.
- [ ] **CI sign-in check:** merge PR #300, then follow step 6 of `HOSTED_VERCEL_NEON.md` (dedicated smoke account with MFA and three secrets).
- [ ] Email: `SATARK_SMTP_HOST`, `SATARK_SMTP_PORT`, `SATARK_SMTP_USERNAME`, `SATARK_SMTP_PASSWORD`, `SATARK_SMTP_FROM` and `SATARK_PUBLIC_BASE_URL` on the API project; then turn on `SATARK_REQUIRE_EMAIL_VERIFICATION`. Until then there are no password-reset emails.
- [ ] One restore drill from a Neon branch or backup (`PRODUCTION_BACKUPS.md`).
- [ ] Remove the `@example.test` test accounts the automated checks created, if you want a clean user table.

## 3. Legal (needs a lawyer)

- [ ] **Licence.** SATARK is AGPL-3.0. Selling a hosted service is allowed, but every user must be able to get the source of the running version (the Terms page links to the repository). To sell it closed-source you would need every copyright holder's agreement to relicense. Get advice before the first sale.
- [ ] **Privacy policy and terms.** Drafts are live at `/privacy` and `/terms`. A lawyer should review them, in particular the DPDP Act 2023 grievance process and liability wording.
- [ ] Set `NEXT_PUBLIC_SATARK_OPERATOR_NAME` (your business name) and `NEXT_PUBLIC_SATARK_CONTACT_EMAIL` (a grievance/support address) in Vercel, then redeploy. Until then the pages use a generic wording.
- [ ] Register the business and check GST registration for software sales.

## 4. Billing

- [ ] Decide plans and prices (for example: free browser checks; paid team workspace with shared cases and FIRSTLIGHT, priced per seat).
- [ ] Open a payment-gateway account (Razorpay, Cashfree or Stripe India) and complete its KYC.
- [ ] Then the subscription and plan-limit code can be built against that account.

## 5. Trust

- [ ] One outside security review or penetration test of the hosted service.
- [ ] FIRSTLIGHT response actions (kill, quarantine, stop service) stay off until they pass the live Linux test in `OWNER_ACCEPTANCE_RUNBOOK.md` §1.
- [ ] Android File Guard: sign the release build with your own key before publishing (§2).

## 6. First customers

- [ ] Free pilot with two or three friendly groups (a school, a small firm, a cyber-awareness group). Collect feedback and permission to quote them.
- [ ] Keep detection claims honest: link to `MODEL_CARDS.md`, which lists each model's measured accuracy and limits.

## Open test item

- [x] `web/tests/every-control.mjs` passes every route at desktop and phone size (2026-12-22, localhost: 46 route runs). On production, the 13 pages that behave the same with or without an account pass at both sizes (536 controls), and the account pages pass the browser account journey.
