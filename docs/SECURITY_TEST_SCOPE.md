# Scope for an outside security test

Hand this to the tester you hire. It says what to attack, what not to touch, and what has already been checked, so the paid time goes to new findings. Read `THREAT_MODEL.md` and `SECURITY.md` first.

## Goal
Find ways for an attacker to read or change another workspace's data, take over an account, reach internal systems through the product, or crash or exhaust the service. Report with steps to reproduce and a fix suggestion.

## In scope (on a staging copy, never production)
1. **Account security:** sign-up, sign-in, MFA, password reset, email verification, workspace invitations, session cookies, rate limits, lockouts, user enumeration.
2. **Authorisation:** every `/api` route. Test a member of workspace A against workspace B's cases, notes, evidence, findings, reports, FIRSTLIGHT jobs and audit trail (IDOR, tenant isolation, role limits, mass assignment).
3. **The optional link survey** (`POST /api/link-survey`): SSRF (private and metadata addresses, IP spellings, DNS rebinding, redirects, ports), response bombs, request abuse, information leaks in errors.
4. **File and evidence handling:** upload limits, content-type tricks, stored filename handling, report and export injection (HTML, Markdown, CSV, PDF), the evidence integrity seals.
5. **Parsers that read hostile input:** File Guard (archives, PE/ELF/DEX, pickle and model files, images and video structure), PDF structure, email and `.eml` parsing, QR payloads. Look for hangs, memory exhaustion and crashes.
6. **FIRSTLIGHT sensor ingestion:** signed ingestion protocol, key rotation, replay, spoofed events. Live response must stay disabled; do not enable it.
7. **Web application:** XSS and injection in every page that shows user content, same-origin and CSRF checks on state-changing routes, security headers, open redirects, cache headers on sensitive responses.
8. **Infrastructure on the staging host:** exposed ports, container configuration, secrets handling, database roles and row-level security, backup access.

## Out of scope
Production systems, social engineering of people, physical access, denial-of-service volume tests against shared infrastructure, third-party services (email provider, gateway), and anything on the testers' own accounts that harms other customers.

## Rules of engagement
Test only the staging address given to you, with the accounts provided. Do not access real customer data. Stop and report at once if you find data exposure or a critical flaw. Keep findings confidential until fixed; agree a disclosure window.

## What the owner provides
A staging deployment of the approved commit with the production configuration (but separate secrets and no real data); three test workspaces with an owner and a member each; an admin account with MFA; the source repository; a contact for questions; and a way to receive findings privately.

## Already checked (so the tester need not start from zero)
- Internal reviews on 2026-12-14 to 2026-12-16 with tests: SSRF guard and redirect handling, API proxy limits, pickle and media scanners (parser bombs and evasion), evidence assistant (injection, regex time), workspace tenant checks, one-time tokens, report export escaping.
- `npm audit` for production dependencies: 0 vulnerabilities (2026-12-16). CodeQL runs in CI.
- Known open points from the internal review: the rate limiter trusts the `x-real-ip` header, so the proxy in front must overwrite it; survey error codes reveal whether an internal hostname resolves (low risk).

## What to ask the tester for
A written report with severity, reproduction steps, affected routes, a fix suggestion and a retest after fixes; a statement of what was and was not tested; and a letter of attestation you can show customers. Fix everything critical and high before charging anyone.

## Choosing a tester
Ask for sample reports, whether they test multi-tenant web applications and sandboxed file parsers, what they need from you, the price for a fixed scope, and whether a retest is included.
