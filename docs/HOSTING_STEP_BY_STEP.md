# Hosting SATARK: the plain-language path

`PRODUCTION_DEPLOYMENT.md` is the technical reference. This is the same job as a checklist for one person, with the decisions marked. Allow a day for the first time. The free website at https://satark-rose.vercel.app needs none of this: hosting is only for accounts, shared team cases and FIRSTLIGHT.

## What you are building
One Linux server runs nine containers (database, API, investigation worker, web app, two caches, backup job, the proxy that gets the HTTPS certificate). Team data lives on that server's disk and in an off-site backup.

## Decisions (yours)
| Decision | Recommendation | Why |
|---|---|---|
| Where | One virtual private server from a reputable provider in an Indian region (Mumbai/Hyderabad/Delhi) | Data stays in India for DPDP questions; check the lawyer's view (`LEGAL_BRIEF.md`) |
| Size to start (estimate, confirm with the provider's current plans) | 4 vCPU, 8 GB RAM, 100 GB SSD, Ubuntu LTS | Nine containers plus PostgreSQL need headroom; resize later |
| Domain | A domain you own, for example `app.yourname.in` | HTTPS and email need it |
| Email sending | A transactional email service with SMTP (verification and password-reset mail must arrive) | Needed for sign-up |
| Backups | A second provider's object storage, not the same server | A server failure must not take the backup with it |
| Free-tier hosting | Not for production | A free tier is not durable storage (the deployment guide says the same) |

## The checklist
1. **Buy and secure the server.** Create the VPS; add your SSH key; disable password login; enable the provider's firewall to allow only 22, 80, 443; turn on automatic security updates.
2. **Install Docker** (Engine and Compose plugin) from Docker's own repository.
3. **Point the domain.** Add an A record to the server's address. Wait until it resolves.
4. **Get the code.** Clone the exact release commit you approved (`git clone`, then `git checkout <commit>`).
5. **Configure secrets.** Copy `deploy/production.env.example` to `.env`, run `chmod 600 .env`, and replace every placeholder with a fresh value (`openssl rand -hex 32`; the sensor key needs the Fernet command in the deployment guide). Set `SATARK_PUBLIC_BASE_URL`, the SMTP settings and `SATARK_REQUIRE_EMAIL_VERIFICATION=true`, `SATARK_MFA_ENCRYPTION_KEY` and `SATARK_REQUIRE_MFA=true` for admins. Keep `SATARK_ENABLE_LIVE_RESPONSE=false`. Set `NEXT_PUBLIC_SATARK_OPERATOR_NAME` and `NEXT_PUBLIC_SATARK_CONTACT_EMAIL` so the legal pages name you.
6. **Start.** `docker compose -f docker-compose.production.yml config --quiet`, then `build`, then `up -d`, then `ps`. All containers should be healthy; the proxy fetches the HTTPS certificate on its own.
7. **Check it works.** Open the site; sign up; confirm the email arrives; enrol MFA; create a case; upload evidence; export a sealed report; run `web/tests/run-live-browser-smoke.mjs` against the address (`OWNER_ACCEPTANCE_RUNBOOK.md` section 3).
8. **Back up and prove the restore.** Configure the backup job to the second provider (`PRODUCTION_BACKUPS.md`), then restore into a separate empty database and compare row counts and evidence digests. An untested backup is not a backup.
9. **Monitor.** Add a free uptime check on the site address and the health endpoint (`/api/health`), with email alerts to you.
10. **Update safely.** Take a backup, check out the new approved commit, rebuild, bring up, repeat step 7.

## What stays off
Live response (the firewall-block action) stays off until the live Linux test in the runbook passes. Do not expose the database, caches or internal API ports to the internet.

## Cost to plan for
Server, off-site backup storage, domain and a transactional email plan. Get current monthly prices from the providers you shortlist and add them before setting a price for customers.

## Where I stop
I cannot buy a server, own a domain, hold your secrets or sign in to your accounts. Give the provider's access to a person you trust (or do the steps above), and the repository's scripts and checks do the rest. If you want, I can walk through each step with you or review the `.env` (with secrets blanked).
