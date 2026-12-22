# Hosted SATARK on Vercel + Neon

Accounts, shared cases, evidence, FIRSTLIGHT investigations and endpoint sensors, with no server to run.

| Part | Where it runs |
|---|---|
| Website | Existing Vercel project (`web/`, satark-rose.vercel.app) |
| API | Vercel project `satark-api` (https://satark-api.vercel.app) from the repository root: `pyproject.toml` → `firstlight_api:app`; framework FastAPI and region sin1 are set in its project settings, not in a vercel.json (a root vercel.json would also affect the website project) |
| Database | Neon project `satark-production` (Singapore, Postgres 17), migrated to `20261221_0015` with row-level security |
| Evidence | PostgreSQL (`SATARK_EVIDENCE_BACKEND=database`) |
| Investigation worker | GitHub Actions every 5 minutes (`.github/workflows/firstlight-worker.yml`), separate `satark_worker` login |

Secrets were generated locally and are only in `C:\Users\kaust\.satark\` (owner-only), never in the repository:
`vercel-api.env`, `vercel-web.env`, `github-worker-secret.env`, and `satark-production.env` (includes the migration owner URL; keep offline).

## Owner steps

1. **Create the API project.** In Vercel, choose Add New → Project, select `kaustubhdua/Satark`, and set Root Directory to the repository root (not `web`) and Framework to FastAPI (detected). Under Environment Variables, import `vercel-api.env`. Deploy. Note its domain, for example `satark-api.vercel.app`.
2. **Point the website at it.** In the existing website project's Environment Variables, add `SATARK_API_INTERNAL_URL=https://<API domain>` and `SATARK_PUBLIC_ORIGIN=https://satark-rose.vercel.app` (Production).
3. **Turn on the worker.** In GitHub, go to Settings → Secrets and variables → Actions → New repository secret. Name it `SATARK_WORKER_DATABASE_URL` and paste the value from `github-worker-secret.env`.
4. **Merge** `ops/overnight` into `main`. Vercel deploys both projects.
5. **Check it:** run `python scripts/smoke_hosted_api.py --base https://satark-rose.vercel.app --wait-for-worker 600`. It runs 23 checks, creates two `@example.test` accounts, and enrols MFA itself.
6. **Let CI sign in after each deploy.** The Production smoke check signs in with a dedicated account and reads its workspace. On https://satark-rose.vercel.app/login, create an account used only for this (not your own), set up authenticator MFA, and before confirming, copy the setup key shown as text. Then create one workspace. In GitHub, add three repository secrets: `SATARK_SMOKE_EMAIL`, `SATARK_SMOKE_PASSWORD` and `SATARK_SMOKE_TOTP_SECRET` (the setup key). CI computes the 6-digit code from it and masks it in the log.

## What this mode does not do

- No email until an SMTP provider is configured (`SATARK_SMTP_*`). Until then, sign-up works without verification and password-reset email is unavailable.
- Live response (endpoint actions) stays off. Its approval ledger is local SQLite, which needs moving to PostgreSQL before it can run on serverless.
- Investigations are processed within about 5 to 10 minutes (GitHub's schedule), not instantly.
- Future migrations run from a trusted machine:
  - `SATARK_MANAGED_POSTGRES=neon`
  - `SATARK_DATABASE_URL=<owner URL>`
  - `python scripts/harden_postgres_roles.py && alembic upgrade head && python scripts/harden_postgres_roles.py`
