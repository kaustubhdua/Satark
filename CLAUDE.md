# SATARK: guide for Claude Code sessions

SATARK is a privacy-first scam and incident analysis product (AGPL-3.0). Checks run in the browser; FIRSTLIGHT is the optional team workspace. Production: https://satark-rose.vercel.app (Vercel deploys `main`). Merging to `main` is the owner's action.

## Layout
- `web/` Next.js 15 app (TypeScript pages in `web/src/app`, logic in `web/src/lib/*.mjs`, one stylesheet `web/src/app/theme.css`).
- `ml/` training and promotion (`ml/promote.py`, registry in `ml/models/registry.json`, mirrored to `web/src/lib/models/`). `docs/MODEL_CARDS.md` holds every model's measured numbers.
- `file_guard/` Python File Guard (copied byte-identical to `android/app/src/main/python/file_guard/`; a test enforces it).
- `satark_backend.py`, `firstlight_*.py` hosted API. `tests/` Python tests, `web/tests/` Node tests.
- `docs/LAUNCH_CHECKLIST.md` lists what only the owner can do (hosting, lawyer, payment gateway, security test).

## Run things cheaply (this machine has 15 GB RAM and a slow disk)
- Do NOT run `npm run build` to test: it takes 5 to 10 minutes. Use `cd web; npx next dev -p 3751` (or `next start` on an existing build) and test against it.
- Unit tests: `cd web; npm test` (about 25 s) and `npx tsc --noEmit -p .`. Python: `.work/venv/Scripts/python.exe -m pytest -q` (uv env in `.work/venv`).
- Browser suite: `cd web; MSYS_NO_PATHCONV=1 SATARK_WEB_URL=http://127.0.0.1:3751 node tests/every-control.mjs` (about 5 minutes for all 44 runs). Limit with `EVERY_CONTROL_ROUTES=/url,/qr` and `EVERY_CONTROL_VIEWPORTS=desktop`. `/cases` needs `/firstlight` run before it in the same command. In Git Bash, always set `MSYS_NO_PATHCONV=1` or route arguments get mangled.
- Never run two dev servers or browsers at once; stop servers you started by PID. Next edits `web/tsconfig.json` when it starts: `git checkout -- web/tsconfig.json`.
- Search with Grep, read ranges, and prefer short reports from subagents. Use the Sonnet model for routine subagent work.

## Rules that must not be broken
- Honest claims only. Detection numbers come from `docs/MODEL_CARDS.md`; never write "99%", "guaranteed" or "safe". A clean result never proves safety.
- Synthetic (LLM-written) data is never used to train or score models (`tests/test_synthetic_stress.py` enforces it). Licence-check every dataset: no NC, no unknown.
- Model changes go through `ml/promote.py`; do not override its gates (`--allow-regression`, `--ack-high-metric`) without the owner's exact written grant.
- Never weaken auth, same-origin, rate-limit or tenant checks; never commit secrets; never make a destructive endpoint respond by default.
- Evidence and message text stay on the device unless a feature says otherwise (the optional link survey is the one server-side visit and is switchable with `SATARK_LINK_SURVEY=off`).
- Every bug fix gets a regression test. Keep the arcade look: fonts Press Start 2P, Pixelify Sans, VT323; `--ax-*` colour tokens; starfield effects.

## Useful skills in this environment
- Security: `security-review`, `claude-security:claude-security`, `backend-design:security-reviewer`.
- UI and accessibility: `design-skills:accessibility-audit`, `ui-ux-behaves:*`, `vectorlab-ux-skills:*`, `website-design:*`.
- Quality: `code-review`, `simplify`, `superpowers:systematic-debugging`, `superpowers:verification-before-completion`.
- Copy and SEO: `humanize-writing`, `searchfit-seo:*`.
Use them as checklists on the files you changed; do not run them on the whole repository.

## Git
Work on a branch, commit small, push the branch, let the owner open the pull request into `main` (the GitKraken tool needs the owner's sign-in; `gh` is not installed). Commit messages end with the Co-Authored-By line the session provides.
