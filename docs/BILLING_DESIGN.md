# Billing design and payment-gateway recommendation

Status: the billing **core is built and tested** (`satark_billing.py`, 18 tests). It is deliberately **not wired into the live backend**, because the wiring needs a database migration that must first be tested on a staging PostgreSQL. No price appears anywhere in code; prices live in the gateway's plan records.

## 1. Which gateway
Recommendation: **Razorpay**, with Cashfree as the alternative.

Why (for an India-first product with a team subscription):
- It is built for Indian cards, UPI and net banking and supports recurring subscriptions, which fits a per-seat team plan.
- Its webhook signature scheme is simple and documented: HMAC-SHA256 of the raw request body, keyed with the webhook secret, in the `X-Razorpay-Signature` header (checked against Razorpay's docs on 2026-12-16).
- SATARK never touches card data: checkout runs on the gateway's hosted page, which keeps SATARK out of the heaviest card-data compliance scope.

What I could not verify and the owner should check before deciding: current fee schedule, settlement time, subscription/UPI AutoPay availability for your business category, international payment support if you want customers outside India, and whether Stripe India is open to new accounts for your business type. Compare Razorpay, Cashfree and one more quote on the same three questions: fee per transaction, settlement days, and how a failed renewal is retried.

## 2. Plans (starting hypotheses to test with pilots, not decisions)
| Plan | Who | Included | Billing |
|---|---|---|---|
| Free | Anyone | Every browser check, local cases and notes, the Evidence assistant, Academy | none |
| Team workspace | A school, small firm or awareness group | Shared cases, FIRSTLIGHT, audit trail, sealed reports, endpoint sensor | per seat per month, annual option |
| Self-hosted | Organisations that run their own server | The AGPL source | none (support can be sold separately) |

The limits in code (`DEFAULT_PLANS`) are placeholders to adjust after pilots: Free 1 member, 25 cases, 50 MB; Team 25 members, unlimited cases, 5,000 MB. **Choosing the actual rupee price is the owner's decision.** Suggested method: run the pilot (`docs/PILOT_KIT.md`), ask each group what they would pay and what they pay today for similar tools, and start at the low end of the range that pilot groups name.

## 3. How it will work (once a gateway account exists)
1. The owner creates a plan in the Razorpay dashboard and gives SATARK its plan id (an environment variable).
2. A signed-in workspace owner presses "Upgrade". The backend creates a Razorpay subscription with `notes = {tenant_id, plan_id}` set by SATARK, and returns the hosted checkout link.
3. Razorpay sends webhooks to `POST /api/billing/webhook/razorpay`. The handler reads the **raw** body, calls `verify_razorpay_signature`, then `parse_razorpay_event`, then `apply_event`, and stores the new state. Events with a bad signature, no tenant note, an unknown name or a stale timestamp change nothing.
4. Access checks call `effective_plan_id` and the `can_*` functions. A cancelled subscription keeps access until the paid period ends; a past-due one keeps access during the gateway's retry window; an unknown plan always means Free.
5. A critical screen ("Payment successful") should fall back to fetching the subscription from the gateway's API if the webhook has not arrived (Razorpay's own recommendation).

## 4. Database work still to do (needs a staging database)
- Table `billing_subscriptions(tenant_id primary key, provider, provider_subscription_id, plan_id, status, current_period_end, last_event_at, applied_event_ids, updated_at)`, one row per workspace, protected by the same row-level security pattern as the other tenant tables.
- Table `billing_events(event_id primary key, received_at, tenant_id, kind)` to make replays harmless even after the in-row list is trimmed.
- An Alembic migration in `migrations/versions/`, tested up and down on a copy of the production schema.
- Routes: `POST /api/billing/checkout` (signed-in, same-origin, owner role), `POST /api/billing/webhook/razorpay` (signature only, no cookie), `GET /api/billing/status` (signed-in). Enforce limits where members, cases and evidence are created.
- Environment: `SATARK_BILLING_ENABLED` (off by default), `SATARK_RAZORPAY_KEY_ID`, `SATARK_RAZORPAY_KEY_SECRET`, `SATARK_RAZORPAY_WEBHOOK_SECRET` (separate from the API secret), `SATARK_RAZORPAY_PLAN_TEAM`.

## 5. Security and compliance rules
- Verify the signature on the raw bytes before parsing. Keep the webhook secret separate from API keys, and rotate it on suspicion.
- Never apply an event to a workspace named only by the request; the workspace id comes from notes SATARK wrote.
- Idempotency by event id; ignore events older than the newest applied one.
- Invoices must carry GST details once the business is registered; confirm the invoice flow with the accountant.
- The refund and cancellation terms must be in the Terms before charging anyone.

## 6. What the owner must do
Open the gateway account and finish its business verification (KYC), create the plan, give me the test-mode keys and plan id, and approve the price. Then: staging database, migration, wiring, a test-mode end-to-end purchase, and go live.
