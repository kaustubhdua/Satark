# Self-hosting SATARK

The Integration readiness panel on /tools reports configuration, not successful live acceptance. This guide explains the server requirements for the self-hosted web workspace and FIRSTLIGHT.

| Panel row | Required configuration |
| --- | --- |
| Self-hosted persistent storage | SATARK_API_INTERNAL_URL pointing to FastAPI backed by PostgreSQL |
| Shared rate limiting | UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN, or a compatible Redis REST proxy |
| FIRSTLIGHT investigation API | FIRSTLIGHT_API_URL and a 32+ byte FIRSTLIGHT_API_TOKEN |
| Native sensor management | FIRSTLIGHT_SENSOR_ENCRYPTION_KEY on the API service; enrolled Linux endpoint for actual telemetry |

## Setup

1. Run python3 scripts/bootstrap_selfhost.py --domain YOUR_DOMAIN --email YOU@example.org to create a private .env. The generated file is mode 0600 and gitignored. Add SMTP, the stable sensor encryption key, protected network CIDRs and backup settings yourself.
2. Point DNS at the Linux host and run docker compose -f docker-compose.production.yml up -d.
3. Open /tools and confirm the storage, limiter and investigation API rows show configured.
4. Enroll a Linux sensor from a saved FIRSTLIGHT case and follow docs/NATIVE_ENDPOINT_SENSOR.md to install and validate it.

## What configured means

The readiness panel checks that required settings are present and well-formed. It does not prove that PostgreSQL is reachable, Redis counts correctly, a sensor is online, events are persisting, or endpoint response works. Verify GET /api/health/storage, test rate limiting, and run the complete native sensor acceptance workflow on a disposable Linux endpoint.

Keep SATARK_ENABLE_LIVE_RESPONSE=false until the native response workflow has passed endpoint-side tests for IPv4/IPv6 blocking, protected-network rejection, five-minute expiry, reboot recovery and independent verification.

## Hosted web alternatives

The Next.js web app can run on Vercel, but native sensor management and hosted evidence persistence require the FastAPI backend. Configure SATARK_API_INTERNAL_URL, FIRSTLIGHT_API_URL, FIRSTLIGHT_API_TOKEN, SATARK_PUBLIC_ORIGIN and a shared rate-limit backend. Browser-only mode remains local to each browser profile and cannot receive endpoint telemetry or deliver response commands.

Android File Guard is a separate offline product and does not require this server.