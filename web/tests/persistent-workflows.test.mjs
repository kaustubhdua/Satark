import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const read = path => readFile(new URL(path, import.meta.url), 'utf8');
const [auth, catchAll, backend, compose, productionCompose, requirements, dockerfile, startup, migration, env] = await Promise.all([
  read('../src/lib/satark-auth.ts'),
  read('../src/app/api/[...path]/route.ts'),
  read('../../satark_backend.py'),
  read('../../docker-compose.local.yml'),
  read('../../docker-compose.production.yml'),
  read('../../firstlight-api-requirements.txt'),
  read('../../Dockerfile.firstlight-api'),
  read('../../scripts/start_firstlight_api.sh'),
  read('../../migrations/versions/20261109_0001_self_hosted_satark.py'),
  read('../../.env.example'),
]);

test('browser identity uses SATARK-owned same-origin endpoints and HttpOnly cookies', () => {
  assert.match(auth, /\/api\/auth\/login/);
  assert.match(auth, /\/api\/auth\/signup/);
  assert.match(auth, /credentials: 'same-origin'/);
  assert.doesNotMatch(auth, /SUPABASE|supabase\.co|\/auth\/v1|\/rest\/v1|localStorage\.setItem\([^,]*(SESSION|TOKEN)/i);
});

test('all unmatched same-origin API paths use the bounded SATARK FastAPI proxy', () => {
  assert.match(catchAll, /proxySatarkApi/);
  for (const method of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']) {
    assert.match(catchAll, new RegExp('export const ' + method + ' = proxySatarkApi'));
  }
  assert.doesNotMatch(catchAll, /SUPABASE|supabase\.co/i);
});

test('self-hosted backend owns password hashing, sessions, tenant authorization, and persistence', () => {
  assert.match(backend, /PasswordHasher/);
  assert.match(backend, /token_digest/);
  assert.match(backend, /HttpOnly|httponly=True/);
  assert.match(backend, /require_membership/);
  assert.match(backend, /satark_audit_events/);
  assert.match(backend, /MAX_UPLOAD = 4 \* 1024 \* 1024/);
  assert.match(backend, /source_sha256/);
  assert.doesNotMatch(backend, /supabase\.co|\/auth\/v1|\/rest\/v1|\/storage\/v1|SUPABASE_SERVICE_ROLE_KEY/i);
});

test('local stack provisions persistent self-hosted database and evidence storage', () => {
  assert.match(compose, /SATARK_DATABASE_URL/);
  assert.match(compose, /SATARK_EVIDENCE_DIR/);
  assert.match(compose, /satark_data:\/data/);
  assert.doesNotMatch(compose, /SUPABASE|supabase\.co/i);
});

test('production Compose keeps SMTP optional while reporting delivery readiness', () => {
  for (const key of ['SATARK_SMTP_HOST', 'SATARK_SMTP_USERNAME', 'SATARK_SMTP_PASSWORD', 'SATARK_SMTP_FROM']) {
    assert.ok(productionCompose.includes(key + ': ${' + key + ':-}'), key + ' must not be a required startup variable');
  }
  assert.match(backend, /optional_integrations/);
  assert.match(backend, /email_verification_public_base/);
});

test('container installs the independent persistence stack and applies migrations', () => {
  assert.match(requirements, /SQLAlchemy/);
  assert.match(requirements, /psycopg/);
  assert.match(requirements, /argon2-cffi/);
  assert.match(requirements, /python-multipart/);
  assert.match(dockerfile, /satark_backend\.py/);
  assert.match(dockerfile, /start_firstlight_api\.sh/);
  assert.match(startup, /alembic upgrade head/);
  assert.match(startup, /harden_postgres_roles\.py/);
  assert.match(startup, /unset SATARK_MIGRATION_DATABASE_URL/);
  assert.match(migration, /Base\.metadata\.create_all/);
});

test('environment template contains no Supabase configuration', () => {
  assert.match(env, /SATARK_DATABASE_URL/);
  assert.match(env, /SATARK_MIGRATION_DATABASE_URL/);
  assert.doesNotMatch(env, /SUPABASE|supabase\.co/i);
});
