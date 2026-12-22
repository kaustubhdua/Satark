"""End-to-end smoke test of a running SATARK API (hosted or local), over HTTP only.

Creates two throwaway accounts with @example.test addresses and checks, against the real database:
readiness and tenant RLS; sign-up and session cookie; workspace and case; evidence upload, download and digest
verification; that the second account cannot read the first account's evidence; native sensor enrolment and a
signed event batch (with replay refused); and an investigation job that the worker completes (when --wait-for-worker).

Usage:
  python scripts/smoke_hosted_api.py --base https://satark-api.example.vercel.app [--wait-for-worker 600]
Nothing is deleted afterwards: run it against a test branch or accept two small test accounts.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from firstlight_native_protocol import create_signed_batch  # noqa: E402
from satark_native_sensor import event_record  # noqa: E402

PASSWORD = "Smoke-Test-" + secrets.token_hex(8) + "-Aa1!"


def totp(secret: str, at: float | None = None) -> str:
    """RFC 6238 code (SHA-1, 6 digits, 30 s), as authenticator apps compute it."""
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, int((at or time.time()) // 30).to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(int.from_bytes(digest[offset:offset + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def enrol_mfa_if_required(http: httpx.Client, who: str, check) -> None:
    status = http.get("/api/auth/mfa/status")
    data = status.json() if status.status_code == 200 else {}
    if not data.get("required") or data.get("enabled"):
        return
    start = http.post("/api/auth/mfa/enroll/start")
    secret = start.json().get("secret", "") if start.status_code == 200 else ""
    confirm = http.post("/api/auth/mfa/enroll/confirm", json={"code": totp(secret)}) if secret else None
    check(f"MFA enrolment for {who} (required by this server)", bool(confirm is not None and confirm.status_code == 200),
          f"{start.status_code} {confirm.status_code if confirm is not None else '-'}")


class Check:
    def __init__(self):
        self.results: list[tuple[str, bool, str]] = []

    def __call__(self, name: str, ok: bool, detail: str = "") -> bool:
        self.results.append((name, bool(ok), detail))
        print(("PASS " if ok else "FAIL ") + name + (f" ({detail})" if detail and not ok else ""), flush=True)
        return bool(ok)


def protection_headers() -> dict:
    """Reach a Vercel preview behind Deployment Protection with the caller's short-lived development token (run under
    `vercel env run`); the token is only sent as a header, never printed."""
    token = os.environ.get("VERCEL_OIDC_TOKEN", "").strip()
    return {"x-vercel-trusted-oidc-idp-token": token} if token else {}


def client(base: str, forwarded_https: bool) -> httpx.Client:
    headers = {"Origin": base.rstrip("/"), **protection_headers()}
    if forwarded_https:
        headers["X-Forwarded-Proto"] = "https"
    return httpx.Client(base_url=base, headers=headers, timeout=60, follow_redirects=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="API base URL, e.g. https://api.example.org")
    parser.add_argument("--wait-for-worker", type=int, default=0, help="seconds to wait for the investigation job")
    args = parser.parse_args(argv)
    base = args.base.rstrip("/")
    local = base.startswith("http://127.0.0.1") or base.startswith("http://localhost")
    check = Check()

    with client(base, False) as anonymous:
        ready = anonymous.get("/api/health/storage")
        body = ready.json() if ready.headers.get("content-type", "").startswith("application/json") else {}
        check("readiness: schema ready with tenant row-level security", ready.status_code == 200 and body.get("tenant_rls") is True,
              f"{ready.status_code} {str(body)[:200]}")
        check("protected route refuses an anonymous caller", anonymous.get("/api/workspaces").status_code == 401)

    tag = secrets.token_hex(4)
    alice, mallory = client(base, False), client(base, False)
    for who, http in (("alice", alice), ("mallory", mallory)):
        signup = http.post("/api/auth/signup", json={"email": f"smoke-{who}-{tag}@example.test", "password": PASSWORD})
        check(f"sign-up {who}", signup.status_code == 201 and "satark_session" in http.cookies, f"{signup.status_code} {signup.text[:200]}")
    for who, http in (("alice", alice), ("mallory", mallory)):
        enrol_mfa_if_required(http, who, check)
    check("session survives a fresh request", alice.get("/api/auth/session").status_code == 200)

    workspace = alice.post("/api/workspaces", json={"name": f"Smoke {tag}"})
    tenant = workspace.json().get("id") if workspace.status_code == 201 else None
    check("create workspace", bool(tenant), workspace.text[:200])
    case = alice.post("/api/cases", json={"tenant_id": tenant, "title": f"Smoke case {tag}"})
    case_id = case.json().get("case", {}).get("id") if case.status_code == 201 else None
    check("create case", bool(case_id), case.text[:200])

    payload = f"smoke evidence {tag}".encode()
    upload = alice.post("/api/evidence", data={"tenant_id": tenant, "case_id": case_id, "observed_at": "2026-12-21T10:00:00Z",
                                                "source_label": "smoke", "event_kind": "file", "summary": "smoke upload"},
                        files={"file": ("smoke.txt", payload, "text/plain")})
    evidence_id = upload.json().get("evidence", {}).get("id") if upload.status_code == 201 else None
    check("upload evidence", bool(evidence_id), upload.text[:200])
    download = alice.get(f"/api/evidence/{evidence_id}/download", params={"tenant_id": tenant})
    check("download returns the exact bytes", download.status_code == 200 and download.content == payload)
    verify = alice.get(f"/api/evidence/{evidence_id}/verify", params={"tenant_id": tenant})
    check("stored bytes match their SHA-256", verify.status_code == 200 and verify.json().get("matched") is True)
    duplicate = alice.post("/api/evidence", data={"tenant_id": tenant, "case_id": case_id, "observed_at": "2026-12-21T10:00:00Z",
                                                   "source_label": "smoke", "event_kind": "file", "summary": "again"},
                           files={"file": ("smoke.txt", payload, "text/plain")})
    check("identical evidence is refused, not stored twice", duplicate.status_code == 409, str(duplicate.status_code))

    check("another account cannot download it", mallory.get(f"/api/evidence/{evidence_id}/download", params={"tenant_id": tenant}).status_code in {403, 404})
    check("another account cannot list the case", mallory.get("/api/evidence", params={"tenant_id": tenant, "case_id": case_id}).status_code in {403, 404})

    enrol = alice.post("/api/firstlight/native-sensors/enrollments", json={"tenant_id": tenant, "case_id": case_id, "name": f"smoke-{tag}"})
    sensor = enrol.json() if enrol.status_code == 201 else {}
    check("enrol a native sensor (key shown once)", bool(sensor.get("sensor_key")), enrol.text[:200])
    if sensor.get("sensor_key"):
        events = [event_record("smoke:auth", "auth_failed", f"Failed password for invalid user smoke{i} from 192.0.2.{i} port 22".encode(),
                               observed_at=int(time.time()) - 60 + i, cursor=f"smoke-{tag}-{i}") for i in range(3)]
        body, headers = create_signed_batch(sensor["sensor_id"], events, bytes.fromhex(sensor["sensor_key"]))
        device_headers = {**protection_headers(), **({"X-Forwarded-Proto": "https"} if local else {})}
        with httpx.Client(base_url=base, timeout=60, headers=device_headers) as device:
            sent = device.post("/api/firstlight/native-sensors/events", content=body, headers=headers)
            check("signed sensor batch accepted", sent.status_code == 202 and sent.json().get("received") == 3, sent.text[:200])
            replay = device.post("/api/firstlight/native-sensors/events", content=body, headers=headers)
            check("replayed batch refused", replay.status_code in {401, 409}, str(replay.status_code))
            forged = dict(headers)
            forged["X-FIRSTLIGHT-Signature"] = "0" * 64
            check("forged signature refused", device.post("/api/firstlight/native-sensors/events", content=body, headers=forged).status_code == 401)
        listed = alice.get("/api/evidence", params={"tenant_id": tenant, "case_id": case_id}).json().get("evidence", [])
        check("sensor events stored as case evidence", sum(1 for e in listed if e.get("source_label") == "FIRSTLIGHT Native Sensor") == 3)

    job = alice.post("/api/firstlight/jobs", json={"tenant_id": tenant, "case_id": case_id, "idempotency_key": f"smoke-{tag}"})
    job_id = job.json().get("job", {}).get("id") if job.status_code in {200, 202} else None
    check("queue an investigation", bool(job_id), job.text[:200])
    if job_id and args.wait_for_worker:
        deadline, status = time.time() + args.wait_for_worker, ""
        while time.time() < deadline:
            status = alice.get("/api/firstlight/jobs", params={"tenant_id": tenant, "job_id": job_id}).json().get("job", {}).get("status", "")
            if status in {"succeeded", "failed"}:
                break
            time.sleep(5)
        check("worker completed the investigation", status == "succeeded", status)
        reports = alice.get("/api/reports", params={"tenant_id": tenant, "case_id": case_id})
        check("investigation report stored", reports.status_code == 200 and len(reports.json().get("reports", [])) >= 1, reports.text[:200])

    check("sign out", alice.post("/api/auth/logout").status_code in {200, 204})
    check("signed-out session is refused", alice.get("/api/auth/session").status_code == 401)
    failed = [name for name, ok, _ in check.results if not ok]
    print(json.dumps({"passed": len(check.results) - len(failed), "failed": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
