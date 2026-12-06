#!/usr/bin/env python3
"""Exercise SATARK's evidence object store and SMTP mail code against real protocol servers run locally.

  S3:   moto's ThreadedMotoServer speaks the S3 REST protocol over HTTP. SATARK talks to it through boto3 with
        SATARK_S3_ENDPOINT_URL, exactly as it would to MinIO, R2 or AWS.
  SMTP: aiosmtpd runs a real SMTP server, once with STARTTLS (port 587 style) and once with implicit TLS.

This proves the code paths work end to end over the wire. It does not prove a particular hosted provider
(AWS, SES, ...) accepts your credentials; run SATARK against that provider once to confirm.

  pip install "moto[server]" aiosmtpd boto3
  python scripts/check_s3_smtp_local.py [--cert cert.pem --key key.pem]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def make_cert(directory: Path) -> tuple[Path, Path]:
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
         "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        check=True, capture_output=True)
    return cert, key


def check_s3() -> None:
    import boto3
    from moto.server import ThreadedMotoServer

    server = ThreadedMotoServer(port=0, verbose=False)
    server.start()
    host, port = server.get_host_and_port()
    endpoint = f"http://{host}:{port}"
    os.environ.update({
        "SATARK_EVIDENCE_BACKEND": "s3", "SATARK_S3_BUCKET": "satark-evidence", "SATARK_S3_PREFIX": "evidence/",
        "SATARK_S3_ENDPOINT_URL": endpoint, "SATARK_S3_REGION": "us-east-1", "SATARK_S3_SSE": "AES256",
        "AWS_ACCESS_KEY_ID": "local", "AWS_SECRET_ACCESS_KEY": "local-secret",
    })
    try:
        boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1").create_bucket(Bucket="satark-evidence")
        import evidence_store as store

        tenant, case, ev1, ev2 = (str(uuid.uuid4()) for _ in range(4))
        raw = os.urandom(300_000)
        digest = hashlib.sha256(raw).hexdigest()
        key = store.put_object(tenant, case, ev1, raw, digest)
        assert store.is_s3_key(key) and key.startswith(f"s3://satark-evidence/evidence/{tenant}/{case}/"), key
        assert store.get_object(key) == raw, "round trip changed the bytes"
        head = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1").head_object(
            Bucket="satark-evidence", Key=key.split("/", 3)[3])
        assert head["Metadata"]["sha256"] == digest, "sha256 metadata missing"
        assert head.get("ServerSideEncryption") == "AES256", "server-side encryption header missing"
        store.delete_object(key)
        try:
            store.get_object(key)
        except store.EvidenceNotFound:
            pass
        else:
            raise AssertionError("deleted object was still readable")
        # Wrong endpoint must surface as a clean store error, never a raw exception or a leaked secret.
        os.environ["SATARK_S3_ENDPOINT_URL"] = "http://127.0.0.1:1"
        try:
            store.put_object(tenant, case, ev2, b"x", hashlib.sha256(b"x").hexdigest())
        except store.EvidenceStoreError as exc:
            assert "local-secret" not in str(exc)
        else:
            raise AssertionError("unreachable store did not raise")
        print("S3 object store: put, get, sha256 metadata, SSE header, delete, not-found and outage handling OK")
    finally:
        server.stop()


class _Inbox:
    def __init__(self) -> None:
        self.messages: list = []

    async def handle_DATA(self, server, session, envelope):  # noqa: N802 (aiosmtpd API)
        self.messages.append(envelope)
        return "250 OK"


def free_port() -> int:
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def check_smtp(cert: Path, key: Path) -> None:
    from aiosmtpd.controller import Controller

    os.environ["SSL_CERT_FILE"] = str(cert)  # trust our throw-away CA for ssl.create_default_context()
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert), str(key))
    import satark_backend as backend

    base = {"SATARK_SMTP_HOST": "localhost", "SATARK_SMTP_FROM": "noreply@satark.test", "SATARK_SMTP_USERNAME": "",
            "SATARK_SMTP_PASSWORD": ""}
    for mode in ("starttls", "ssl"):
        inbox = _Inbox()
        port = free_port()
        controller = Controller(inbox, hostname="127.0.0.1", port=port,
                                tls_context=context if mode == "starttls" else None,
                                ssl_context=context if mode == "ssl" else None, require_starttls=False)
        controller.start()
        try:
            env = dict(base, SATARK_SMTP_PORT=str(port),
                       SATARK_SMTP_USE_SSL="true" if mode == "ssl" else "false")
            os.environ.update(env)
            backend.send_password_reset_email("analyst@example.org", "https://satark.example/reset-password?token=abc123")
            backend.send_workspace_invitation_email("new@example.org", "https://satark.example/accept-invitation?token=inv9", "analyst")
            backend.send_email_verification_email("v@example.org", "https://satark.example/verify-email?token=ver7")
            deadline = time.time() + 5
            while len(inbox.messages) < 3 and time.time() < deadline:
                time.sleep(0.05)
            assert len(inbox.messages) == 3, f"{mode}: expected 3 messages, got {len(inbox.messages)}"
            body = " ".join(m.content.decode("utf-8", "replace") for m in inbox.messages)
            for token in ("abc123", "inv9", "ver7"):
                assert token in body, f"{mode}: link token {token} missing from delivered mail"
            assert {m.rcpt_tos[0] for m in inbox.messages} == {"analyst@example.org", "new@example.org", "v@example.org"}
            print(f"SMTP ({mode}): password reset, invitation and verification e-mails delivered with working links")
        finally:
            controller.stop()
    os.environ["SATARK_SMTP_PORT"] = "1"
    os.environ["SATARK_SMTP_USE_SSL"] = "false"
    try:
        backend.send_smtp_email("a@example.org", "x", "y")
    except Exception:
        print("SMTP outage: send raises instead of silently dropping the message OK")
    else:
        raise AssertionError("send to a closed port did not raise")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cert")
    parser.add_argument("--key")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = (Path(args.cert), Path(args.key)) if args.cert and args.key else make_cert(Path(tmp))
        check_s3()
        check_smtp(cert, key)
    print("All local S3 and SMTP integration checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
