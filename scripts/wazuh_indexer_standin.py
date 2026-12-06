#!/usr/bin/env python3
"""A small, local stand-in for the Wazuh Indexer (OpenSearch) read API that FIRSTLIGHT uses.

It is NOT Wazuh. It exists so SATARK's connector, paging, agent allow-list, time filter, integrity sealing and
investigation can be run end to end without a Wazuh deployment. It implements exactly the calls the connector makes:

  POST   /<index>/_search/point_in_time?keep_alive=5m
  DELETE /_search/point_in_time
  POST   /_search            (PIT + search_after paging, bool filter: terms agent.id, range @timestamp)
  POST   /<index>/_search    (from/size paging)

Alerts are built from real syslog/auth.log lines using the real Wazuh rule IDs, levels and groups for those events
(5710, 5760, 5763, 5715, 5402, 5503). Real Wazuh would produce the same document shape. Basic auth is enforced.

  python scripts/wazuh_indexer_standin.py --port 9200 --user admin --password secret [--tls-cert c.pem --tls-key k.pem]
"""
from __future__ import annotations

import argparse
import base64
import hmac
import json
import re
import ssl
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

INDEX = "wazuh-alerts-4.x-2026.12.05"
MANAGER = {"name": "wazuh-standin"}

# (regex, rule id, level, description, groups, mitre ids)
RULES = [
    (re.compile(r"Failed password for invalid user"), "5710", 5, "sshd: Attempt to login using a non-existent user",
     ["syslog", "sshd", "authentication_failed"], ["T1110"]),
    (re.compile(r"Failed password for"), "5760", 5, "sshd: authentication failed.",
     ["syslog", "sshd", "authentication_failed"], ["T1110"]),
    (re.compile(r"Accepted (?:password|publickey) for"), "5715", 3, "sshd: authentication success.",
     ["syslog", "sshd", "authentication_success"], ["T1078"]),
    (re.compile(r"sudo: .*COMMAND=/bin/(?:ba)?sh"), "5402", 3, "Successful sudo to ROOT executed.",
     ["syslog", "sudo"], ["T1548.003"]),
    (re.compile(r"pam_unix\(sshd:auth\): authentication failure"), "5503", 5, "PAM: User login failed.",
     ["pam", "syslog", "authentication_failed"], ["T1110"]),
]
SAMPLE_LOG = """\
Dec  5 09:00:01 web-01 sshd[2201]: Failed password for invalid user admin from 198.51.100.23 port 40122 ssh2
Dec  5 09:00:04 web-01 sshd[2203]: Failed password for invalid user oracle from 198.51.100.23 port 40130 ssh2
Dec  5 09:00:09 web-01 sshd[2207]: Failed password for root from 198.51.100.23 port 40144 ssh2
Dec  5 09:00:12 web-01 sshd[2209]: Failed password for root from 198.51.100.23 port 40152 ssh2
Dec  5 09:00:15 web-01 sshd[2211]: Failed password for root from 198.51.100.23 port 40160 ssh2
Dec  5 09:00:19 web-01 sshd[2213]: Failed password for deploy from 198.51.100.23 port 40170 ssh2
Dec  5 09:00:24 web-01 sshd[2215]: Accepted password for deploy from 198.51.100.23 port 40178 ssh2
Dec  5 09:01:02 web-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash
Dec  5 09:07:40 db-02 sshd[880]: Accepted publickey for backup from 10.0.4.7 port 51122 ssh2
Dec  5 09:09:13 db-02 sshd[912]: Failed password for backup from 203.0.113.77 port 44000 ssh2
"""
AGENTS = {"web-01": "001", "db-02": "002"}


def build_alerts(log: str, year: int = 2026) -> list[dict]:
    alerts: list[dict] = []
    for line in log.splitlines():
        m = re.match(r"(\w{3})\s+(\d+)\s+([\d:]{8})\s+(\S+)\s+(.*)", line)
        if not m:
            continue
        when = datetime.strptime(f"{m[1]} {m[2]} {year} {m[3]}", "%b %d %Y %H:%M:%S").replace(tzinfo=timezone.utc)
        host, message = m[4], m[5]
        for pattern, rule_id, level, description, groups, mitre in RULES:
            if pattern.search(message):
                data = {}
                ip = re.search(r"from (\d+\.\d+\.\d+\.\d+)", message)
                user = re.search(r"(?:for (?:invalid user )?|USER=)(\w+)", message)
                if ip:
                    data["srcip"] = ip[1]
                if user:
                    data["dstuser"] = user[1]
                alerts.append({
                    "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
                    "agent": {"id": AGENTS.get(host, "003"), "name": host},
                    "manager": MANAGER,
                    "rule": {"id": rule_id, "level": level, "description": description, "groups": groups,
                             "mitre": {"id": mitre}, "firedtimes": 1},
                    "decoder": {"name": "sshd" if "sshd" in message else "sudo"},
                    "data": data, "full_log": line, "location": "/var/log/auth.log",
                })
                break
    return alerts


def epoch_ms(stamp: str) -> int:
    return int(datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.000+0000").replace(tzinfo=timezone.utc).timestamp() * 1000)


def parse_bound(value: str) -> int:
    value = value.replace("Z", "+00:00")
    return int(datetime.fromisoformat(value).timestamp() * 1000)


class Store:
    def __init__(self, alerts: list[dict]):
        self.docs = [{"_index": INDEX, "_id": uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(a, sort_keys=True)).hex[:20],
                      "_source": a, "_ts": epoch_ms(a["@timestamp"])} for a in alerts]
        self.pits: dict[str, list[dict]] = {}
        self.lock = threading.Lock()

    def snapshot(self) -> list[dict]:
        return sorted(self.docs, key=lambda d: (d["_ts"], d["_id"]))

    def run(self, body: dict, docs: list[dict]) -> dict:
        filters = body.get("query", {}).get("bool", {}).get("filter", [])
        out = docs
        for f in filters:
            if "terms" in f and "agent.id" in f["terms"]:
                allowed = set(f["terms"]["agent.id"])
                out = [d for d in out if d["_source"]["agent"]["id"] in allowed]
            if "range" in f and "@timestamp" in f["range"]:
                rng = f["range"]["@timestamp"]
                if "gte" in rng:
                    out = [d for d in out if d["_ts"] >= parse_bound(rng["gte"])]
                if "lte" in rng:
                    out = [d for d in out if d["_ts"] <= parse_bound(rng["lte"])]
        order = "asc"
        sort = body.get("sort")
        if sort and isinstance(sort[0], dict):
            order = next(iter(sort[0].values())).get("order", "asc")
        out = sorted(out, key=lambda d: (d["_ts"], d["_id"]), reverse=(order == "desc"))
        after = body.get("search_after")
        if after:
            ts, tie = after[0], after[1] if len(after) > 1 else None
            def past(d):
                key = (d["_ts"], d["_id"])
                return key > (ts, tie or "") if order == "asc" else key < (ts, tie or "￿")
            out = [d for d in out if past(d)]
        start = int(body.get("from", 0))
        size = int(body.get("size", 10))
        page = out[start:start + size]
        hits = [{"_index": d["_index"], "_id": d["_id"], "_score": None, "_source": d["_source"],
                 "sort": [d["_ts"], d["_id"]]} for d in page]
        return {"took": 1, "timed_out": False, "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
                "hits": {"total": {"value": len(out), "relation": "eq"}, "max_score": None, "hits": hits}}


def make_handler(store: Store, user: str, password: str):
    expected = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # keep test output quiet
            pass

        def _send(self, status: int, payload: dict) -> None:
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            if hmac.compare_digest(self.headers.get("Authorization", ""), expected):
                return True
            self._send(401, {"error": {"type": "security_exception", "reason": "missing or invalid credentials"}, "status": 401})
            return False

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if not length:
                return {}
            try:
                return json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return {}

        def do_POST(self):  # noqa: N802
            if not self._authorized():
                return
            url = urlsplit(self.path)
            body = self._body()
            if url.path.endswith("/_search/point_in_time"):
                if parse_qs(url.query).get("keep_alive", [""])[0] not in {"30s", "1m", "2m", "5m"}:
                    return self._send(400, {"error": "keep_alive required", "status": 400})
                pit = uuid.uuid4().hex + uuid.uuid4().hex
                with store.lock:
                    store.pits[pit] = store.snapshot()
                return self._send(200, {"pit_id": pit, "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
                                        "creation_time": int(datetime.now(timezone.utc).timestamp() * 1000)})
            if url.path.endswith("/_search"):
                pit = (body.get("pit") or {}).get("id")
                if pit:
                    with store.lock:
                        docs = store.pits.get(pit)
                    if docs is None:
                        return self._send(404, {"error": {"type": "search_context_missing_exception"}, "status": 404})
                    result = store.run(body, docs)
                    result["pit_id"] = pit
                    return self._send(200, result)
                return self._send(200, store.run(body, store.snapshot()))
            self._send(404, {"error": "not found", "status": 404})

        def do_DELETE(self):  # noqa: N802
            if not self._authorized():
                return
            if urlsplit(self.path).path == "/_search/point_in_time":
                pit = self._body().get("pit_id")
                with store.lock:
                    freed = store.pits.pop(pit, None) is not None
                return self._send(200, {"pits": [{"successful": freed, "pit_id": pit}]})
            self._send(404, {"error": "not found", "status": 404})

        def do_GET(self):  # noqa: N802
            if not self._authorized():
                return
            self._send(200, {"name": "wazuh-standin", "cluster_name": "satark-local", "tagline": "stand-in, not Wazuh"})

    return Handler


def serve(port: int, user: str, password: str, log: str = SAMPLE_LOG, cert: str | None = None, key: str | None = None,
          host: str = "127.0.0.1") -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), make_handler(Store(build_alerts(log)), user, password))
    if cert and key:
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=9200)
    parser.add_argument("--user", default="satark_reader")
    parser.add_argument("--password", required=True)
    parser.add_argument("--log", help="auth.log file to turn into alerts (default: built-in sample)")
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    args = parser.parse_args()
    text = open(args.log, encoding="utf-8").read() if args.log else SAMPLE_LOG
    server = serve(args.port, args.user, args.password, text, args.tls_cert, args.tls_key)
    print(f"Wazuh Indexer stand-in on {'https' if args.tls_cert else 'http'}://127.0.0.1:{args.port} "
          f"({len(build_alerts(text))} alerts)")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
