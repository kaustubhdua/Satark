#!/usr/bin/env python3
"""Run SATARK's Wazuh Indexer connector against scripts/wazuh_indexer_standin.py (a stand-in, not Wazuh).

Checks the agent allow-list, point-in-time paging, time filtering and credential rejection. A pass proves the
connector's request/response handling; it does not prove behaviour against a real Wazuh deployment.
"""
import os
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
import firstlight_wazuh as w  # noqa: E402
import wazuh_indexer_standin as standin  # noqa: E402


def main() -> int:
    server = standin.serve(0, "reader", "pw-pw-pw")
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ.update(FIRSTLIGHT_WAZUH_INDEXER_URL=f"http://127.0.0.1:{port}", FIRSTLIGHT_WAZUH_INDEXER_USERNAME="reader",
                      FIRSTLIGHT_WAZUH_INDEXER_PASSWORD="pw-pw-pw", FIRSTLIGHT_WAZUH_ALLOW_HTTP="true",
                      FIRSTLIGHT_WAZUH_ALLOWED_AGENT_IDS="001")
    client = w.WazuhIndexerClient(w.WazuhIndexerConfig.from_env())
    events = client.fetch_alerts(limit=100)
    assert len(events) == 8 and all(e["details"]["agent_id"] == "001" for e in events), "agent allow-list not enforced"
    pit, cursor, seen = client.open_point_in_time(), None, []
    while True:
        page, cursor, pit = client.fetch_alert_page(pit_id=pit, limit=3, search_after=cursor)
        seen += page
        if len(page) < 3:
            break
    client.close_point_in_time(pit)
    assert len(seen) == 8 and len({e["details"]["document_id"] for e in seen}) == 8, "PIT paging lost or duplicated alerts"
    assert len(client.fetch_alerts(limit=100, since="2026-12-05T09:00:20Z")) == 2, "time filter wrong"
    os.environ["FIRSTLIGHT_WAZUH_INDEXER_PASSWORD"] = "wrong"
    try:
        w.WazuhIndexerClient(w.WazuhIndexerConfig.from_env()).fetch_alerts(limit=5)
    except w.WazuhConnectorError:
        pass
    else:
        raise AssertionError("bad credentials were accepted")
    print("Wazuh connector vs stand-in: allow-list, PIT paging (8 alerts / pages of 3), time filter, bad credentials OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
