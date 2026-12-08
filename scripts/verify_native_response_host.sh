#!/usr/bin/env bash
# Read-only independent operator verification of a FIRSTLIGHT nftables block.
set -euo pipefail
if [[ $# -ne 1 ]]; then echo "Usage: $0 <public-ip-address>" >&2; exit 2; fi
ADDRESS="$1"
python3 - "$ADDRESS" <<'PY'
import ipaddress, sys
address = ipaddress.ip_address(sys.argv[1])
if not address.is_global:
    raise SystemExit("Only a globally routable IP can be verified.")
PY
if [[ "$ADDRESS" == *:* ]]; then SET_NAME=blocked_ipv6; else SET_NAME=blocked_ipv4; fi
OUTPUT="$(nft -j list set inet satark_firstlight "$SET_NAME")"
PYTHON_CODE="$(cat <<'PY'
import json, sys
address, set_name = sys.argv[1:]
payload = json.load(sys.stdin)
for row in payload.get("nftables", []):
    element = row.get("element", {}) if isinstance(row, dict) else {}
    if element.get("name") != set_name:
        continue
    for item in element.get("elem", []):
        if not isinstance(item, dict) or item.get("val") != address:
            continue
        timeout = item.get("timeout")
        if isinstance(timeout, (int, float)) and 0 < timeout <= 305000:
            print(f"VERIFIED: {address} is present in {set_name} with {timeout} ms remaining.")
            raise SystemExit(0)
raise SystemExit(f"NOT VERIFIED: {address} is not present with a valid temporary expiry.")
PY
)"
printf '%s' "$OUTPUT" | python3 -c "$PYTHON_CODE" "$ADDRESS" "$SET_NAME"
