#!/usr/bin/env bash
# Destructive-to-firewall acceptance test. Run ONLY on a disposable Linux VM
# with nftables and the installed FIRSTLIGHT units. It creates and removes the
# dedicated satark_firstlight nftables table and never touches other tables.
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "Run this acceptance test as root on a disposable Linux host." >&2
  exit 2
fi
for command in systemctl nft runuser python3; do
  command -v "$command" >/dev/null || { echo "Missing required command: $command" >&2; exit 77; }
done
id satark-sensor >/dev/null 2>&1 || { echo "satark-sensor account is not installed." >&2; exit 77; }
systemctl is-active --quiet satark-firstlight-firewall.service || {
  echo "The separate privileged firewall service is not active." >&2; exit 77;
}
if systemctl show satark-firstlight-response.service -p AmbientCapabilities -p CapabilityBoundingSet --value | grep -qi 'cap_net_admin'; then
  echo "FAIL: unprivileged response agent unit still receives CAP_NET_ADMIN." >&2
  exit 1
fi
if ! systemctl show satark-firstlight-firewall.service -p AmbientCapabilities -p CapabilityBoundingSet --value | grep -qi 'cap_net_admin'; then
  echo "FAIL: isolated firewall service does not receive CAP_NET_ADMIN." >&2
  exit 1
fi
[[ -f /etc/satark-firstlight/response-enabled ]] || { echo "Local response enable file is missing." >&2; exit 77; }
[[ "$(cat /etc/satark-firstlight/response-enabled)" == "enabled" ]] || {
  echo "Local response remains disabled; enable it only after separate security acceptance." >&2; exit 77;
}
[[ -f /etc/satark-firstlight/protected-networks.txt ]] || { echo "Protected network policy is missing." >&2; exit 77; }
if nft list table inet satark_firstlight >/dev/null 2>&1; then
  echo "The dedicated FIRSTLIGHT nftables table already exists; refusing to alter pre-existing state." >&2
  exit 77
fi

TARGET_IP="${FIRSTLIGHT_ACCEPTANCE_TEST_IP:-8.8.8.8}"
COMMAND_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
CREATED=0
cleanup() {
  if [[ "$CREATED" == "1" ]]; then
    nft delete table inet satark_firstlight >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

send_request() {
  runuser -u satark-sensor -- python3 - "$COMMAND_ID" "$TARGET_IP" <<'PY'
import json
import socket
import sys
payload = {
    "action": "block_ip",
    "address": sys.argv[2],
    "ttl_seconds": 300,
    "command_id": sys.argv[1],
}
client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
client.settimeout(10)
client.connect("/run/satark-firstlight-response/control.sock")
client.sendall(json.dumps(payload, separators=(",", ":")).encode() + b"\\n")
raw = client.recv(16385)
client.close()
if len(raw) > 16384 or not raw.endswith(b"\\n"):
    raise SystemExit("invalid helper response framing")
result = json.loads(raw[:-1].decode())
print(json.dumps(result, separators=(",", ":")))
PY
}

CREATED=1
FIRST="$(send_request)"
python3 - "$FIRST" "$COMMAND_ID" "$TARGET_IP" <<'PY'
import json, sys
value = json.loads(sys.argv[1])
if value.get("status") != "applied" or value.get("command_id") != sys.argv[2]:
    raise SystemExit("firewall helper did not apply the requested command")
if value.get("address") != sys.argv[3] or value.get("ttl_seconds") != 300:
    raise SystemExit("firewall helper result does not match the approved target/TTL")
PY
nft -j list set inet satark_firstlight blocked_ipv4 | grep -Fq "$TARGET_IP" || {
  echo "FAIL: nftables set does not contain the approved test IP." >&2; exit 1;
}
SECOND="$(send_request)"
python3 - "$SECOND" "$COMMAND_ID" "$TARGET_IP" <<'PY'
import json, sys
value = json.loads(sys.argv[1])
if value.get("status") != "applied" or value.get("command_id") != sys.argv[2] or value.get("address") != sys.argv[3]:
    raise SystemExit("duplicate command delivery did not return the durable prior receipt")
PY
echo "PASS: unprivileged sensor IPC, isolated CAP_NET_ADMIN executor, fixed policy, temporary nftables state and at-most-once receipt verified."
echo "The test table will be removed on exit. This does not certify production response readiness."
