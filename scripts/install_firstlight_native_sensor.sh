#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this installer as root." >&2
  exit 1
fi

SOURCE_DIR=${1:-"$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"}
for file in satark_native_sensor.py firstlight_native_agent.py firstlight_native_protocol.py scripts/satark_firstlight_response.py; do
  [ -f "$SOURCE_DIR/$file" ] || { echo "Missing $SOURCE_DIR/$file" >&2; exit 1; }
done

if ! id satark-sensor >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/satark-firstlight --create-home --shell /usr/sbin/nologin satark-sensor
fi
install -d -o root -g root -m 0755 /opt/satark-firstlight
install -d -o root -g root -m 0700 /etc/satark-firstlight
if [ ! -f /etc/satark-firstlight/protected-networks.txt ]; then
  cat > /etc/satark-firstlight/protected-networks.txt <<'EOF'
# Add every management, API, VPN, bastion and critical infrastructure CIDR.
# Response remains fail-closed until at least one valid CIDR is configured.
EOF
  chown root:root /etc/satark-firstlight/protected-networks.txt
  chmod 0600 /etc/satark-firstlight/protected-networks.txt
fi
install -d -o satark-sensor -g satark-sensor -m 0700 /var/lib/satark-firstlight
install -o root -g root -m 0755 "$SOURCE_DIR/satark_native_sensor.py" /opt/satark-firstlight/
install -o root -g root -m 0755 "$SOURCE_DIR/firstlight_native_agent.py" /opt/satark-firstlight/
install -o root -g root -m 0644 "$SOURCE_DIR/firstlight_native_protocol.py" /opt/satark-firstlight/
install -d -o root -g root -m 0755 /usr/local/libexec
install -o root -g root -m 0755 "$SOURCE_DIR/scripts/satark_firstlight_response.py" /usr/local/libexec/satark-firstlight-response-daemon
# Remove legacy sudoers/direct-helper grants from previous native response installers.
rm -f /etc/sudoers.d/satark-firstlight-response /usr/local/sbin/satark-firstlight-response
python3 -m venv /opt/satark-firstlight/venv

for unit in satark-firstlight-collect.service satark-firstlight-collect.timer satark-firstlight-upload.service satark-firstlight-upload.timer satark-firstlight-response.service satark-firstlight-response.timer satark-firstlight-firewall.service; do
  install -o root -g root -m 0644 "$SOURCE_DIR/deploy/firstlight/$unit" "/etc/systemd/system/$unit"
done

if [ ! -f /etc/satark-firstlight/response-enabled ]; then
  printf 'disabled\\n' > /etc/satark-firstlight/response-enabled
  chown root:root /etc/satark-firstlight/response-enabled
  chmod 0600 /etc/satark-firstlight/response-enabled
fi

if [ ! -f /etc/satark-firstlight/agent.env ]; then
  cat > /etc/satark-firstlight/agent.env <<'EOF'
FIRSTLIGHT_SENSOR_URL=https://YOUR_FIRSTLIGHT_HOST/api/firstlight/native-sensors/events
FIRSTLIGHT_SENSOR_ID=YOUR_ENROLLED_SENSOR_UUID
EOF
  chmod 0600 /etc/satark-firstlight/agent.env
fi

echo "Install complete. Configure /etc/satark-firstlight/agent.env and install the one-time sensor key at /etc/satark-firstlight/sensor.key (root:root, mode 0600)."
echo "If your distribution uses /var/log/secure, edit satark-firstlight-collect.service before enabling it."
echo "Native response is disabled locally by /etc/satark-firstlight/response-enabled. It remains disabled until you explicitly write 'enabled' to that root-owned mode-0600 file after acceptance."
echo "The privileged firewall executor runs separately with CAP_NET_ADMIN; the collector/uploader/command agent has no network-administration capability."
echo "Before enabling response, configure /etc/satark-firstlight/protected-networks.txt with every management/API/VPN CIDR (root:root, mode 0600), then review the native response host-acceptance runbook."
echo "Then run: systemctl daemon-reload && systemctl enable --now satark-firstlight-collect.timer satark-firstlight-upload.timer"

