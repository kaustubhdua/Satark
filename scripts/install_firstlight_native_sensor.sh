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
install -o root -g root -m 0755 "$SOURCE_DIR/scripts/satark_firstlight_response.py" /usr/local/sbin/satark-firstlight-response
printf '%s\n' 'satark-sensor ALL=(root) NOPASSWD: /usr/local/sbin/satark-firstlight-response' > /etc/sudoers.d/satark-firstlight-response
chmod 0440 /etc/sudoers.d/satark-firstlight-response
if command -v visudo >/dev/null 2>&1; then visudo -cf /etc/sudoers.d/satark-firstlight-response >/dev/null; fi
python3 -m venv /opt/satark-firstlight/venv

for unit in satark-firstlight-collect.service satark-firstlight-collect.timer satark-firstlight-upload.service satark-firstlight-upload.timer satark-firstlight-response.service satark-firstlight-response.timer; do
  install -o root -g root -m 0644 "$SOURCE_DIR/deploy/firstlight/$unit" "/etc/systemd/system/$unit"
done

if [ ! -f /etc/satark-firstlight/agent.env ]; then
  cat > /etc/satark-firstlight/agent.env <<'EOF'
FIRSTLIGHT_SENSOR_URL=https://YOUR_FIRSTLIGHT_HOST/api/firstlight/native-sensors/events
FIRSTLIGHT_SENSOR_ID=YOUR_ENROLLED_SENSOR_UUID
EOF
  chmod 0600 /etc/satark-firstlight/agent.env
fi

echo "Install complete. Configure /etc/satark-firstlight/agent.env and install the one-time sensor key at /etc/satark-firstlight/sensor.key (root:root, mode 0600)."
echo "If your distribution uses /var/log/secure, edit satark-firstlight-collect.service before enabling it."
echo "Before enabling response polling, edit /etc/satark-firstlight/protected-networks.txt with every protected management/API/VPN CIDR (root:root, mode 0600). Empty or invalid exclusions make endpoint response fail closed."
echo "Then run: systemctl daemon-reload && systemctl enable --now satark-firstlight-collect.timer satark-firstlight-upload.timer"
