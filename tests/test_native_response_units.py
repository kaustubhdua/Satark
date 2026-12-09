"""Static checks that the deployed units match the privilege-separation design."""
from __future__ import annotations

import configparser
from pathlib import Path

DEPLOY = Path(__file__).resolve().parents[1] / "deploy" / "firstlight"
ROOT = Path(__file__).resolve().parents[1]


def unit(name):
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read_string((DEPLOY / name).read_text())
    return parser


def test_network_facing_agent_has_no_capabilities_and_cannot_gain_any():
    service = unit("satark-firstlight-response.service")["Service"]
    assert service["User"] == "satark-sensor"
    assert service["CapabilityBoundingSet"] == ""
    assert service["AmbientCapabilities"] == ""
    assert service["NoNewPrivileges"] == "true"
    assert "AF_NETLINK" not in service["RestrictAddressFamilies"]


def test_helper_socket_is_private_to_the_sensor_user_and_bounded():
    socket = unit("satark-firstlight-response-helper.socket")["Socket"]
    assert socket["SocketUser"] == "satark-sensor" and socket["SocketMode"] == "0600"
    assert socket["Accept"] == "yes" and int(socket["MaxConnections"]) <= 8


def test_helper_service_holds_only_net_admin_and_is_sandboxed():
    service = unit("satark-firstlight-response-helper@.service")["Service"]
    assert service["CapabilityBoundingSet"] == "CAP_NET_ADMIN"
    assert service["NoNewPrivileges"] == "true" and service["ProtectSystem"] == "strict"
    assert service["StandardInput"] == "socket"
    assert "-I" in service["ExecStart"] and "serve-stdio" in service["ExecStart"]
    assert set(service["RestrictAddressFamilies"].split()) == {"AF_UNIX", "AF_NETLINK"}


def test_installer_installs_all_units_and_never_creates_sudoers_access():
    installer = (ROOT / "scripts" / "install_firstlight_native_sensor.sh").read_text()
    for name in ("satark-firstlight-response-helper.socket", "satark-firstlight-response-helper@.service"):
        assert name in installer
    assert "NOPASSWD" not in installer and "rm -f /etc/sudoers.d/satark-firstlight-response" in installer
