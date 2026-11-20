"""Readonly command classification, text redaction and POSIX shell wrapping."""

from unittest.mock import MagicMock, Mock

import pytest

from mcp_opnsense.api_client import OPNsenseAPIError
from mcp_opnsense.config import Config
from mcp_opnsense.redaction import redact_text
from mcp_opnsense.ssh_client import OPNsenseSSHClient
from mcp_opnsense.tools.ssh_tools import is_readonly_safe
from mcp_opnsense.tools.vpn import register_vpn_tools


@pytest.mark.parametrize("cmd", [
    "pfctl -sr",
    "pfctl -sr | grep vmx4 | head -20",
    "pfctl -v -s states",
    "sockstat -4 -l",
    "wg show wg0",
    "swanctl --list-sas",
    "ifconfig vmx0",
    "ifconfig -a",
    "arp -an",
    "sysctl net.inet.ip.forwarding",
    "cat /var/log/system/latest.log | tail -n 50",
    "w",
    "configctl interface list ifconfig",
])
def test_readonly_safe_commands(cmd):
    assert is_readonly_safe(cmd)


@pytest.mark.parametrize("cmd", [
    "wget http://x",                 # old prefix check let anything starting with "w" through
    "wg set wg0 peer X remove",
    "cat x; rm -rf /",
    "cat x && reboot",
    "ls $(reboot)",
    "ls `reboot`",
    "grep x > /conf/config.xml",
    "pfctl -F all",
    "pfctl -d",
    "ifconfig vmx0 down",
    "arp -d 192.168.1.5",
    "sysctl net.inet.ip.forwarding=0",
    "sort -o /etc/passwd x",
    "awk 'BEGIN{system(\"reboot\")}'",
    "pkg install foo",
    "swanctl --terminate --ike x",
    "configctl filter reload",
    "sh -c 'pfctl -sr'",
    "",
    "cat 'unterminated",
])
def test_readonly_unsafe_commands(cmd):
    assert not is_readonly_safe(cmd)


def test_redact_text_config_and_key_blocks():
    text = (
        "<user>\n  <name>lukas</name>\n  <password>$2y$11$hash</password>\n"
        "  <authorizedkeys>ssh-ed25519 AAAA</authorizedkeys>\n"
        "  <apikeys>\n    <item><key>ID</key><secret>S</secret></item>\n  </apikeys>\n</user>\n"
        "<cert><crt>PUBLICCERT</crt><prv>PRIVATEB64</prv></cert>\n"
        "<preSharedKey><ident>lukas</ident><Key>eapsecret</Key></preSharedKey>\n"
        "<client><pubkey>PUB=</pubkey><psk>PSK=</psk></client>\n"
        "-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----\n"
        "-----BEGIN OpenVPN Static key V1-----\nabcd\n-----END OpenVPN Static key V1-----\n"
    )
    out = redact_text(text)
    for secret in ("$2y$11$hash", "ID", "S</secret", "PRIVATEB64", "eapsecret", "PSK=",
                   "MIIabc", "abcd"):
        assert secret not in out, secret
    for public in ("lukas", "ssh-ed25519 AAAA", "PUBLICCERT", "PUB="):
        assert public in out, public
    # apikeys container, PEM block and static key each collapse two newlines
    assert out.count("\n") == text.count("\n") - 6


PUB = "RmN1gmGq0siqGUgypGkrCbENrGvvWJMD+WiQ+czVATQ="
PRIV = "SECRETSECRETSECRETSECRETSECRETSECRETSECRET1="
PSK = "PSKPSKPSKPSKPSKPSKPSKPSKPSKPSKPSKPSKPSKPSK1="


def test_redact_text_wireguard_and_swanctl():
    dump = f"{PRIV}\t{PUB}\t51820\toff\n{PUB}\t{PSK}\t1.2.3.4:5\t10.10.10.2/32\t0\t0\t0\toff\n"
    out = redact_text(dump)
    assert PRIV not in out and PSK not in out and out.count(PUB) == 2
    conf = f"[Interface]\nPrivateKey = {PRIV}\n[Peer]\nPublicKey = {PUB}\nPresharedKey = {PSK}\n"
    out = redact_text(conf)
    assert PRIV not in out and PSK not in out and PUB in out
    swan = "secrets {\n  eap-1 {\n    id = lukas\n    secret = s3cr3t\n  }\n}\n"
    assert "s3cr3t" not in redact_text(swan) and "lukas" in redact_text(swan)
    shown = "  private key: (hidden)\n  public key: X\n"
    assert redact_text(shown) == shown


def _client(user: str):
    cfg = Config(url="https://h", api_key="", api_secret="", verify_ssl=False, timeout=5,
                 ssh_enabled=True, ssh_host="h", ssh_port=22, ssh_user=user, ssh_key_path=None,
                 ssh_key_passphrase=None, ssh_password="pw", ssh_use_sudo=user != "root")
    client = OPNsenseSSHClient(cfg)
    stdout = MagicMock()
    stdout.read.return_value = b""
    stdout.channel.recv_exit_status.return_value = 0
    stderr = MagicMock()
    stderr.read.return_value = b""
    ssh = MagicMock()
    ssh.exec_command.return_value = (MagicMock(), stdout, stderr)
    client._ensure_connected = MagicMock(return_value=ssh)
    return client, ssh


@pytest.mark.parametrize("user", ["root", "lukas"])
def test_commands_run_under_posix_sh(user):
    client, ssh = _client(user)
    client.execute_command("pfctl -sr 2>/dev/null | grep 'a b'")
    sent = ssh.exec_command.call_args[0][0]
    assert "/bin/sh -c" in sent
    if user == "root":
        assert sent == "/bin/sh -c 'pfctl -sr 2>/dev/null | grep '\"'\"'a b'\"'\"''"


@pytest.mark.parametrize("user", ["root", "lukas"])
def test_multiline_commands_sent_base64(user):
    import base64

    client, ssh = _client(user)
    script = "cat > /tmp/x <<'EOF'\necho 'hi'!\nEOF\nsh /tmp/x"
    client.execute_command(script)
    sent = ssh.exec_command.call_args[0][0]
    assert "\n" not in sent and "!" not in sent
    encoded = base64.b64encode(script.encode()).decode()
    assert f"echo {encoded} | b64decode -r | /bin/sh" in sent


def test_timeout_error_is_descriptive():
    import socket

    from mcp_opnsense.ssh_client import OPNsenseSSHError

    client, ssh = _client("root")
    ssh.exec_command.side_effect = socket.timeout()
    with pytest.raises(OPNsenseSSHError, match="timed out after 7s"):
        client.execute_command("tcpdump -c 10", timeout=7)
    assert ssh.exec_command.call_args.kwargs["timeout"] == 7


class Registry:
    def tool(self):
        def register(fn):
            setattr(self, fn.__name__, fn)
            return fn
        return register


def test_vpn_status_allowlist_and_active_filter():
    api = Mock()
    api.get.side_effect = lambda ep: {
        "wireguard/service/show": {"rows": [
            {"type": "interface", "name": "RW", "listen-port": "51820", "private-key": "X"},
            {"type": "peer", "name": "lukas", "peer-status": "online", "preshared-key": "P"},
            {"type": "peer", "name": "zdenka", "peer-status": "offline"},
        ]},
        "openvpn/service/search_sessions": {"rows": [
            {"type": "server", "id": "s"}, {"type": "client", "common_name": "stepan"}]},
        "ipsec/sessions/search_phase1": {"rows": [{"name": "c", "connected": False}]},
        "ipsec/leases/pools": {"leases": [{"user": "lukas", "online": True, "address": "10.8.0.1"},
                                          {"user": "x", "online": False}]},
    }[ep]
    reg = Registry()
    register_vpn_tools(reg, api)
    full = reg.opnsense_get_vpn_status()
    assert "X" not in str(full) and "P" not in str(full)
    assert full["wireguard"]["online"] == 1 and len(full["wireguard"]["peers"]) == 2
    assert full["openvpn"]["connected"] == 1
    assert full["ipsec"]["online"] == 1
    active = reg.opnsense_get_vpn_status(active_only=True)
    assert [p["name"] for p in active["wireguard"]["peers"]] == ["lukas"]
    assert active["ipsec"]["connections"] == [] and len(active["ipsec"]["leases"]) == 1


def test_vpn_status_reports_unavailable_without_body():
    api = Mock()
    api.get.side_effect = OPNsenseAPIError("secret body", status_code=404)
    reg = Registry()
    register_vpn_tools(reg, api)
    res = reg.opnsense_get_vpn_status()
    assert res["wireguard"] == {"status": "unavailable", "http_status": 404}
    assert "secret body" not in str(res)
