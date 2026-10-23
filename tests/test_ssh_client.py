"""Unit tests for OPNsense SSH client."""

from unittest.mock import MagicMock

import pytest

from mcp_opnsense.config import Config
from mcp_opnsense.ssh_client import OPNsenseSSHClient, OPNsenseSSHError


@pytest.fixture
def test_config():
    return Config(
        url="https://192.168.1.1",
        api_key="",
        api_secret="",
        verify_ssl=False,
        timeout=10.0,
        ssh_enabled=True,
        ssh_host="192.168.1.1",
        ssh_port=22,
        ssh_user="root",
        ssh_key_path=None,
        ssh_key_passphrase=None,
        ssh_password="password",
        ssh_timeout=5.0,
        readonly=False,
    )


def test_ssh_disabled(test_config):
    test_config.ssh_enabled = False
    client = OPNsenseSSHClient(test_config)
    with pytest.raises(OPNsenseSSHError) as exc:
        client.execute_command("uptime")
    assert "SSH is disabled" in str(exc.value)


def test_ssh_execute_command(test_config, monkeypatch):
    client = OPNsenseSSHClient(test_config)

    mock_channel = MagicMock()
    mock_channel.recv_exit_status.return_value = 0

    mock_stdout = MagicMock()
    mock_stdout.read.return_value = b"FreeBSD 14.1-RELEASE\n"
    mock_stdout.channel = mock_channel

    mock_stderr = MagicMock()
    mock_stderr.read.return_value = b""

    mock_ssh = MagicMock()
    mock_ssh.exec_command.return_value = (MagicMock(), mock_stdout, mock_stderr)

    monkeypatch.setattr(client, "_ensure_connected", MagicMock(return_value=mock_ssh))

    result = client.execute_command("uname -a")
    assert result["success"] is True
    assert result["exit_code"] == 0
    assert "FreeBSD" in result["stdout"]


def test_ssh_execute_command_with_sudo(test_config, monkeypatch):
    test_config.ssh_user = "admin"
    test_config.ssh_use_sudo = True
    test_config.ssh_sudo_password = "secret_sudo_password"

    client = OPNsenseSSHClient(test_config)

    mock_channel = MagicMock()
    mock_channel.recv_exit_status.return_value = 0

    mock_stdout = MagicMock()
    mock_stdout.read.return_value = b"root\n"
    mock_stdout.channel = mock_channel

    mock_stderr = MagicMock()
    mock_stderr.read.return_value = b""

    mock_stdin = MagicMock()
    mock_ssh = MagicMock()
    mock_ssh.exec_command.return_value = (mock_stdin, mock_stdout, mock_stderr)

    monkeypatch.setattr(client, "_ensure_connected", MagicMock(return_value=mock_ssh))

    result = client.execute_command("whoami")
    assert result["success"] is True
    assert result["stdout"] == "root\n"

    # Verify that sudo su - root was invoked and password was written to stdin
    args, _ = mock_ssh.exec_command.call_args
    assert "sudo -S -p '' su - root -c" in args[0]
    assert "whoami" in args[0]
    mock_stdin.write.assert_called_with("secret_sudo_password\n")


def test_configctl_formatting(test_config, monkeypatch):
    client = OPNsenseSSHClient(test_config)
    mock_exec = MagicMock(return_value={"stdout": "OK", "stderr": "", "exit_code": 0, "success": True})
    monkeypatch.setattr(client, "execute_command", mock_exec)

    client.run_configctl("filter", "reload")
    mock_exec.assert_called_with("configctl filter reload")

    client.run_configctl("interface", "dump", "arp")
    mock_exec.assert_called_with("configctl interface dump arp")
