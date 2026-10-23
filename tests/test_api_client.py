"""Unit tests for OPNsense HTTPS API client."""

from unittest.mock import MagicMock

import pytest

from mcp_opnsense.api_client import OPNsenseAPIClient, OPNsenseAPIError
from mcp_opnsense.config import Config


@pytest.fixture
def test_config():
    return Config(
        url="https://192.168.1.1",
        api_key="my_key",
        api_secret="my_secret",
        verify_ssl=False,
        timeout=10.0,
        ssh_enabled=False,
        ssh_host="192.168.1.1",
        ssh_port=22,
        ssh_user="root",
        ssh_key_path=None,
        ssh_key_passphrase=None,
        ssh_password=None,
        ssh_timeout=10.0,
        readonly=False,
    )


def test_api_client_url_construction(test_config):
    client = OPNsenseAPIClient(test_config)
    assert client._url("core/system/status") == "https://192.168.1.1/api/core/system/status"
    assert client._url("/core/system/status") == "https://192.168.1.1/api/core/system/status"
    assert client._url("api/core/system/status") == "https://192.168.1.1/api/core/system/status"


def test_api_client_get_json(test_config, monkeypatch):
    client = OPNsenseAPIClient(test_config)

    mock_resp = MagicMock()
    mock_resp.ok = True
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": "application/json"}
    mock_resp.json.return_value = {"status": "ok"}
    mock_resp.text = '{"status": "ok"}'

    monkeypatch.setattr(client.session, "request", MagicMock(return_value=mock_resp))

    result = client.get("core/system/status")
    assert result == {"status": "ok"}


def test_api_client_auth_error(test_config, monkeypatch):
    client = OPNsenseAPIClient(test_config)

    mock_resp = MagicMock()
    mock_resp.ok = False
    mock_resp.status_code = 401
    mock_resp.text = "Unauthorized"

    monkeypatch.setattr(client.session, "request", MagicMock(return_value=mock_resp))

    with pytest.raises(OPNsenseAPIError) as exc_info:
        client.get("core/system/status")
    assert "Authentication failed" in str(exc_info.value)


def test_api_client_readonly_check(test_config):
    test_config.readonly = True
    client = OPNsenseAPIClient(test_config)

    with pytest.raises(PermissionError) as exc:
        client.check_writable("test write action")
    assert "READ-ONLY" in str(exc.value)
