"""Unit tests for configuration loading."""

import os
from unittest.mock import patch

from mcp_opnsense.config import Config


def test_config_defaults():
    with patch.dict(os.environ, {}, clear=True):
        cfg = Config.from_env()
        assert cfg.url == "https://127.0.0.1"
        assert cfg.ssh_host == "127.0.0.1"
        assert cfg.ssh_port == 22
        assert cfg.ssh_user == "root"
        assert cfg.verify_ssl is False
        assert cfg.readonly is False
        assert cfg.ssh_enabled is True


def test_config_custom_values():
    env = {
        "OPNSENSE_URL": "https://router.internal:8443",
        "OPNSENSE_API_KEY": "test_key",
        "OPNSENSE_API_SECRET": "test_secret",
        "OPNSENSE_VERIFY_SSL": "true",
        "OPNSENSE_TIMEOUT": "45",
        "OPNSENSE_SSH_ENABLED": "false",
        "OPNSENSE_SSH_HOST": "10.0.0.1",
        "OPNSENSE_SSH_PORT": "2222",
        "OPNSENSE_SSH_USER": "admin",
        "OPNSENSE_READONLY": "true",
    }
    with patch.dict(os.environ, env, clear=True):
        cfg = Config.from_env()
        assert cfg.url == "https://router.internal:8443"
        assert cfg.api_key == "test_key"
        assert cfg.api_secret == "test_secret"
        assert cfg.verify_ssl is True
        assert cfg.timeout == 45.0
        assert cfg.ssh_enabled is False
        assert cfg.ssh_host == "10.0.0.1"
        assert cfg.ssh_port == 2222
        assert cfg.ssh_user == "admin"
        assert cfg.readonly is True
