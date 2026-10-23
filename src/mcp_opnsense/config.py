"""Configuration handling for mcp_opnsense."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

from dotenv import load_dotenv

# Load .env file if present in cwd or standard locations
load_dotenv()


def _bool_from_env(key: str, default: bool = False) -> bool:
    val = os.getenv(key)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Config:
    """OPNsense MCP configuration settings."""

    # HTTPS API settings
    url: str
    api_key: str
    api_secret: str
    verify_ssl: bool
    timeout: float

    # SSH settings
    ssh_enabled: bool
    ssh_host: str
    ssh_port: int
    ssh_user: str
    ssh_key_path: Optional[str]
    ssh_key_passphrase: Optional[str]
    ssh_password: Optional[str]
    ssh_use_sudo: bool = False
    ssh_sudo_password: Optional[str] = None
    ssh_timeout: float = 20.0

    # Safety
    readonly: bool = False

    @classmethod
    def from_env(cls) -> Config:
        """Construct configuration from environment variables."""
        raw_url = os.getenv("OPNSENSE_URL", "").strip().rstrip("/")
        if not raw_url:
            # Fallback or placeholder, allow server to boot but fail on active requests
            raw_url = "https://127.0.0.1"

        parsed = urlparse(raw_url)
        default_host = parsed.hostname or "127.0.0.1"

        ssh_host = os.getenv("OPNSENSE_SSH_HOST", "").strip() or default_host
        ssh_port_str = os.getenv("OPNSENSE_SSH_PORT", "22").strip()
        try:
            ssh_port = int(ssh_port_str)
        except ValueError:
            ssh_port = 22

        timeout_str = os.getenv("OPNSENSE_TIMEOUT", "30").strip()
        try:
            timeout = float(timeout_str)
        except ValueError:
            timeout = 30.0

        ssh_timeout_str = os.getenv("OPNSENSE_SSH_TIMEOUT", "20").strip()
        try:
            ssh_timeout = float(ssh_timeout_str)
        except ValueError:
            ssh_timeout = 20.0

        key_path = os.getenv("OPNSENSE_SSH_KEY_PATH")
        if key_path:
            key_path = os.path.expanduser(key_path.strip())

        ssh_user = os.getenv("OPNSENSE_SSH_USER", "").strip() or "root"
        use_sudo = _bool_from_env("OPNSENSE_SSH_USE_SUDO", default=(ssh_user.lower() != "root"))
        sudo_password = os.getenv("OPNSENSE_SSH_SUDO_PASSWORD") or os.getenv("OPNSENSE_SSH_PASSWORD")

        return cls(
            url=raw_url,
            api_key=os.getenv("OPNSENSE_API_KEY", "").strip(),
            api_secret=os.getenv("OPNSENSE_API_SECRET", "").strip(),
            verify_ssl=_bool_from_env("OPNSENSE_VERIFY_SSL", default=False),
            timeout=timeout,
            ssh_enabled=_bool_from_env("OPNSENSE_SSH_ENABLED", default=True),
            ssh_host=ssh_host,
            ssh_port=ssh_port,
            ssh_user=ssh_user,
            ssh_key_path=key_path,
            ssh_key_passphrase=os.getenv("OPNSENSE_SSH_KEY_PASSPHRASE"),
            ssh_password=os.getenv("OPNSENSE_SSH_PASSWORD"),
            ssh_use_sudo=use_sudo,
            ssh_sudo_password=sudo_password,
            ssh_timeout=ssh_timeout,
            readonly=_bool_from_env("OPNSENSE_READONLY", default=False),
        )


_config: Optional[Config] = None


def get_config() -> Config:
    """Get or initialize singleton Config."""
    global _config
    if _config is None:
        _config = Config.from_env()
    return _config


def set_config(config: Config) -> None:
    """Override singleton configuration (e.g. for testing)."""
    global _config
    _config = config
