"""SSH and SFTP client for OPNsense FreeBSD command-line management."""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, Optional

import paramiko

from mcp_opnsense.config import Config, get_config

logger = logging.getLogger("mcp_opnsense.ssh_client")


class OPNsenseSSHError(Exception):
    """Exception raised for SSH connectivity or execution errors."""
    pass


class OPNsenseSSHClient:
    """SSH Client for running shell commands and SFTP operations on OPNsense."""

    def __init__(self, config: Optional[Config] = None):
        self.config = config or get_config()
        self._client: Optional[paramiko.SSHClient] = None

    def _ensure_connected(self) -> paramiko.SSHClient:
        if not self.config.ssh_enabled:
            raise OPNsenseSSHError(
                "SSH is disabled in configuration. Set OPNSENSE_SSH_ENABLED=true to enable SSH features."
            )

        if self._client is not None:
            # Check transport is active
            transport = self._client.get_transport()
            if transport is not None and transport.is_active():
                return self._client
            self.close()

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        connect_kwargs: Dict[str, Any] = {
            "hostname": self.config.ssh_host,
            "port": self.config.ssh_port,
            "username": self.config.ssh_user,
            "timeout": self.config.ssh_timeout,
            "banner_timeout": self.config.ssh_timeout,
        }

        # Handle key authentication
        if self.config.ssh_key_path and os.path.exists(self.config.ssh_key_path):
            connect_kwargs["key_filename"] = self.config.ssh_key_path
            if self.config.ssh_key_passphrase:
                connect_kwargs["passphrase"] = self.config.ssh_key_passphrase
        elif self.config.ssh_password:
            connect_kwargs["password"] = self.config.ssh_password
        else:
            # Try default SSH agent / user keys
            connect_kwargs["look_for_keys"] = True

        try:
            client.connect(**connect_kwargs)
            self._client = client
            return client
        except Exception as e:
            self._client = None
            raise OPNsenseSSHError(
                f"Failed to connect via SSH to {self.config.ssh_user}@{self.config.ssh_host}:{self.config.ssh_port}: {e}"
            ) from e

    def close(self) -> None:
        """Close current SSH session."""
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def check_writable(self, action_description: str) -> None:
        """Check if write operations are permitted."""
        if self.config.readonly:
            raise PermissionError(
                f"Action '{action_description}' blocked: OPNsense is configured in READ-ONLY mode (OPNSENSE_READONLY=true)."
            )

    def execute_command(self, command: str, timeout: Optional[float] = None) -> Dict[str, Any]:
        """Execute a shell command on the OPNsense system.

        Returns a dictionary with 'stdout', 'stderr', and 'exit_code'.
        """
        client = self._ensure_connected()
        cmd_timeout = timeout or self.config.ssh_timeout

        try:
            stdin, stdout, stderr = client.exec_command(command, timeout=cmd_timeout)
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            exit_code = stdout.channel.recv_exit_status()
            return {
                "command": command,
                "stdout": out,
                "stderr": err,
                "exit_code": exit_code,
                "success": exit_code == 0,
            }
        except Exception as e:
            raise OPNsenseSSHError(f"SSH execution error running '{command}': {e}") from e

    def run_configctl(self, subsystem: str, action: str, args: Optional[str] = None) -> Dict[str, Any]:
        """Execute an OPNsense configctl command.

        OPNsense uses `configctl <subsystem> <action> [args]` as its daemon/service IPC.
        """
        cmd = f"configctl {subsystem} {action}"
        if args:
            cmd = f"{cmd} {args}"
        return self.execute_command(cmd)

    def read_file(self, remote_path: str, max_bytes: int = 1_000_000) -> str:
        """Read text content of a remote file via SFTP."""
        client = self._ensure_connected()
        try:
            sftp = client.open_sftp()
            try:
                with sftp.file(remote_path, "r") as f:
                    data = f.read(max_bytes)
                    return data.decode("utf-8", errors="replace")
            finally:
                sftp.close()
        except Exception as e:
            raise OPNsenseSSHError(f"Failed to read remote file {remote_path}: {e}") from e

    def write_file(self, remote_path: str, content: str) -> None:
        """Write content to a remote file via SFTP (protected by readonly check)."""
        self.check_writable(f"SFTP write to {remote_path}")
        client = self._ensure_connected()
        try:
            sftp = client.open_sftp()
            try:
                with sftp.file(remote_path, "w") as f:
                    f.write(content.encode("utf-8"))
            finally:
                sftp.close()
        except Exception as e:
            raise OPNsenseSSHError(f"Failed to write to remote file {remote_path}: {e}") from e
