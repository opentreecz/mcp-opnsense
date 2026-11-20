"""SSH and SFTP client for OPNsense FreeBSD command-line management."""

from __future__ import annotations

import base64
import logging
import os
import shlex
import socket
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

        When ssh_use_sudo is enabled (or non-root user), escalates privileges via `sudo su -`
        using ssh_sudo_password or ssh_password.
        Returns a dictionary with 'command', 'stdout', 'stderr', and 'exit_code'.
        """
        client = self._ensure_connected()
        cmd_timeout = timeout or self.config.ssh_timeout

        use_sudo = self.config.ssh_use_sudo and (self.config.ssh_user.lower() != "root")
        sudo_password = self.config.ssh_sudo_password or self.config.ssh_password

        # Always run under POSIX /bin/sh: root's login shell on OPNsense is csh, which
        # rejects `2>/dev/null`, `for ... do`, heredocs and other sh syntax.
        # csh (used by `su - root -c`) cannot carry newlines or `!` inside quotes, so
        # multi-line scripts/heredocs travel base64-encoded and are decoded by sh.
        if "\n" in command or "!" in command:
            encoded = base64.b64encode(command.encode("utf-8")).decode("ascii")
            posix_cmd = f"/bin/sh -c 'echo {encoded} | b64decode -r | /bin/sh'"
        else:
            posix_cmd = f"/bin/sh -c {shlex.quote(command)}"

        # Prepare execution string
        if use_sudo:
            # On FreeBSD, su requires the target username explicitly: su - root -c '<cmd>'
            # sudo -S reads password from stdin so it never appears in ps or shell logs
            escaped_inner = posix_cmd.replace("'", "'\\''")
            actual_cmd = f"sudo -S -p '' su - root -c '{escaped_inner}'"
        else:
            actual_cmd = posix_cmd

        try:
            stdin, stdout, stderr = client.exec_command(actual_cmd, timeout=cmd_timeout)

            if use_sudo and sudo_password:
                try:
                    stdin.write(f"{sudo_password}\n")
                    stdin.flush()
                except Exception:
                    pass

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
        except socket.timeout as e:
            raise OPNsenseSSHError(
                f"SSH command timed out after {cmd_timeout:g}s running '{command}' "
                "(pass a larger timeout for long-running commands)"
            ) from e
        except Exception as e:
            raise OPNsenseSSHError(f"SSH execution error running '{command}': {type(e).__name__}: {e}") from e

    def run_configctl(self, subsystem: str, action: str, args: Optional[str] = None) -> Dict[str, Any]:
        """Execute an OPNsense configctl command.

        OPNsense uses `configctl <subsystem> <action> [args]` as its daemon/service IPC.
        """
        cmd = f"configctl {subsystem} {action}"
        if args:
            cmd = f"{cmd} {args}"
        return self.execute_command(cmd)

    def read_file(self, remote_path: str, max_bytes: int = 1_000_000) -> str:
        """Read text content of a remote file via SFTP or sudo fallback."""
        client = self._ensure_connected()
        use_sudo = self.config.ssh_use_sudo and (self.config.ssh_user.lower() != "root")

        # If not using sudo, attempt standard SFTP first
        if not use_sudo:
            try:
                sftp = client.open_sftp()
                try:
                    with sftp.file(remote_path, "r") as f:
                        data = f.read(max_bytes)
                        return data.decode("utf-8", errors="replace")
                finally:
                    sftp.close()
            except Exception as e:
                logger.debug("Direct SFTP read failed, falling back to command execution: %s", e)

        # Privilege escalation read via execute_command
        cmd = f"head -c {max_bytes} {remote_path}"
        res = self.execute_command(cmd)
        if not res["success"]:
            raise OPNsenseSSHError(f"Failed to read remote file {remote_path}: {res['stderr']}")
        return res["stdout"]

    def write_file(self, remote_path: str, content: str) -> None:
        """Write content to a remote file via SFTP (protected by readonly check) or sudo fallback."""
        self.check_writable(f"SFTP write to {remote_path}")
        client = self._ensure_connected()
        use_sudo = self.config.ssh_use_sudo and (self.config.ssh_user.lower() != "root")

        if not use_sudo:
            try:
                sftp = client.open_sftp()
                try:
                    with sftp.file(remote_path, "w") as f:
                        f.write(content.encode("utf-8"))
                        return
                finally:
                    sftp.close()
            except Exception as e:
                logger.debug("Direct SFTP write failed, falling back to sudo command: %s", e)

        # Write via root privileged tee
        escaped_path = remote_path.replace("'", "'\\''")
        cmd = f"tee '{escaped_path}' > /dev/null"
        # We run the command through execute_command
        # We can pass content via a temporary script or here directly
        client = self._ensure_connected()
        cmd_timeout = self.config.ssh_timeout
        sudo_password = self.config.ssh_sudo_password or self.config.ssh_password

        if use_sudo:
            actual_cmd = f"sudo -S -p '' su - root -c '{cmd}'"
        else:
            actual_cmd = cmd

        try:
            stdin, stdout, stderr = client.exec_command(actual_cmd, timeout=cmd_timeout)
            if use_sudo and sudo_password:
                try:
                    stdin.write(f"{sudo_password}\n")
                    stdin.flush()
                except Exception:
                    pass
            stdin.write(content)
            stdin.flush()
            stdin.channel.shutdown_write()
            exit_code = stdout.channel.recv_exit_status()
            if exit_code != 0:
                err = stderr.read().decode("utf-8", errors="replace")
                raise OPNsenseSSHError(f"Failed to write to remote file {remote_path}: {err}")
        except Exception as e:
            raise OPNsenseSSHError(f"Failed to write to remote file {remote_path}: {e}") from e
