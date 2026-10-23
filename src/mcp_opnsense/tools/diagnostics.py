"""Network diagnostics tools for OPNsense (ping, traceroute, DNS lookup, port test)."""

from __future__ import annotations

import re
import shlex
from typing import Any, Dict

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.api_client import OPNsenseAPIClient, OPNsenseAPIError
from mcp_opnsense.ssh_client import OPNsenseSSHClient, OPNsenseSSHError

_SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9.\-_:]+$")


def _validate_host(host: str) -> str:
    cleaned = host.strip()
    if not cleaned or not _SAFE_HOST_RE.match(cleaned):
        raise ToolError(f"Invalid host address '{host}'. Must contain only alphanumeric characters, dots, dashes, or colons.")
    return cleaned


def register_diagnostics_tools(mcp: Any, api_client: OPNsenseAPIClient, ssh_client: OPNsenseSSHClient) -> None:
    """Register diagnostic network tools on FastMCP."""

    @mcp.tool()
    def opnsense_ping(host: str, count: int = 4) -> Dict[str, Any]:
        """Send ICMP ping packets from the OPNsense router to a target host or IP address.

        Args:
            host: Target IP address or hostname to ping.
            count: Number of echo packets to send (1 to 10, default: 4).
        """
        valid_host = _validate_host(host)
        count = max(1, min(count, 10))

        if ssh_client.config.ssh_enabled:
            try:
                cmd = f"ping -c {count} {shlex.quote(valid_host)}"
                res = ssh_client.execute_command(cmd)
                return {"result": res["stdout"], "error": res["stderr"], "exit_code": res["exit_code"]}
            except OPNsenseSSHError:
                pass

        # Try API ping if available
        try:
            return api_client.post("diagnostics/interface/ping", json_data={"host": valid_host, "count": count})
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to execute ping to {valid_host}: {e}")

    @mcp.tool()
    def opnsense_traceroute(host: str) -> Dict[str, Any]:
        """Run traceroute from the router to an external or internal destination.

        Args:
            host: Target IP or domain.
        """
        valid_host = _validate_host(host)

        if ssh_client.config.ssh_enabled:
            try:
                cmd = f"traceroute -w 2 -q 1 -m 20 {shlex.quote(valid_host)}"
                res = ssh_client.execute_command(cmd)
                return {"result": res["stdout"], "error": res["stderr"], "exit_code": res["exit_code"]}
            except OPNsenseSSHError as e:
                raise ToolError(f"Traceroute failed via SSH: {e}")

        raise ToolError("Traceroute requires SSH to be enabled and configured.")

    @mcp.tool()
    def opnsense_dns_lookup(host: str) -> Dict[str, Any]:
        """Perform DNS resolution from the router's resolver.

        Args:
            host: Domain name or IP address to resolve.
        """
        valid_host = _validate_host(host)

        if ssh_client.config.ssh_enabled:
            try:
                cmd = f"host {shlex.quote(valid_host)}"
                res = ssh_client.execute_command(cmd)
                return {"result": res["stdout"], "error": res["stderr"]}
            except OPNsenseSSHError:
                pass

        try:
            return api_client.get(f"diagnostics/dns/reverse_lookup?ip={valid_host}")
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to perform DNS lookup for {valid_host}: {e}")

    @mcp.tool()
    def opnsense_check_port(host: str, port: int, timeout_seconds: int = 5) -> Dict[str, Any]:
        """Test TCP socket connection from the router to a specific target host and port (like nc/telnet).

        Args:
            host: Target hostname or IP.
            port: Port number (1-65535).
            timeout_seconds: Connect timeout in seconds (default: 5).
        """
        valid_host = _validate_host(host)
        if not (1 <= port <= 65535):
            raise ToolError(f"Invalid port {port}. Must be between 1 and 65535.")

        timeout_sec = max(1, min(timeout_seconds, 15))

        if ssh_client.config.ssh_enabled:
            try:
                cmd = f"nc -z -w {timeout_sec} {shlex.quote(valid_host)} {port}"
                res = ssh_client.execute_command(cmd)
                is_open = res["exit_code"] == 0
                return {
                    "host": valid_host,
                    "port": port,
                    "open": is_open,
                    "message": "Port is OPEN" if is_open else "Port is CLOSED or filtered",
                }
            except OPNsenseSSHError as e:
                raise ToolError(f"Port check failed: {e}")

        raise ToolError("Port checking requires SSH to be enabled.")
