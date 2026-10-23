"""Direct SSH tools for FreeBSD shell commands, configctl, and config.xml inspection."""

from __future__ import annotations

import shlex
from typing import Any, Dict, Optional

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.ssh_client import OPNsenseSSHClient, OPNsenseSSHError


def register_ssh_tools(mcp: Any, ssh_client: OPNsenseSSHClient) -> None:
    """Register direct SSH tools on FastMCP."""

    @mcp.tool()
    def opnsense_ssh_command(command: str) -> Dict[str, Any]:
        """Execute a shell command directly on the OPNsense FreeBSD system via SSH.

        Provides direct low-level access for diagnostics (e.g. pfctl, sockstat, netstat, pkg, dmesg, tail).
        Write operations are restricted if OPNSENSE_READONLY=true.

        Args:
            command: Shell command string to execute.
        """
        # List of known safe read-only commands to allow even in readonly mode
        safe_prefixes = (
            "cat ", "head ", "tail ", "grep ", "egrep ", "ls ", "df ", "du ",
            "uptime", "top ", "ps ", "w", "who", "uname", "netstat ", "sockstat ",
            "arp ", "ifconfig", "pfctl -s", "pfctl -v -s", "sysctl ", "dmesg",
            "host ", "dig ", "ping ", "traceroute ", "nc -z", "pkg info", "clog "
        )
        is_safe = any(command.strip().startswith(prefix) for prefix in safe_prefixes)

        if not is_safe:
            try:
                ssh_client.check_writable(f"execute shell command '{command}'")
            except PermissionError as e:
                raise ToolError(str(e))

        try:
            return ssh_client.execute_command(command)
        except OPNsenseSSHError as e:
            raise ToolError(f"SSH command failed: {e}")

    @mcp.tool()
    def opnsense_configctl(subsystem: str, action: str, arguments: Optional[str] = None) -> Dict[str, Any]:
        """Execute an OPNsense daemon/IPC action via the `configctl` command-line utility.

        OPNsense services register actions in `/usr/local/opnsense/service/conf/actions.d/actions_<subsystem>.conf`.
        Common examples:
          - subsystem: 'filter', action: 'reload'
          - subsystem: 'interface', action: 'dump arp'
          - subsystem: 'system', action: 'reboot'
          - subsystem: 'unbound', action: 'check' or 'status'
          - subsystem: 'firmware', action: 'check'

        Args:
            subsystem: Subsystem name (e.g. filter, interface, system, unbound, webgui, service)
            action: Action name (e.g. reload, status, restart, dump)
            arguments: Optional extra arguments string
        """
        if action.lower() in ("reload", "restart", "start", "stop", "reboot", "halt", "upgrade"):
            try:
                ssh_client.check_writable(f"configctl {subsystem} {action}")
            except PermissionError as e:
                raise ToolError(str(e))

        try:
            return ssh_client.run_configctl(subsystem, action, arguments)
        except OPNsenseSSHError as e:
            raise ToolError(f"configctl execution failed: {e}")

    @mcp.tool()
    def opnsense_get_config_xml(section: Optional[str] = None, max_lines: int = 300) -> Dict[str, Any]:
        """Read the router configuration from /conf/config.xml.

        Args:
            section: Optional XML tag to extract (e.g., 'interfaces', 'filter', 'system', 'installedpackages').
                     If omitted, reads from the beginning up to max_lines.
            max_lines: Maximum number of lines to return (default: 300).
        """
        try:
            if section:
                # Use xmllint or awk/sed via SSH to extract the tag cleanly
                cmd = f"sed -n '/<{section}>/,/<\\/{section}>/p' /conf/config.xml | head -n {max_lines}"
                res = ssh_client.execute_command(cmd)
                return {"section": section, "content": res["stdout"]}
            else:
                cmd = f"head -n {max_lines} /conf/config.xml"
                res = ssh_client.execute_command(cmd)
                return {"preview": res["stdout"]}
        except OPNsenseSSHError as e:
            raise ToolError(f"Failed to read /conf/config.xml: {e}")

    @mcp.tool()
    def opnsense_get_system_log(log_type: str = "system", lines: int = 50) -> Dict[str, Any]:
        """Read recent log entries from circular log files or standard log paths.

        Args:
            log_type: Log category ('system', 'filter', 'vpn', 'dhcpd', 'routing', 'suricata', or path under /var/log)
            lines: Number of most recent lines to retrieve (default: 50).
        """
        lines = max(5, min(lines, 500))
        log_map = {
            "system": "/var/log/system/latest.log",
            "filter": "/var/log/filter/latest.log",
            "dhcpd": "/var/log/dhcpd/latest.log",
            "routing": "/var/log/routing/latest.log",
            "unbound": "/var/log/unbound/latest.log",
            "suricata": "/var/log/suricata/latest.log",
        }

        path = log_map.get(log_type.lower(), f"/var/log/{log_type}")
        cmd = f"if [ -f {shlex.quote(path)} ]; then tail -n {lines} {shlex.quote(path)}; elif which clog >/dev/null 2>&1 && [ -f /var/log/{shlex.quote(log_type)}.log ]; then clog /var/log/{shlex.quote(log_type)}.log | tail -n {lines}; else tail -n {lines} /var/log/{shlex.quote(log_type)}.log; fi"

        try:
            res = ssh_client.execute_command(cmd)
            return {"log_type": log_type, "lines": res["stdout"], "error": res["stderr"]}
        except OPNsenseSSHError as e:
            raise ToolError(f"Failed to read logs: {e}")
