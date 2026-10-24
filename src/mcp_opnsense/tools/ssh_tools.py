"""Direct SSH tools for FreeBSD shell commands, configctl, and config.xml inspection."""

from __future__ import annotations

import re
import shlex
from typing import Any, Dict, List, Optional, Tuple

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.ssh_client import OPNsenseSSHClient, OPNsenseSSHError

_SECTION_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")
_CONFIG_MAX_BYTES = 20_000_000


def extract_xml_section(text: str, section: str) -> Optional[List[str]]:
    """Return the lines of one XML element from indented config.xml text.

    The shallowest (least indented) element named ``section`` wins, so
    ``interfaces`` resolves to the top-level element rather than a nested one.
    The element ends at the closing tag with the same indentation, so later
    elements with the same name (or self-closing ones) cannot extend the range.
    Returns None when the element does not exist.
    """
    tag = re.escape(section)
    open_re = re.compile(rf"^(\s*)<{tag}(\s[^>]*)?(/?)>\s*$")
    lines = text.splitlines()

    best: Optional[Tuple[int, int, bool]] = None  # (indent, index, self_closing)
    for i, line in enumerate(lines):
        m = open_re.match(line)
        if m and (best is None or len(m.group(1)) < best[0]):
            best = (len(m.group(1)), i, m.group(3) == "/")
            if best[0] == 0:
                break
    if best is None:
        return None

    indent, start, self_closing = best
    if self_closing:
        return [lines[start]]

    close_re = re.compile(rf"^\s{{{indent}}}</{tag}>\s*$")
    for j in range(start + 1, len(lines)):
        if close_re.match(lines[j]):
            return lines[start : j + 1]
    return lines[start:]  # unterminated; return what exists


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
        max_lines = max(1, max_lines)
        if section and not _SECTION_RE.match(section):
            raise ToolError(f"Invalid section name '{section}': use only letters, digits, '_', '-', '.'.")

        try:
            text = ssh_client.read_file("/conf/config.xml", max_bytes=_CONFIG_MAX_BYTES)
        except OPNsenseSSHError as e:
            raise ToolError(f"Failed to read /conf/config.xml: {e}")

        if section:
            lines = extract_xml_section(text, section)
            if lines is None:
                raise ToolError(f"Section '{section}' not found in /conf/config.xml.")
            key = "content"
        else:
            lines = text.splitlines()
            key = "preview"

        total = len(lines)
        truncated = total > max_lines
        result: Dict[str, Any] = {
            key: "\n".join(lines[:max_lines]),
            "total_lines": total,
            "truncated": truncated,
        }
        if section:
            result["section"] = section
        if truncated:
            result["note"] = f"Output cut at {max_lines} of {total} lines; raise max_lines to see more."
        return result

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
