"""Direct SSH tools for FreeBSD shell commands, configctl, and config.xml inspection."""

from __future__ import annotations

import re
import shlex
from typing import Any, Dict, List, Optional, Tuple

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.redaction import redact_text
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


_SAFE_COMMANDS = {
    "cat", "head", "tail", "grep", "egrep", "fgrep", "zgrep", "ls", "df", "du", "wc",
    "uniq", "cut", "tr", "uptime", "top", "ps", "w", "who", "whoami", "uname",
    "netstat", "sockstat", "dmesg", "host", "dig", "drill", "ping", "ping6",
    "traceroute", "clog", "swapinfo", "vmstat",
}
# Read-only only when their arguments pass these checks (they can modify state otherwise).
_ARG_CHECKS = {
    "ifconfig": lambda a: all(x in ("-a", "-l", "-u", "-d") for x in a if x.startswith("-"))
    and len([x for x in a if not x.startswith("-")]) <= 1,
    "arp": lambda a: bool(a) and all(x in ("-a", "-n", "-an", "-na") for x in a),
    "ndp": lambda a: bool(a) and all(x in ("-a", "-n", "-an", "-na") for x in a),
    "sysctl": lambda a: not any("=" in x for x in a),
    "sort": lambda a: not any(x.startswith("-o") for x in a),
    "awk": lambda a: not any("system" in x or "print >" in x for x in a),
}
# Commands that are read-only only with specific leading arguments.
_SAFE_SUBCOMMANDS = {
    "pfctl": (("-s",), ("-v", "-s"), ("-vs",), ("-vvs",)),
    "pkg": (("info",), ("version",), ("audit",)),
    "wg": (("show",),),
    "swanctl": (("--list-sas",), ("--list-conns",), ("--list-pools",), ("--list-certs",),
                ("-l",), ("-L",)),
    "nc": (("-z",), ("-zv",), ("-vz",)),
    "configctl": (("interface", "list"), ("interface", "dump")),
}
_UNSAFE_CHARS = re.compile(r"[;&><`\n]|\$\(")


def is_readonly_safe(command: str) -> bool:
    """True when every pipeline segment is an allowlisted read-only invocation.

    Rejects `;`, `&`, redirection, backticks and `$(...)` outright, so a safe
    prefix can't smuggle a second command (e.g. `cat x; rm -rf /`).
    """
    if not command.strip() or _UNSAFE_CHARS.search(command):
        return False
    for segment in command.split("|"):
        try:
            argv = shlex.split(segment)
        except ValueError:
            return False
        if not argv:
            return False
        name = argv[0]
        if name in _SAFE_COMMANDS:
            continue
        if name in _ARG_CHECKS:
            if not _ARG_CHECKS[name](argv[1:]):
                return False
            continue
        allowed = _SAFE_SUBCOMMANDS.get(name)
        if not allowed:
            return False
        args = argv[1:]
        # pfctl -s accepts the modifier glued on (e.g. -sr, -sn).
        if name == "pfctl" and args and re.fullmatch(r"-v*s[a-zA-Z]*", args[0]):
            continue
        if not any(tuple(args[: len(p)]) == p for p in allowed):
            return False
    return True


def register_ssh_tools(mcp: Any, ssh_client: OPNsenseSSHClient) -> None:
    """Register direct SSH tools on FastMCP."""

    @mcp.tool()
    def opnsense_ssh_command(
        command: str, include_secrets: bool = False, timeout: Optional[float] = None
    ) -> Dict[str, Any]:
        """Execute a shell command directly on the OPNsense FreeBSD system via SSH.

        Commands run under POSIX /bin/sh (not root's csh), so pipes, `2>/dev/null`,
        `for` loops, `$(...)`, multi-line scripts and heredocs work as on Linux.
        Wrapping in `sh -c` is unnecessary.

        Long-running captures (e.g. `tcpdump -c N`) need `timeout` above their
        duration; the default is OPNSENSE_SSH_TIMEOUT (20 s).

        In OPNSENSE_READONLY=true mode only read-only diagnostics are allowed: every
        pipeline segment must start with an allowlisted command (pfctl -s..., sockstat,
        netstat, ifconfig, grep, wg show, swanctl --list-..., etc.), with no `;`, `&`,
        redirection or command substitution.

        Output is redacted by default: PEM private keys, OpenVPN static keys, secret
        config.xml elements, `secret =`/`PrivateKey =` assignments (swanctl.conf,
        WireGuard configs) and key fields of `wg show dump`/`private-key`. Redaction is
        pattern-based; for VPN state prefer opnsense_get_vpn_status.

        Args:
            command: Shell command string to execute.
            include_secrets: Return output without redaction (default False).
            timeout: Seconds to wait for the command (default OPNSENSE_SSH_TIMEOUT).
        """
        if not is_readonly_safe(command):
            try:
                ssh_client.check_writable(f"execute shell command '{command}'")
            except PermissionError as e:
                raise ToolError(str(e))

        try:
            res = ssh_client.execute_command(command, timeout=timeout)
        except OPNsenseSSHError as e:
            raise ToolError(f"SSH command failed: {e}")
        if not include_secrets:
            stdout = redact_text(res.get("stdout", ""))
            # `wg show <if> private-key` prints a bare key indistinguishable from a public key.
            if re.search(r"\bwg\s+show\b.*\bprivate-key\b", command):
                stdout = "[REDACTED]\n" if stdout.strip() else stdout
            res = {**res, "stdout": stdout, "stderr": redact_text(res.get("stderr", ""))}
        return res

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
    def opnsense_get_config_xml(
        section: Optional[str] = None, max_lines: int = 300, include_secrets: bool = False
    ) -> Dict[str, Any]:
        """Read the router configuration from /conf/config.xml.

        Secrets (password hashes, private keys, PSKs, API keys, EAP secrets) are
        redacted by default.

        Args:
            section: Optional XML tag to extract (e.g., 'interfaces', 'filter', 'system', 'installedpackages').
                     If omitted, reads from the beginning up to max_lines.
            max_lines: Maximum number of lines to return (default: 300).
            include_secrets: Return credential values unredacted (default False).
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

        if not include_secrets:
            # Redact the whole block before truncating so a cut can't expose part of a secret.
            lines = redact_text("\n".join(lines)).splitlines()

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
