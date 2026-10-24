"""Interface and network routing management tools for OPNsense."""

from __future__ import annotations

from typing import Any, Dict, Optional

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.api_client import OPNsenseAPIClient, OPNsenseAPIError
from mcp_opnsense.ssh_client import OPNsenseSSHClient, OPNsenseSSHError

_NOISY_INTERFACE_KEYS = ("capabilities", "options", "supported_media", "media_raw", "macaddr_hw", "nd6")


def _compact_interface(row: Dict[str, Any]) -> Dict[str, Any]:
    """Remove hardware noise and empty config values from one interface row."""
    out = {k: v for k, v in row.items() if k not in _NOISY_INTERFACE_KEYS}
    cfg = out.get("config")
    if isinstance(cfg, dict):
        out["config"] = {k: v for k, v in cfg.items() if v not in ("", None) and not k.startswith("adv_")}
    return out


def register_interface_tools(mcp: Any, api_client: OPNsenseAPIClient, ssh_client: OPNsenseSSHClient) -> None:
    """Register interface and routing tools on FastMCP."""

    @mcp.tool()
    def opnsense_get_interfaces(interface: Optional[str] = None, compact: bool = True) -> Dict[str, Any]:
        """Get overview of all network interfaces (LAN, WAN, OPT, VLANs, WireGuard, etc.), including IP addresses, link status, and configuration.

        Args:
            interface: Optional filter, exact case-insensitive match on identifier (e.g. 'opt1'),
                       device (e.g. 'vmx0') or description (e.g. 'guest').
            compact: Drop hardware capability/option lists and empty configuration fields (default True).
                     Set to False for the raw API output.
        """
        try:
            data = api_client.get("interfaces/overview/interfacesInfo")
            if isinstance(data, dict) and isinstance(data.get("rows"), list):
                rows = data["rows"]
                if interface:
                    needle = interface.lower()
                    rows = [
                        r for r in rows
                        if needle in [str(r.get(k, "")).lower() for k in ("identifier", "device", "description")]
                    ]
                if compact:
                    rows = [_compact_interface(r) for r in rows]
                return {**data, "rows": rows, "total": len(rows), "rowCount": len(rows)}
            return data
        except OPNsenseAPIError as e:
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.execute_command("ifconfig -a")
                    return {"ifconfig": res["stdout"], "api_error": str(e)}
                except OPNsenseSSHError:
                    pass
            raise ToolError(f"Failed to get interfaces: {e}")

    @mcp.tool()
    def opnsense_get_arp_table() -> Dict[str, Any]:
        """Get the current ARP table (IP to MAC address mappings) for connected devices."""
        try:
            return api_client.get("diagnostics/interface/getArp")
        except OPNsenseAPIError as e:
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.execute_command("arp -an")
                    return {"arp": res["stdout"], "api_error": str(e)}
                except OPNsenseSSHError:
                    pass
            raise ToolError(f"Failed to get ARP table: {e}")

    @mcp.tool()
    def opnsense_get_dhcp_leases(search_phrase: Optional[str] = None) -> Dict[str, Any]:
        """Get active DHCP IPv4 leases and client hostnames.

        Supports both standard ISC DHCP and Kea DHCP engines.
        """
        # Try ISC DHCP leases first
        try:
            payload = {"current": 1, "rowCount": -1, "searchPhrase": search_phrase or ""}
            return api_client.post("dhcpv4/leases/searchLease", json_data=payload)
        except OPNsenseAPIError:
            pass

        # Try Kea DHCP
        try:
            payload = {"current": 1, "rowCount": -1, "searchPhrase": search_phrase or ""}
            return api_client.post("kea/dhcpv4/searchLease", json_data=payload)
        except OPNsenseAPIError:
            pass

        # Fallback to SSH parsing
        if ssh_client.config.ssh_enabled:
            try:
                res = ssh_client.execute_command("configctl interface dump arp")
                return {"active_clients": res["stdout"]}
            except OPNsenseSSHError:
                pass

        raise ToolError("Failed to retrieve DHCP leases from both ISC/Kea APIs and SSH.")

    @mcp.tool()
    def opnsense_get_routes() -> Dict[str, Any]:
        """Get the system routing table (IPv4 and IPv6 routes, gateways, and interfaces)."""
        try:
            return api_client.get("diagnostics/interface/getRoutes")
        except OPNsenseAPIError as e:
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.execute_command("netstat -rn")
                    return {"routing_table": res["stdout"], "api_error": str(e)}
                except OPNsenseSSHError:
                    pass
            raise ToolError(f"Failed to get routing table: {e}")
