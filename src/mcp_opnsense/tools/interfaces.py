"""Interface and network routing management tools for OPNsense."""

from __future__ import annotations

from typing import Any, Dict, Optional

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.api_client import OPNsenseAPIClient, OPNsenseAPIError
from mcp_opnsense.ssh_client import OPNsenseSSHClient, OPNsenseSSHError


def register_interface_tools(mcp: Any, api_client: OPNsenseAPIClient, ssh_client: OPNsenseSSHClient) -> None:
    """Register interface and routing tools on FastMCP."""

    @mcp.tool()
    def opnsense_get_interfaces() -> Dict[str, Any]:
        """Get overview of all network interfaces (LAN, WAN, OPT, VLANs, WireGuard, etc.), including IP addresses, link status, and packet statistics."""
        try:
            return api_client.get("interfaces/overview/interfacesInfo")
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
