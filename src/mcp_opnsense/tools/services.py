"""Service management tools for OPNsense (daemons, Unbound DNS, OpenVPN, WireGuard)."""

from __future__ import annotations

from typing import Any, Dict, Optional

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.api_client import OPNsenseAPIClient, OPNsenseAPIError
from mcp_opnsense.ssh_client import OPNsenseSSHClient, OPNsenseSSHError


def register_service_tools(mcp: Any, api_client: OPNsenseAPIClient, ssh_client: OPNsenseSSHClient) -> None:
    """Register service management tools on FastMCP."""

    @mcp.tool()
    def opnsense_list_services() -> Dict[str, Any]:
        """List all registered system services and daemons and whether they are currently running."""
        try:
            return api_client.get("core/service/search")
        except OPNsenseAPIError as e:
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.execute_command("pluginctl -s")
                    return {"services_status": res["stdout"], "api_error": str(e)}
                except OPNsenseSSHError:
                    pass
            raise ToolError(f"Failed to list services: {e}")

    @mcp.tool()
    def opnsense_manage_service(service_name: str, action: str) -> Dict[str, Any]:
        """Start, stop, or restart a specific OPNsense service.

        Args:
            service_name: Name of the service (e.g. unbound, openssh, wireguard, suricata, ntpd, dhcpd)
            action: One of 'start', 'stop', 'restart', 'status'
        """
        act = action.lower().strip()
        if act not in ("start", "stop", "restart", "status"):
            raise ToolError(f"Invalid service action '{action}'. Must be one of: start, stop, restart, status.")

        if act != "status":
            api_client.check_writable(f"{act} service {service_name}")

        try:
            return api_client.post(f"core/service/{act}/{service_name}")
        except (OPNsenseAPIError, PermissionError) as e:
            if ssh_client.config.ssh_enabled:
                try:
                    if act != "status":
                        ssh_client.check_writable(f"{act} service {service_name} via ssh")
                    res = ssh_client.run_configctl(service_name, act)
                    return {"result": f"Service {service_name} {act} executed via configctl", "details": res}
                except (OPNsenseSSHError, PermissionError) as ssh_e:
                    raise ToolError(f"Failed to manage service {service_name} via SSH: {ssh_e}")
            raise ToolError(f"Failed to execute {action} on service {service_name}: {e}")

    @mcp.tool()
    def opnsense_get_unbound_status() -> Dict[str, Any]:
        """Get the operational status and statistics of the Unbound DNS resolver."""
        try:
            return api_client.get("unbound/service/status")
        except OPNsenseAPIError as e:
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.run_configctl("unbound", "status")
                    return {"status": res["stdout"], "api_error": str(e)}
                except OPNsenseSSHError:
                    pass
            raise ToolError(f"Failed to get Unbound DNS status: {e}")

    @mcp.tool()
    def opnsense_list_dns_overrides(search_phrase: Optional[str] = None) -> Dict[str, Any]:
        """List custom DNS host overrides configured in the Unbound DNS resolver."""
        payload = {"current": 1, "rowCount": -1, "searchPhrase": search_phrase or ""}
        try:
            return api_client.post("unbound/settings/searchHostOverride", json_data=payload)
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to list DNS overrides: {e}")
