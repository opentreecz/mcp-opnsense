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

    @mcp.tool()
    def opnsense_get_dns_override(uuid: Optional[str] = None) -> Dict[str, Any]:
        """Get details or default template for an Unbound DNS host override.

        Args:
            uuid: Host override UUID. If omitted, returns blank template with defaults.
        """
        endpoint = f"unbound/settings/getHostOverride/{uuid}" if uuid else "unbound/settings/getHostOverride"
        try:
            return api_client.get(endpoint)
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to get DNS host override: {e}")

    @mcp.tool()
    def opnsense_add_dns_override(host_data: Dict[str, Any]) -> Dict[str, Any]:
        """Add a new DNS host override to Unbound.

        Requires OPNSENSE_READONLY=false.
        Note: Call `opnsense_apply_dns()` afterward to reload Unbound.

        Args:
            host_data: Dict with keys:
                - hostname (str): Short hostname (e.g. 'windows11')
                - domain (str): Domain suffix (e.g. 'prg.opentree.cz')
                - server (str): Target IPv4/IPv6 address (e.g. '192.168.78.11')
                - description (str, optional): Note / description
                - enabled (str, optional): '1' (default) or '0'
        """
        api_client.check_writable("add DNS host override")
        payload = {"host": host_data}
        try:
            res = api_client.post("unbound/settings/addHostOverride", json_data=payload)
            if isinstance(res, dict) and res.get("result") == "failed":
                val = res.get("validations") or res.get("message") or res
                raise ToolError(f"DNS host override validation failed: {val}")
            return res
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to add DNS host override: {e}")

    @mcp.tool()
    def opnsense_update_dns_override(uuid: str, host_data: Dict[str, Any]) -> Dict[str, Any]:
        """Update an existing DNS host override in Unbound by UUID.

        Requires OPNSENSE_READONLY=false.
        Note: Call `opnsense_apply_dns()` afterward to reload Unbound.
        """
        api_client.check_writable("update DNS host override")
        payload = {"host": host_data}
        try:
            res = api_client.post(f"unbound/settings/setHostOverride/{uuid}", json_data=payload)
            if isinstance(res, dict) and res.get("result") == "failed":
                val = res.get("validations") or res.get("message") or res
                raise ToolError(f"DNS host override update failed: {val}")
            return res
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to update DNS host override {uuid}: {e}")

    @mcp.tool()
    def opnsense_delete_dns_override(uuid: str) -> Dict[str, Any]:
        """Delete a DNS host override from Unbound by UUID.

        Requires OPNSENSE_READONLY=false.
        Note: Call `opnsense_apply_dns()` afterward to reload Unbound.
        """
        api_client.check_writable("delete DNS host override")
        try:
            return api_client.post(f"unbound/settings/delHostOverride/{uuid}")
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to delete DNS host override {uuid}: {e}")

    @mcp.tool()
    def opnsense_apply_dns() -> Dict[str, Any]:
        """Apply pending Unbound DNS changes and reconfigure the resolver.

        Requires OPNSENSE_READONLY=false.
        """
        api_client.check_writable("apply DNS changes")
        try:
            return api_client.post("unbound/service/reconfigure")
        except (OPNsenseAPIError, PermissionError) as e:
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.run_configctl("unbound", "restart")
                    return {"status": "restarted via ssh configctl", "details": res}
                except (OPNsenseSSHError, PermissionError) as ssh_e:
                    raise ToolError(f"Failed to reconfigure Unbound via SSH: {ssh_e}")
            raise ToolError(f"Failed to reconfigure Unbound DNS: {e}")
