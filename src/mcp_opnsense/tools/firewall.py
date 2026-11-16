"""Firewall rules, aliases, and filter management tools for OPNsense."""

from __future__ import annotations

from typing import Any, Dict, Optional

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.api_client import OPNsenseAPIClient, OPNsenseAPIError
from mcp_opnsense.ssh_client import OPNsenseSSHClient, OPNsenseSSHError


def register_firewall_tools(mcp: Any, api_client: OPNsenseAPIClient, ssh_client: OPNsenseSSHClient) -> None:
    """Register firewall-related tools on FastMCP."""

    @mcp.tool()
    def opnsense_list_firewall_rules(
        search_phrase: Optional[str] = None,
        current_page: int = 1,
        row_count: int = 50,
    ) -> Dict[str, Any]:
        """List and search configured OPNsense firewall filter rules.

        Args:
            search_phrase: Optional substring to search across rules (e.g. description, interface, IP)
            current_page: Page number (1-based, default: 1)
            row_count: Number of rules per page (default: 50, -1 for all)
        """
        payload: Dict[str, Any] = {
            "current": current_page,
            "rowCount": row_count,
            "searchPhrase": search_phrase or "",
        }
        try:
            return api_client.post("firewall/filter/searchRule", json_data=payload)
        except OPNsenseAPIError as e:
            # Fallback to pfctl if API is unavailable
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.execute_command("pfctl -sr")
                    return {"active_pf_rules": res["stdout"], "api_error": str(e)}
                except OPNsenseSSHError:
                    pass
            raise ToolError(f"Failed to list firewall rules: {e}")

    @mcp.tool()
    def opnsense_get_firewall_rule(uuid: str) -> Dict[str, Any]:
        """Get the full configuration details of a specific firewall rule by its UUID.

        Args:
            uuid: The unique identifier (UUID) of the firewall rule.
        """
        try:
            return api_client.get(f"firewall/filter/getRule/{uuid}")
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to get firewall rule {uuid}: {e}")

    @mcp.tool()
    def opnsense_add_firewall_rule(rule_data: Dict[str, Any]) -> Dict[str, Any]:
        """Add a new firewall filter rule.

        Requires OPNSENSE_READONLY=false.
        Note: You must call `opnsense_apply_firewall_rules()` afterward to make changes active in the kernel.

        Args:
            rule_data: Rule fields for firewall/filter/addRule, all values as strings. Common keys:
                action ('pass'|'block'|'reject'), interface (identifier: 'lan', 'opt4', or groups
                'openvpn', 'wireguard', 'enc0'), direction ('in'), ipprotocol ('inet'|'inet6'|'inet46'),
                protocol ('any'|'TCP'|'UDP'|'TCP/UDP'|'ICMP'), source_net / destination_net
                ('any', CIDR, alias name, '(self)' = this firewall, interface identifier such as
                'opt4' = that interface's network — NOT 'opt4net'), destination_port ('53', alias),
                icmptype (name like 'echoreq', not number), sequence ('100'; lower runs first),
                quick ('1'), log ('0'|'1'), description.
                Validation errors are returned in the response under 'validations'.
        """
        api_client.check_writable("add firewall rule")
        payload = {"rule": rule_data}
        try:
            res = api_client.post("firewall/filter/addRule", json_data=payload)
            if isinstance(res, dict) and res.get("result") == "failed":
                val = res.get("validations") or res.get("message") or res
                raise ToolError(f"Firewall rule validation failed: {val}")
            return res
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to add firewall rule: {e}")

    @mcp.tool()
    def opnsense_update_firewall_rule(uuid: str, rule_data: Dict[str, Any]) -> Dict[str, Any]:
        """Update an existing firewall filter rule by its UUID.

        Requires OPNSENSE_READONLY=false.
        Note: Call `opnsense_apply_firewall_rules()` afterward to apply changes.
        """
        api_client.check_writable("update firewall rule")
        payload = {"rule": rule_data}
        try:
            res = api_client.post(f"firewall/filter/setRule/{uuid}", json_data=payload)
            if isinstance(res, dict) and res.get("result") == "failed":
                val = res.get("validations") or res.get("message") or res
                raise ToolError(f"Firewall rule update failed: {val}")
            return res
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to update firewall rule {uuid}: {e}")

    @mcp.tool()
    def opnsense_toggle_firewall_rule(uuid: str, enabled: Optional[bool] = None) -> Dict[str, Any]:
        """Enable or disable a firewall filter rule by UUID.

        Args:
            uuid: Rule UUID.
            enabled: If provided, explicitly sets state (1 or 0). If omitted, toggles current state.
        """
        api_client.check_writable("toggle firewall rule")
        try:
            params = {} if enabled is None else {"enabled": "1" if enabled else "0"}
            return api_client.post(f"firewall/filter/toggleRule/{uuid}", params=params)
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to toggle firewall rule {uuid}: {e}")

    @mcp.tool()
    def opnsense_delete_firewall_rule(uuid: str) -> Dict[str, Any]:
        """Delete a firewall filter rule by its UUID.

        Requires OPNSENSE_READONLY=false.
        Note: Call `opnsense_apply_firewall_rules()` afterward to commit changes.
        """
        api_client.check_writable("delete firewall rule")
        try:
            return api_client.post(f"firewall/filter/delRule/{uuid}")
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to delete firewall rule {uuid}: {e}")

    @mcp.tool()
    def opnsense_apply_firewall_rules() -> Dict[str, Any]:
        """Apply pending firewall rule changes to the running packet filter (pf).

        Requires OPNSENSE_READONLY=false.
        """
        api_client.check_writable("apply firewall rules")
        try:
            return api_client.post("firewall/filter/apply")
        except OPNsenseAPIError as e:
            if ssh_client.config.ssh_enabled:
                try:
                    ssh_client.check_writable("reload filter via ssh")
                    res = ssh_client.run_configctl("filter", "reload")
                    return {"status": "applied via ssh configctl", "details": res}
                except (OPNsenseSSHError, PermissionError) as ssh_e:
                    raise ToolError(f"Failed to apply firewall via SSH: {ssh_e}")
            raise ToolError(f"Failed to apply firewall rules: {e}")

    @mcp.tool()
    def opnsense_list_aliases(search_phrase: Optional[str] = None) -> Dict[str, Any]:
        """List and search firewall aliases (IP groups, hostnames, ports, geoip)."""
        payload = {
            "current": 1,
            "rowCount": -1,
            "searchPhrase": search_phrase or "",
        }
        try:
            return api_client.post("firewall/alias/searchItem", json_data=payload)
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to list aliases: {e}")

    @mcp.tool()
    def opnsense_get_alias(uuid: str) -> Dict[str, Any]:
        """Get details of a specific firewall alias by its UUID."""
        try:
            return api_client.get(f"firewall/alias/getItem/{uuid}")
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to get alias {uuid}: {e}")

    @mcp.tool()
    def opnsense_add_alias(alias_data: Dict[str, Any]) -> Dict[str, Any]:
        """Add a new firewall alias.

        Args:
            alias_data: Alias fields (name, type [host, network, port, etc.], content, description)
        """
        api_client.check_writable("add alias")
        payload = {"alias": alias_data}
        try:
            res = api_client.post("firewall/alias/addItem", json_data=payload)
            if isinstance(res, dict) and res.get("result") == "failed":
                val = res.get("validations") or res.get("message") or res
                raise ToolError(f"Alias validation failed: {val}")
            return res
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to add alias: {e}")

    @mcp.tool()
    def opnsense_update_alias(uuid: str, alias_data: Dict[str, Any]) -> Dict[str, Any]:
        """Update an existing firewall alias by its UUID."""
        api_client.check_writable("update alias")
        payload = {"alias": alias_data}
        try:
            res = api_client.post(f"firewall/alias/setItem/{uuid}", json_data=payload)
            if isinstance(res, dict) and res.get("result") == "failed":
                val = res.get("validations") or res.get("message") or res
                raise ToolError(f"Alias update failed: {val}")
            return res
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to update alias {uuid}: {e}")

    @mcp.tool()
    def opnsense_delete_alias(uuid: str) -> Dict[str, Any]:
        """Delete a firewall alias by UUID."""
        api_client.check_writable("delete alias")
        try:
            return api_client.post(f"firewall/alias/delItem/{uuid}")
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to delete alias {uuid}: {e}")

    @mcp.tool()
    def opnsense_apply_aliases() -> Dict[str, Any]:
        """Reconfigure and reload alias definitions into the packet filter."""
        api_client.check_writable("apply aliases")
        try:
            return api_client.post("firewall/alias/reconfigure")
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"Failed to reconfigure aliases: {e}")

    @mcp.tool()
    def opnsense_list_port_forwards(search_phrase: Optional[str] = None) -> Dict[str, Any]:
        """List Port Forwarding / Destination NAT (DNAT) rules.

        Uses OPNsense standard MVC endpoint `firewall/d_nat/searchRule`.
        """
        payload = {
            "current": 1,
            "rowCount": -1,
            "searchPhrase": search_phrase or "",
        }
        try:
            return api_client.post("firewall/d_nat/searchRule", json_data=payload)
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to list port forward rules: {e}")

    @mcp.tool()
    def opnsense_get_port_forward(uuid: str) -> Dict[str, Any]:
        """Get details of a specific port forward (DNAT) rule by UUID."""
        try:
            return api_client.get(f"firewall/d_nat/getRule/{uuid}")
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to get port forward rule {uuid}: {e}")
