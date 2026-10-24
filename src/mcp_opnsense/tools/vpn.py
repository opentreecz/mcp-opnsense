"""Compact, credential-free VPN configuration inventory."""

from typing import Any, Dict

from mcp_opnsense.api_client import OPNsenseAPIClient, OPNsenseAPIError

_INVENTORIES = {
    "ipsec_connections": ("ipsec/connections/search_connection", (
        "uuid", "enabled", "description", "version", "local_addrs", "remote_addrs", "pools",
    )),
    "ipsec_pools": ("ipsec/pools/search", ("uuid", "enabled", "name", "addrs", "dns")),
    "openvpn_instances": ("openvpn/instances/search", (
        "uuid", "enabled", "description", "role", "vpnid", "proto", "port", "server",
        "server_ipv6", "dns_servers", "dns_domain", "dns_domain_search", "redirect_gateway",
    )),
    "wireguard_servers": ("wireguard/server/search_server", (
        "uuid", "enabled", "name", "instance", "port", "tunneladdress", "peers",
    )),
    "wireguard_peers": ("wireguard/client/search_client", (
        "uuid", "enabled", "name", "tunneladdress", "serveraddress", "serverport",
    )),
}


def register_vpn_tools(mcp: Any, api_client: OPNsenseAPIClient) -> None:
    """Register fixed read-only search endpoints, including in readonly mode."""

    @mcp.tool()
    def opnsense_get_vpn_overview(limit: int = 50) -> Dict[str, Any]:
        """List IPsec Connections/pools, OpenVPN Instances and WireGuard servers/peers.

        Returns only allowlisted configuration fields, never private keys or passwords.
        Enabled configuration is not proof of a running service or successful handshake.
        Legacy IPsec/OpenVPN definitions are not included. Unsupported APIs are reported
        separately rather than treated as empty inventories.

        Args:
            limit: Maximum rows per inventory (1-200); totals indicate more available rows.
        """
        limit = max(1, min(limit, 200))
        result: Dict[str, Any] = {}
        for name, (endpoint, fields) in _INVENTORIES.items():
            try:
                data = api_client.post(endpoint, json_data={"current": 1, "rowCount": limit})
            except OPNsenseAPIError as exc:
                # Do not include upstream response text: it may contain credentials.
                result[name] = {"status": "unavailable", "http_status": exc.status_code}
                continue
            if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
                result[name] = {"status": "unavailable", "reason": "Unexpected response shape"}
                continue
            rows = data["rows"]
            if any(not isinstance(row, dict) for row in rows):
                result[name] = {"status": "unavailable", "reason": "Unexpected row shape"}
                continue
            result[name] = {
                "status": "ok", "total": data.get("total"), "returned": min(len(rows), limit),
                "rows": [{key: row[key] for key in fields if key in row} for row in rows[:limit]],
            }
        return result
