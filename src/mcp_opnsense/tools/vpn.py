"""Compact, credential-free VPN configuration inventory and live status."""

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

    @mcp.tool()
    def opnsense_get_vpn_status(active_only: bool = False) -> Dict[str, Any]:
        """Live VPN state: WireGuard handshakes, OpenVPN sessions, IPsec SAs and leases.

        Use this to confirm a client actually connected (configuration alone proves nothing).
        WireGuard peer-status: 'online' = recent handshake, 'stale' = handshake older than
        ~3 minutes, 'offline' = never. Only allowlisted fields are returned (no keys/secrets).

        Args:
            active_only: Only return currently connected peers/sessions/leases.
        """
        result: Dict[str, Any] = {}

        def fetch(name: str, endpoint: str) -> Any:
            try:
                return api_client.get(endpoint)
            except OPNsenseAPIError as exc:
                result[name] = {"status": "unavailable", "http_status": exc.status_code}
                return None

        def pick(row: Dict[str, Any], fields: tuple) -> Dict[str, Any]:
            return {k: row[k] for k in fields if k in row}

        wg = fetch("wireguard", "wireguard/service/show")
        if isinstance(wg, dict) and isinstance(wg.get("rows"), list):
            rows = [r for r in wg["rows"] if isinstance(r, dict)]
            peers = [pick(r, _WG_PEER_FIELDS) for r in rows if r.get("type") == "peer"]
            if active_only:
                peers = [p for p in peers if p.get("peer-status") == "online"]
            result["wireguard"] = {
                "status": "ok",
                "interfaces": [pick(r, _WG_IF_FIELDS) for r in rows if r.get("type") == "interface"],
                "peers": peers,
                "online": sum(1 for r in rows if r.get("type") == "peer" and r.get("peer-status") == "online"),
            }

        ovpn = fetch("openvpn", "openvpn/service/search_sessions")
        if isinstance(ovpn, dict) and isinstance(ovpn.get("rows"), list):
            rows = [pick(r, _OVPN_FIELDS) for r in ovpn["rows"] if isinstance(r, dict)]
            clients = [r for r in rows if r.get("type") != "server"]
            result["openvpn"] = {
                "status": "ok",
                "servers": [r for r in rows if r.get("type") == "server"],
                "sessions": clients,
                "connected": len(clients),
            }

        ike = fetch("ipsec", "ipsec/sessions/search_phase1")
        leases = fetch("ipsec_leases", "ipsec/leases/pools")
        if isinstance(ike, dict) and isinstance(ike.get("rows"), list):
            sas = [pick(r, _IKE_FIELDS) for r in ike["rows"] if isinstance(r, dict)]
            if active_only:
                sas = [s for s in sas if s.get("connected")]
            lease_rows = []
            if isinstance(leases, dict) and isinstance(leases.get("leases"), list):
                lease_rows = [pick(r, ("pool", "address", "online", "user"))
                              for r in leases["leases"] if isinstance(r, dict)]
                if active_only:
                    lease_rows = [r for r in lease_rows if r.get("online")]
                result.pop("ipsec_leases", None)
            result["ipsec"] = {"status": "ok", "connections": sas, "leases": lease_rows,
                               "online": sum(1 for r in lease_rows if r.get("online"))}
        return result


_WG_PEER_FIELDS = (
    "name", "ifname", "allowed-ips", "endpoint", "peer-status", "latest-handshake-age",
    "latest-handshake-epoch", "transfer-rx", "transfer-tx",
)
_WG_IF_FIELDS = ("name", "if", "listen-port", "status", "public-key")
_OVPN_FIELDS = (
    "id", "description", "type", "status", "common_name", "username", "real_address",
    "virtual_address", "bytes_received", "bytes_sent", "connected_since",
)
_IKE_FIELDS = (
    "name", "phase1desc", "version", "connected", "local-id", "remote-id", "remote-addrs",
    "install-time", "bytes-in", "bytes-out",
)
