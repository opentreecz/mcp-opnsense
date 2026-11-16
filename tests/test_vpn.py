"""VPN searches must not disclose credentials or silently mask errors."""

from unittest.mock import Mock

from mcp_opnsense.api_client import OPNsenseAPIError
from mcp_opnsense.tools.vpn import register_vpn_tools


class Registry:
    def tool(self):
        def register(fn):
            if fn.__name__ == "opnsense_get_vpn_overview":
                self.overview = fn
            return fn
        return register


def test_vpn_overview_allowlist_and_limit():
    registry, api = Registry(), Mock()
    api.post.return_value = {"total": 3, "rows": [
        {"uuid": "one", "enabled": "1", "password": "secret", "privkey": "key"},
        {"uuid": "two", "Key": "eap secret"},
    ]}
    register_vpn_tools(registry, api)
    result = registry.overview(limit=1)
    assert len(result) == 5
    for inventory in result.values():
        assert inventory == {"status": "ok", "total": 3, "returned": 1,
                             "rows": [{"uuid": "one", "enabled": "1"}]}
    assert api.post.call_count == 5
    api.check_writable.assert_not_called()


def test_vpn_overview_partial_failure_does_not_echo_response():
    registry, api = Registry(), Mock()
    api.post.side_effect = [OPNsenseAPIError("private key", status_code=404),
                            "not JSON", {"rows": ["bad row"]},
                            {"rows": [], "total": 0}, {"rows": [], "total": 0}]
    register_vpn_tools(registry, api)
    result = registry.overview()
    assert result["ipsec_connections"] == {"status": "unavailable", "http_status": 404}
    assert result["openvpn_instances"]["status"] == "unavailable"
    assert result["wireguard_peers"]["status"] == "ok"
    assert "private key" not in str(result)
