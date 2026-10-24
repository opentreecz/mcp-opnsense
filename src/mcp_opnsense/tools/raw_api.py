"""Generic raw REST API caller for arbitrary OPNsense endpoints and plugins."""

from __future__ import annotations

from typing import Any, Dict, Optional

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.api_client import OPNsenseAPIClient, OPNsenseAPIError
from mcp_opnsense.redaction import redact_credentials


def register_raw_api_tools(mcp: Any, api_client: OPNsenseAPIClient) -> None:
    """Register raw API call tool on FastMCP."""

    @mcp.tool()
    def opnsense_raw_api_call(
        method: str,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        json_data: Optional[Dict[str, Any]] = None,
        include_secrets: bool = False,
    ) -> Any:
        """Call any arbitrary OPNsense REST API endpoint directly.

        Useful for installed plugins (e.g. WireGuard, OpenVPN, HAProxy, CrowdSec, Zenarmor, Nginx, FRR, IDS).
        Write methods (POST, PUT, DELETE) are blocked if OPNSENSE_READONLY=true.

        Args:
            method: HTTP method ('GET' or 'POST')
            endpoint: API path relative to `/api/` (e.g. 'wireguard/client/searchClient', 'openvpn/instances/search', 'ids/service/status')
            params: Optional query parameters for GET/POST
            json_data: Optional JSON body payload for POST
            include_secrets: Explicitly return credential fields (default False).
                Default redaction covers known JSON fields, not arbitrary text.
        """
        meth = method.upper().strip()
        if meth not in ("GET", "POST"):
            raise ToolError(f"Unsupported HTTP method '{method}'. Must be GET or POST.")

        if meth in ("POST", "PUT", "DELETE"):
            try:
                api_client.check_writable(f"{meth} {endpoint}")
            except PermissionError as e:
                raise ToolError(str(e))

        try:
            result = api_client.request(
                method=meth,
                endpoint=endpoint,
                params=params,
                json_data=json_data,
            )
            return result if include_secrets else redact_credentials(result)
        except (OPNsenseAPIError, PermissionError) as e:
            raise ToolError(f"API call {meth} {endpoint} failed: {e}")
