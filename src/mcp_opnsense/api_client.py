"""HTTPS REST API client for OPNsense."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

import requests
import urllib3

from mcp_opnsense.config import Config, get_config

logger = logging.getLogger("mcp_opnsense.api_client")


class OPNsenseAPIError(Exception):
    """Exception raised when an OPNsense API request fails."""

    def __init__(self, message: str, status_code: Optional[int] = None, response_text: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.response_text = response_text


class OPNsenseAPIClient:
    """HTTP REST client for OPNsense Core and Plugin APIs."""

    def __init__(self, config: Optional[Config] = None):
        self.config = config or get_config()
        self.session = requests.Session()
        if self.config.api_key and self.config.api_secret:
            self.session.auth = (self.config.api_key, self.config.api_secret)

        if not self.config.verify_ssl:
            # Suppress InsecureRequestWarning so it does not pollute MCP stdio transport
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def _url(self, endpoint: str) -> str:
        base = self.config.url.rstrip("/")
        ep = endpoint.strip().lstrip("/")
        if not ep.startswith("api/"):
            ep = f"api/{ep}"
        return f"{base}/{ep}"

    def check_writable(self, action_description: str) -> None:
        """Check if write operations are permitted."""
        if self.config.readonly:
            raise PermissionError(
                f"Action '{action_description}' blocked: OPNsense is configured in READ-ONLY mode (OPNSENSE_READONLY=true)."
            )

    def request(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[Any] = None,
        json_data: Optional[Any] = None,
    ) -> Any:
        """Execute HTTP request against OPNsense API."""
        url = self._url(endpoint)
        headers = {
            "Accept": "application/json",
        }

        try:
            resp = self.session.request(
                method=method.upper(),
                url=url,
                params=params,
                data=data,
                json=json_data,
                headers=headers,
                verify=self.config.verify_ssl,
                timeout=self.config.timeout,
            )
        except requests.exceptions.SSLError as e:
            raise OPNsenseAPIError(
                f"SSL verification failed connecting to {url}: {e}. Set OPNSENSE_VERIFY_SSL=false if using self-signed certificates."
            ) from e
        except requests.exceptions.ConnectionError as e:
            raise OPNsenseAPIError(
                f"Failed to connect to OPNsense router at {url}: {e}. Check IP, port, and network reachability."
            ) from e
        except requests.exceptions.Timeout as e:
            raise OPNsenseAPIError(
                f"Request to OPNsense timed out after {self.config.timeout}s: {url}"
            ) from e
        except requests.exceptions.RequestException as e:
            raise OPNsenseAPIError(f"HTTP request error: {e}") from e

        if resp.status_code == 401 or resp.status_code == 403:
            raise OPNsenseAPIError(
                f"Authentication failed (HTTP {resp.status_code}): Invalid OPNSENSE_API_KEY or OPNSENSE_API_SECRET.",
                status_code=resp.status_code,
                response_text=resp.text[:500],
            )

        if not resp.ok:
            raise OPNsenseAPIError(
                f"OPNsense API returned HTTP {resp.status_code} for {endpoint}: {resp.text[:500]}",
                status_code=resp.status_code,
                response_text=resp.text[:500],
            )

        # Attempt JSON parse
        content_type = resp.headers.get("Content-Type", "")
        if "application/json" in content_type or resp.text.strip().startswith(("{", "[")):
            try:
                return resp.json()
            except Exception as e:
                raise OPNsenseAPIError(
                    f"Failed to parse JSON response from {endpoint}: {resp.text[:300]}"
                ) from e

        # Non-JSON content (e.g. text/xml/binary)
        return resp.text

    def get(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Any:
        """Perform GET request."""
        return self.request("GET", endpoint, params=params)

    def post(
        self,
        endpoint: str,
        data: Optional[Any] = None,
        json_data: Optional[Any] = None,
        params: Optional[Dict[str, Any]] = None,
    ) -> Any:
        """Perform POST request."""
        return self.request("POST", endpoint, params=params, data=data, json_data=json_data)
