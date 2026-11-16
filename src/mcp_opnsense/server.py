"""Main FastMCP server for OPNsense management."""

from __future__ import annotations

import argparse
import logging
import sys
from typing import Optional

from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

from mcp_opnsense.api_client import OPNsenseAPIClient
from mcp_opnsense.config import Config, get_config, set_config
from mcp_opnsense.ssh_client import OPNsenseSSHClient
from mcp_opnsense.tools.diagnostics import register_diagnostics_tools
from mcp_opnsense.tools.firewall import register_firewall_tools
from mcp_opnsense.tools.interfaces import register_interface_tools
from mcp_opnsense.tools.raw_api import register_raw_api_tools
from mcp_opnsense.tools.services import register_service_tools
from mcp_opnsense.tools.ssh_tools import register_ssh_tools
from mcp_opnsense.tools.system import register_system_tools
from mcp_opnsense.tools.vpn import register_vpn_tools

# Configure logging to stderr only, preserving stdout for stdio JSON-RPC
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("mcp_opnsense")


def create_server(config: Optional[Config] = None) -> FastMCP:
    """Create and configure the FastMCP server instance."""
    cfg = config or get_config()
    set_config(cfg)

    mcp = FastMCP(
        "opnsense",
        instructions=(
            "OPNsense Firewall & Router MCP Server.\n"
            "Provides tools to inspect, monitor, configure, and troubleshoot an OPNsense router "
            "over HTTPS REST API and SSH. Includes firewall rules, aliases, interface status, "
            "DHCP leases, service management (Unbound DNS, WireGuard, Kea), VPN inventory and live "
            "status (IPsec, OpenVPN, WireGuard), network diagnostics (ping, traceroute, port check), "
            "configctl, /conf/config.xml inspection, and generic API calls.\n"
            "Secrets are redacted by default; pass include_secrets=true only when a value is needed. "
            "SSH commands run under /bin/sh (no need for `sh -c`)."
        ),
    )

    api_client = OPNsenseAPIClient(cfg)
    ssh_client = OPNsenseSSHClient(cfg)

    # Register tool suites
    register_system_tools(mcp, api_client, ssh_client)
    register_firewall_tools(mcp, api_client, ssh_client)
    register_interface_tools(mcp, api_client, ssh_client)
    register_service_tools(mcp, api_client, ssh_client)
    register_diagnostics_tools(mcp, api_client, ssh_client)
    register_ssh_tools(mcp, ssh_client)
    register_raw_api_tools(mcp, api_client)
    register_vpn_tools(mcp, api_client)

    return mcp


def main() -> None:
    """CLI entrypoint for running the OPNsense MCP server."""
    parser = argparse.ArgumentParser(description="MCP Server for OPNsense")
    parser.add_argument(
        "--env-file",
        type=str,
        default=None,
        help="Path to .env configuration file",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse"],
        default="stdio",
        help="MCP transport protocol (default: stdio)",
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host for SSE transport (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port for SSE transport (default: 8000)",
    )

    args = parser.parse_args()

    if args.env_file:
        load_dotenv(args.env_file, override=True)
    else:
        load_dotenv()

    # Re-evaluate config after potential env loading
    cfg = Config.from_env()
    server = create_server(cfg)

    logger.info(
        "Starting OPNsense MCP server (transport=%s, url=%s, ssh_host=%s, readonly=%s)",
        args.transport,
        cfg.url,
        cfg.ssh_host,
        cfg.readonly,
    )

    if args.transport == "sse":
        server.settings.host = args.host
        server.settings.port = args.port
        server.run(transport="sse")
    else:
        server.run(transport="stdio")


if __name__ == "__main__":
    main()
