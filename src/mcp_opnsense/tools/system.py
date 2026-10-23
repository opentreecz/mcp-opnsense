"""System information and lifecycle management tools for OPNsense."""

from __future__ import annotations

from typing import Any, Dict

from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.api_client import OPNsenseAPIClient, OPNsenseAPIError
from mcp_opnsense.ssh_client import OPNsenseSSHClient, OPNsenseSSHError


def register_system_tools(mcp: Any, api_client: OPNsenseAPIClient, ssh_client: OPNsenseSSHClient) -> None:
    """Register system-related tools on the FastMCP instance."""

    @mcp.tool()
    def opnsense_get_system_status() -> Dict[str, Any]:
        """Get the general system status, CPU/memory usage, and health of the OPNsense router.

        Returns system status details including load, disk, and subsystem health.
        """
        try:
            # Try REST API first
            return api_client.get("core/system/status")
        except OPNsenseAPIError as e:
            # Fallback to SSH if API endpoint fails
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.execute_command("uptime && df -h /")
                    return {"ssh_status": res["stdout"], "api_error": str(e)}
                except OPNsenseSSHError:
                    pass
            raise ToolError(f"Failed to get system status: {e}")

    @mcp.tool()
    def opnsense_get_system_info() -> Dict[str, Any]:
        """Get router hardware, version, hostname, and OS release information."""
        try:
            # Try core system_information
            try:
                return api_client.get("core/system/system_information")
            except OPNsenseAPIError:
                return api_client.get("core/firmware/info")
        except OPNsenseAPIError as e:
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.execute_command("uname -a && cat /usr/local/opnsense/version/opnsense")
                    return {"info": res["stdout"]}
                except OPNsenseSSHError:
                    pass
            raise ToolError(f"Failed to get system information: {e}")

    @mcp.tool()
    def opnsense_get_system_activity() -> Dict[str, Any]:
        """Get current system activity, top processes, CPU, and memory consumption."""
        try:
            return api_client.get("core/system/activity")
        except OPNsenseAPIError as e:
            if ssh_client.config.ssh_enabled:
                try:
                    res = ssh_client.execute_command("top -b -d 1 -s 1")
                    return {"activity": res["stdout"]}
                except OPNsenseSSHError:
                    pass
            raise ToolError(f"Failed to get system activity: {e}")

    @mcp.tool()
    def opnsense_get_firmware_status() -> Dict[str, Any]:
        """Check for OPNsense system updates, installed packages, and upgrade availability."""
        try:
            return api_client.get("core/firmware/status")
        except OPNsenseAPIError as e:
            raise ToolError(f"Failed to get firmware status: {e}")

    @mcp.tool()
    def opnsense_reboot_system(confirm: bool = False) -> Dict[str, Any]:
        """Reboot the OPNsense router.

        WARNING: This will restart the router and temporarily interrupt all network traffic.
        Requires confirm=True and write permissions (OPNSENSE_READONLY=false).
        """
        if not confirm:
            raise ToolError("Reboot aborted: confirm must be explicitly set to True.")

        api_client.check_writable("reboot system")

        try:
            return api_client.post("core/system/reboot")
        except OPNsenseAPIError as e:
            if ssh_client.config.ssh_enabled:
                try:
                    ssh_client.check_writable("reboot system via ssh")
                    res = ssh_client.run_configctl("system", "reboot")
                    return {"status": "rebooting via ssh", "details": res}
                except (OPNsenseSSHError, PermissionError) as ssh_e:
                    raise ToolError(f"Failed to reboot via SSH: {ssh_e}")
            raise ToolError(f"Failed to reboot system: {e}")
