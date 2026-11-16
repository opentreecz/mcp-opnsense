"""Unit tests for tool definitions and registration."""


import pytest
from mcp.server.fastmcp.exceptions import ToolError

from mcp_opnsense.config import Config
from mcp_opnsense.server import create_server


@pytest.fixture
def test_server():
    cfg = Config(
        url="https://192.168.1.1",
        api_key="key",
        api_secret="sec",
        verify_ssl=False,
        timeout=5.0,
        ssh_enabled=True,
        ssh_host="192.168.1.1",
        ssh_port=22,
        ssh_user="root",
        ssh_key_path=None,
        ssh_key_passphrase=None,
        ssh_password=None,
        ssh_timeout=5.0,
        readonly=False,
    )
    return create_server(cfg)


@pytest.mark.asyncio
async def test_tools_registered(test_server):
    tools = await test_server.list_tools()
    tool_names = [t.name for t in tools]

    expected = [
        "opnsense_get_system_status",
        "opnsense_get_system_info",
        "opnsense_get_system_activity",
        "opnsense_get_firmware_status",
        "opnsense_reboot_system",
        "opnsense_list_firewall_rules",
        "opnsense_get_firewall_rule",
        "opnsense_add_firewall_rule",
        "opnsense_update_firewall_rule",
        "opnsense_toggle_firewall_rule",
        "opnsense_delete_firewall_rule",
        "opnsense_apply_firewall_rules",
        "opnsense_list_aliases",
        "opnsense_get_alias",
        "opnsense_add_alias",
        "opnsense_update_alias",
        "opnsense_delete_alias",
        "opnsense_apply_aliases",
        "opnsense_list_port_forwards",
        "opnsense_get_port_forward",
        "opnsense_get_interfaces",
        "opnsense_get_arp_table",
        "opnsense_get_dhcp_leases",
        "opnsense_get_routes",
        "opnsense_get_vpn_overview",
        "opnsense_get_vpn_status",
        "opnsense_list_services",
        "opnsense_manage_service",
        "opnsense_get_unbound_status",
        "opnsense_list_dns_overrides",
        "opnsense_get_dns_override",
        "opnsense_add_dns_override",
        "opnsense_update_dns_override",
        "opnsense_delete_dns_override",
        "opnsense_apply_dns",
        "opnsense_ping",
        "opnsense_traceroute",
        "opnsense_dns_lookup",
        "opnsense_check_port",
        "opnsense_ssh_command",
        "opnsense_configctl",
        "opnsense_get_config_xml",
        "opnsense_get_system_log",
        "opnsense_raw_api_call",
    ]

    for name in expected:
        assert name in tool_names, f"Tool {name} was not registered!"


@pytest.mark.asyncio
async def test_reboot_requires_confirmation(test_server):
    # Calling reboot without confirm=True should raise ToolError
    with pytest.raises(ToolError) as exc:
        await test_server.call_tool("opnsense_reboot_system", {"confirm": False})
    assert "confirm must be explicitly set to True" in str(exc.value)


@pytest.mark.asyncio
async def test_invalid_ping_host(test_server):
    # Testing host injection protection
    with pytest.raises(ToolError) as exc:
        await test_server.call_tool("opnsense_ping", {"host": "1.1.1.1; rm -rf /"})
    assert "Invalid host address" in str(exc.value)


CONFIG_SAMPLE = """<opnsense>
  <interfaces>
    <wan>
      <if>vmx0</if>
    </wan>
  </interfaces>
  <unbound>
    <interfaces/>
    <dot>
      <enabled>1</enabled>
    </dot>
  </unbound>
  <system>
    <hostname>fw</hostname>
  </system>
</opnsense>
"""


def test_extract_xml_section_stops_at_matching_close():
    from mcp_opnsense.tools.ssh_tools import extract_xml_section

    lines = extract_xml_section(CONFIG_SAMPLE, "interfaces")
    assert lines[0] == "  <interfaces>"
    assert lines[-1] == "  </interfaces>"
    assert not any("unbound" in line or "<dot" in line for line in lines)


def test_extract_xml_section_missing_and_selfclosing():
    from mcp_opnsense.tools.ssh_tools import extract_xml_section

    assert extract_xml_section(CONFIG_SAMPLE, "nope") is None
    assert extract_xml_section("<a>\n    <x/>\n</a>\n", "x") == ["    <x/>"]


@pytest.mark.asyncio
async def test_config_xml_rejects_injection(test_server):
    with pytest.raises(ToolError) as exc:
        await test_server.call_tool("opnsense_get_config_xml", {"section": "x'; rm -rf /; '"})
    assert "Invalid section name" in str(exc.value)


def test_compact_interface_drops_noise():
    from mcp_opnsense.tools.interfaces import _compact_interface

    row = {
        "device": "vmx0",
        "capabilities": ["rxcsum"],
        "nd6": {"flags": []},
        "config": {"if": "vmx0", "spoofmac": "", "adv_dhcp_send_options": "x", "mtu": "1500"},
    }
    out = _compact_interface(row)
    assert out == {"device": "vmx0", "config": {"if": "vmx0", "mtu": "1500"}}


def test_pct_parsing():
    from mcp_opnsense.tools.system import _pct

    assert _pct("12.5%") == 12.5
    assert _pct(None) == -1.0
