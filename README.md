# MCP Server for OPNsense

A Model Context Protocol (MCP) server that empowers LLM agents (Claude Desktop, Claude Code, OpenCode, Antigravity, Codex, Cursor) to manage, monitor, inspect, and configure **OPNsense** routers and firewalls.

It uses a **hybrid architecture**:
1. **HTTPS REST API**: Official OPNsense MVC API for structured CRUD actions (firewall filter rules, aliases, interface details, service states, firmware).
2. **SSH & SFTP**: Direct FreeBSD shell access for diagnostic commands (`pfctl`, `top`, `sockstat`, `netstat`, `clog`), daemon IPC (`configctl`), and configuration inspection (`/conf/config.xml`).
3. **Universal Raw API Caller**: Ability to interact with any installed OPNsense plugin (WireGuard, OpenVPN, Kea DHCP, HAProxy, CrowdSec, Zenarmor, Nginx, FRR, Suricata).

---

## Features & Available Tools

### 🛡️ Firewall & Aliases
- `opnsense_list_firewall_rules`: Search and list configured firewall filter rules.
- `opnsense_get_firewall_rule`: Get complete details of a rule by UUID.
- `opnsense_add_firewall_rule`: Create a new filter rule (action, interface, protocol, source, destination, ports).
- `opnsense_update_firewall_rule`: Modify an existing rule.
- `opnsense_toggle_firewall_rule`: Enable or disable a rule without deleting it.
- `opnsense_delete_firewall_rule`: Remove a filter rule.
- `opnsense_apply_firewall_rules`: Reload and activate pending rule changes in the pf packet filter.
- `opnsense_list_aliases` / `opnsense_get_alias` / `opnsense_add_alias` / `opnsense_update_alias` / `opnsense_delete_alias` / `opnsense_apply_aliases`: Manage firewall alias groups (hosts, networks, ports, GeoIP).

### 🖥️ System & Hardware
- `opnsense_get_system_status`: Check system health, CPU/RAM utilization, disk space, and load averages.
- `opnsense_get_system_info`: Inspect hostname, OPNsense version, kernel release, and hardware details.
- `opnsense_get_system_activity`: View real-time top processes and resource consumption.
- `opnsense_get_firmware_status`: Check for system and package updates.
- `opnsense_reboot_system`: Safely restart the firewall (requires explicit confirmation and write permissions).

### 🌐 Interfaces & Routing
- `opnsense_get_interfaces`: Overview of all interfaces (WAN, LAN, OPT, VLAN, WireGuard) with IP addresses and link status.
- `opnsense_get_arp_table`: Active ARP table mapping IP addresses to MAC addresses and vendors.
- `opnsense_get_dhcp_leases`: List dynamic IPv4 DHCP leases (supports ISC DHCP and Kea DHCP).
- `opnsense_get_routes`: View IPv4 and IPv6 system routing tables and gateways.

### ⚙️ Services & DNS
- `opnsense_list_services`: List all registered system daemons and their running status.
- `opnsense_manage_service`: Start, stop, or restart a specific service (e.g. `unbound`, `wireguard`, `suricata`, `dhcpd`).
- `opnsense_get_unbound_status`: View Unbound DNS resolver health and query stats.
- `opnsense_list_dns_overrides`: List custom DNS host overrides configured in Unbound.

### 🔍 Network Diagnostics
- `opnsense_ping`: Send ICMP ping packets from the router to an internal or external host.
- `opnsense_traceroute`: Trace the route and hops to a destination.
- `opnsense_dns_lookup`: Resolve hostnames and reverse IP lookups directly from the router.
- `opnsense_check_port`: Test TCP socket reachability to a remote host and port (like netcat).

### 💻 Direct SSH & IPC (`configctl`)
- `opnsense_ssh_command`: Run commands directly on FreeBSD (`pfctl -sr`, `netstat`, `sockstat`, `pkg info`, `dmesg`).
- `opnsense_configctl`: Execute OPNsense daemon actions (`configctl filter reload`, `configctl interface dump arp`, etc.).
- `opnsense_get_config_xml`: Inspect `/conf/config.xml` or specific XML sections (`interfaces`, `filter`, `system`).
- `opnsense_get_system_log`: Read recent log entries (`system`, `filter`, `dhcpd`, `unbound`, `suricata`).

### 🔌 Universal Raw API
- `opnsense_raw_api_call`: Call **any** arbitrary OPNsense REST endpoint (GET or POST) to interact with any installed plugin or third-party package.

---

## Permissions & Write Access

Write operations (creating/modifying/deleting firewall rules, adding aliases, restarting services, rebooting) are **enabled by default** (`OPNSENSE_READONLY=false`).

### Enabling / Disabling Write Access
To restrict the MCP server to read-only inspection (recommended during troubleshooting or auditing):
```bash
# In your .env file or client environment variables:
OPNSENSE_READONLY=true
```
When `OPNSENSE_READONLY=true`:
- All modifying tools (`opnsense_add_firewall_rule`, `opnsense_delete_firewall_rule`, `opnsense_manage_service`, `opnsense_reboot_system`, arbitrary shell writes) are immediately blocked with a clear permission error.
- Non-modifying diagnostic tools (reading firewall rules, status, ARP table, logs, ping, traceroute) remain fully accessible.

To explicitly enable write operations, set:
```bash
OPNSENSE_READONLY=false
```

> [!NOTE]
> High-impact operations such as `opnsense_reboot_system` additionally enforce safety confirmation (`confirm=True`) to prevent accidental triggering by the model.

---

## Configuring Custom Ports (e.g. Port 444)

OPNsense installations frequently run on non-standard ports (such as HTTPS `444` to avoid collision with reverse proxies or port 443 services).

### 1. Connecting MCP Server to OPNsense Web GUI on Port 444
If your router GUI is accessible at port 444 (e.g., `https://192.168.1.1:444`):
- **In `.env`:**
  ```bash
  OPNSENSE_URL=https://192.168.1.1:444
  ```
- **In MCP Client Config (`claude_desktop_config.json`, `opencode.json`):**
  ```json
  "env": {
    "OPNSENSE_URL": "https://192.168.1.1:444",
    "OPNSENSE_API_KEY": "your_api_key",
    "OPNSENSE_API_SECRET": "your_api_secret",
    "OPNSENSE_VERIFY_SSL": "false"
  }
  ```

### 2. Connecting via SSH on Port 444
If your OPNsense SSH daemon listens on port 444 instead of the standard port 22:
- **In `.env`:**
  ```bash
  OPNSENSE_SSH_PORT=444
  ```

### 3. Changing the OPNsense Web GUI Listen Port to 444
To switch OPNsense's own Web GUI from 443 to 444:
- **Via Web GUI:** Navigate to **System > Settings > Administration** &rarr; change **TCP Port** to `444` &rarr; click **Save**.
- **Via MCP SSH Tools:**
  1. Inspect current settings:
     ```python
     opnsense_get_config_xml(section="webgui")
     ```
  2. Reload the web server daemon after editing `/conf/config.xml`:
     ```python
     opnsense_configctl(subsystem="webgui", action="restart")
     ```

### 4. Creating a Firewall Rule to Allow Port 444
You can create a firewall rule directly through MCP using `opnsense_add_firewall_rule`:
```json
{
  "action": "pass",
  "interface": "lan",
  "direction": "in",
  "ipprotocol": "inet",
  "protocol": "tcp",
  "dst_port": "444",
  "description": "Allow OPNsense Web GUI on port 444"
}
```
Then commit the rule to the packet filter:
```python
opnsense_apply_firewall_rules()
```

---

## Installation & Setup

### Option 1: Local Python (Recommended)

1. Clone the repository:
   ```bash
   git clone https://github.com/your-username/mcp_opnsense.git
   cd mcp_opnsense
   ```

2. Create virtual environment and install:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e .
   ```

3. Configure your `.env` file:
   ```bash
   cp .env.example .env
   # Edit .env with your router credentials
   ```

### Option 2: Docker / Docker Compose

Build and run as an SSE service or containerized stdio:
```bash
docker compose up -d
```

---

## Configuration Variables (`.env`)

| Variable | Description | Default |
|---|---|---|
| `OPNSENSE_URL` | Base HTTPS URL of your OPNsense GUI | `https://192.168.1.1` |
| `OPNSENSE_API_KEY` | API Key generated in OPNsense under *System > Access > Users* | *Required for REST* |
| `OPNSENSE_API_SECRET` | API Secret generated with the key | *Required for REST* |
| `OPNSENSE_VERIFY_SSL` | Verify SSL certificate (`false` recommended for self-signed certs) | `false` |
| `OPNSENSE_TIMEOUT` | HTTP REST API timeout in seconds | `30` |
| `OPNSENSE_SSH_ENABLED` | Enable direct SSH tools and fallbacks | `true` |
| `OPNSENSE_SSH_HOST` | SSH hostname/IP (defaults to host from `OPNSENSE_URL`) | Auto |
| `OPNSENSE_SSH_PORT` | SSH port | `22` |
| `OPNSENSE_SSH_USER` | SSH username | `root` |
| `OPNSENSE_SSH_KEY_PATH` | Path to private SSH key (e.g. `~/.ssh/id_ed25519`) | `None` |
| `OPNSENSE_SSH_PASSWORD` | Password (if not using SSH key) | `None` |
| `OPNSENSE_SSH_TIMEOUT` | SSH execution timeout in seconds | `20` |
| `OPNSENSE_READONLY` | Restrict destructive/modifying operations | `false` |

---

## Client Integration Guides

### 1. Claude Desktop
Add to your `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "opnsense": {
      "command": "/home/lukas/git/mcp_opnsense/.venv/bin/mcp-opnsense",
      "args": ["--transport", "stdio"],
      "env": {
        "OPNSENSE_URL": "https://192.168.1.1",
        "OPNSENSE_API_KEY": "your_api_key_here",
        "OPNSENSE_API_SECRET": "your_api_secret_here",
        "OPNSENSE_VERIFY_SSL": "false",
        "OPNSENSE_SSH_ENABLED": "true",
        "OPNSENSE_SSH_KEY_PATH": "/home/lukas/.ssh/id_ed25519"
      }
    }
  }
}
```

### 2. Claude Code
Add with the Claude CLI:
```bash
claude mcp add opnsense \
  -- /home/lukas/git/mcp_opnsense/.venv/bin/mcp-opnsense --transport stdio
```

### 3. OpenCode & Codex
In your `opencode.json` or project MCP config:
```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "opnsense": {
      "command": "/home/lukas/git/mcp_opnsense/.venv/bin/mcp-opnsense",
      "args": ["--transport", "stdio"],
      "env": {
        "OPNSENSE_URL": "https://192.168.1.1",
        "OPNSENSE_API_KEY": "your_api_key",
        "OPNSENSE_API_SECRET": "your_api_secret",
        "OPNSENSE_VERIFY_SSL": "false"
      }
    }
  }
}
```

### 4. Antigravity / Cursor
In your client settings or workspace MCP configuration:
```json
{
  "mcpServers": {
    "opnsense": {
      "command": "/home/lukas/git/mcp_opnsense/.venv/bin/mcp-opnsense",
      "args": ["--env-file", "/home/lukas/git/mcp_opnsense/.env"]
    }
  }
}
```

---

## Generating OPNsense API Keys

1. Log into your OPNsense Web GUI.
2. Navigate to **System > Access > Users**.
3. Select or create an administrative user (e.g. `root` or dedicated `mcp-admin`).
4. Scroll to the **API keys** section and click the **+** (Add) button.
5. Your browser will download a text file containing:
   - `key=...` (set as `OPNSENSE_API_KEY`)
   - `secret=...` (set as `OPNSENSE_API_SECRET`)
6. Ensure the user belongs to an administrative group that has privileges for the desired endpoints.

---

## Development & Testing

Run unit tests:
```bash
pytest -v
```

Run linter:
```bash
ruff check .
```

---

## License
MIT
