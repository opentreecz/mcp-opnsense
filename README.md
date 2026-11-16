# MCP Server for OPNsense

A production-ready [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server that empowers AI agents (**Claude Desktop**, **Claude Code**, **OpenCode**, **Antigravity**, **Codex**, and **Cursor**) to inspect, configure, monitor, and troubleshoot **OPNsense** routers and firewalls.

---

## Architecture Overview

`mcp_opnsense` operates via a **hybrid control plane** combining the high-level structured HTTPS REST API with direct low-level SSH access:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    AI Agents / MCP Clients                                  │
│   (Claude Desktop • Claude Code • OpenCode • Antigravity • Codex • Cursor) │
└──────────────────────────────────────┬──────────────────────────────────────┘
                                       │ MCP Protocol (stdio / sse)
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                              mcp_opnsense                                   │
│                                                                             │
│  ┌───────────────────────┐  ┌───────────────────────┐  ┌─────────────────┐  │
│  │   HTTPS REST Client   │  │   SSH & SFTP Client   │  │  Safety & Auth  │  │
│  │   (API Key + Secret)  │  │   (Keys / Password)   │  │ (Read-Only Mode)│  │
│  └───────────┬───────────┘  └───────────┬───────────┘  └─────────────────┘  │
└──────────────┼──────────────────────────┼───────────────────────────────────┘
               │ HTTPS (REST API)         │ SSH / SFTP (FreeBSD)
               ▼                          ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                             OPNsense Router                                 │
│  • Core MVC REST API (/api/core/*, /api/firewall/*, /api/interfaces/*)     │
│  • Daemon IPC (configctl filter reload, configctl webgui restart, etc.)     │
│  • FreeBSD kernel packet filter (pfctl, ifconfig, netstat, sockstat)        │
│  • Router configuration store (/conf/config.xml)                            │
│  • Installed Plugins (WireGuard, OpenVPN, Kea, CrowdSec, Zenarmor, HAProxy) │
└─────────────────────────────────────────────────────────────────────────────┘
```

1. **HTTPS REST API**: Official OPNsense MVC API endpoints for structured CRUD operations on rules, aliases, interfaces, and core services.
2. **SSH & SFTP Engine**: Direct FreeBSD shell access for diagnostic commands (`pfctl`, `top`, `sockstat`, `netstat`, `clog`), daemon IPC (`configctl`), and configuration backup inspection (`/conf/config.xml`).
3. **Universal Raw API Tool**: Allows the AI model to query any installed plugin endpoint, ensuring 100% feature coverage without modifying server code.

---

## Complete Tools Reference

The server exposes 35 specialized tools organized into 7 domains:

### 1. Firewall & Packet Filter Rules
| Tool Name | Arguments | Description |
|---|---|---|
| `opnsense_list_firewall_rules` | `search_phrase`, `current_page`, `row_count` | Search and list configured firewall filter rules. Falls back to `pfctl -sr` via SSH if API is unavailable. |
| `opnsense_get_firewall_rule` | `uuid` | Retrieve the full configuration object of a firewall rule. |
| `opnsense_add_firewall_rule` | `rule_data` (dict) | Create a new firewall filter rule (action, interface, protocol, source, destination, ports, description). |
| `opnsense_update_firewall_rule` | `uuid`, `rule_data` (dict) | Modify an existing firewall rule by its UUID. |
| `opnsense_toggle_firewall_rule` | `uuid`, `enabled` (optional bool) | Enable or disable a rule without deleting it. |
| `opnsense_delete_firewall_rule` | `uuid` | Delete a firewall filter rule by UUID. |
| `opnsense_apply_firewall_rules` | *none* | Commit and reload pending rule changes into the active kernel packet filter (`pf`). |

### 2. Firewall Aliases & Port Forwarding (DNAT)
| Tool Name | Arguments | Description |
|---|---|---|
| `opnsense_list_aliases` | `search_phrase` | List and search firewall aliases (hosts, networks, ports, URLs, GeoIP). |
| `opnsense_get_alias` | `uuid` | Retrieve configuration and IP list of a specific alias. |
| `opnsense_add_alias` | `alias_data` (dict) | Create a new alias with name, type, content, and description. Validates payload. |
| `opnsense_update_alias` | `uuid`, `alias_data` (dict) | Update an existing alias. Validates payload. |
| `opnsense_delete_alias` | `uuid` | Remove an alias. |
| `opnsense_apply_aliases` | *none* | Reconfigure and refresh alias tables in the firewall engine. |
| `opnsense_list_port_forwards` | `search_phrase` | List Destination NAT / Port Forwarding rules (`firewall/d_nat/searchRule`). |
| `opnsense_get_port_forward` | `uuid` | Retrieve details of a specific port forward rule. |

### 3. System & Lifecycle
| Tool Name | Arguments | Description |
|---|---|---|
| `opnsense_get_system_status` | *none* | Overall health, CPU/RAM usage, swap, disk partitions, and load average. |
| `opnsense_get_system_info` | *none* | Hardware platform, OPNsense release version, FreeBSD kernel version, and hostname. |
| `opnsense_get_system_activity` | `top` (default 15) | Load/CPU/memory header plus the busiest processes by CPU (idle threads skipped). |
| `opnsense_get_firmware_status` | *none* | Check for pending system and package updates. |
| `opnsense_reboot_system` | `confirm` (bool) | Reboot the router. Requires explicit `confirm=True` and write permissions. |

### 4. Interfaces & Routing
| Tool Name | Arguments | Description |
|---|---|---|
| `opnsense_get_interfaces` | `interface` (id/device/description), `compact` (default true) | Interface summary (WAN, LAN, OPT, VLANs, WireGuard), IP addresses, MTU, link state. Compact mode drops hardware capability lists and empty config fields. |
| `opnsense_get_arp_table` | *none* | Active ARP table mapping IP addresses to MAC addresses and network interfaces. |
| `opnsense_get_dhcp_leases` | `search_phrase` | Active dynamic DHCP leases and hostnames (supports both ISC DHCP and Kea DHCP). |
| `opnsense_get_routes` | *none* | System routing table (IPv4 and IPv6 routes, default gateways, interface bindings). |

### 5. Services & DNS Management
| Tool Name | Arguments | Description |
|---|---|---|
| `opnsense_list_services` | *none* | List all registered system daemons (Unbound, WireGuard, OpenVPN, Kea, Suricata) and their running states. |
| `opnsense_manage_service` | `service_name`, `action` (`start`/`stop`/`restart`/`status`) | Start, stop, or restart a specific service. |
| `opnsense_get_unbound_status` | *none* | Unbound DNS resolver health, query statistics, and uptime. |
| `opnsense_list_dns_overrides` | `search_phrase` | List custom local DNS host overrides configured in Unbound. |
| `opnsense_get_dns_override` | `uuid` (optional) | Retrieve details or template for an Unbound DNS host override. |
| `opnsense_add_dns_override` | `host_data` (dict) | Add a new host override (hostname, domain, server IP). Validates payload. |
| `opnsense_update_dns_override` | `uuid`, `host_data` (dict) | Update an existing host override by UUID. Validates payload. |
| `opnsense_delete_dns_override` | `uuid` | Delete an Unbound host override by UUID. |
| `opnsense_apply_dns` | *none* | Reconfigure and reload Unbound DNS resolver (`unbound/service/reconfigure`). |

### 5a. VPN (IPsec Connections, OpenVPN Instances, WireGuard)
| Tool Name | Arguments | Description |
|---|---|---|
| `opnsense_get_vpn_overview` | `limit` (default 50) | Configuration inventory: IPsec connections and pools, OpenVPN instances, WireGuard servers and peers. Allowlisted fields only — never keys or passwords. Legacy IPsec/OpenVPN entries are not included. |
| `opnsense_get_vpn_status` | `active_only` (default false) | Live state: WireGuard handshakes per peer (`online`/`stale`/`offline`), OpenVPN sessions, IPsec SAs and pool leases with usernames. Use it to confirm a client really connected. |

### 6. Network Diagnostics
| Tool Name | Arguments | Description |
|---|---|---|
| `opnsense_ping` | `host`, `count` (default: 4) | Send ICMP echo requests from the router to a target host or IP. Includes input sanitization against command injection. |
| `opnsense_traceroute` | `host` | Perform traceroute from the router to map hops and latency. |
| `opnsense_dns_lookup` | `host`, `nameserver` (optional) | Resolve hostnames or reverse-resolve IPs using the router's DNS stack or a specific nameserver. |
| `opnsense_check_port` | `host`, `port`, `protocol` (tcp/udp), `source_ip`, `timeout_seconds` | Test TCP or UDP socket reachability to an endpoint from the router, optionally binding to a specific source IP (e.g. VPN pool address). |

### 7. Direct SSH, `configctl` & Raw API
| Tool Name | Arguments | Description |
|---|---|---|
| `opnsense_ssh_command` | `command`, `include_secrets` (default false) | Execute shell commands on FreeBSD. Always run under POSIX `/bin/sh` (root's login shell is csh), so pipes, `2>/dev/null` and loops work without `sh -c`. In read-only mode only allowlisted diagnostics are accepted (see below). Output is redacted by default. |
| `opnsense_configctl` | `subsystem`, `action`, `arguments` | Run OPNsense IPC commands (`configctl filter reload`, `configctl interface dump arp`, etc.). |
| `opnsense_get_config_xml` | `section` (optional tag), `max_lines`, `include_secrets` (default false) | Read `/conf/config.xml` or one XML block (`interfaces`, `filter`, `nat`, …). The section is extracted exactly (stops at its own closing tag), the result reports `total_lines`/`truncated`, and secrets are redacted by default. |
| `opnsense_get_system_log` | `log_type`, `lines` | Read circular logs using `clog` or standard files (`system`, `filter`, `dhcpd`, `unbound`, `suricata`). |
| `opnsense_raw_api_call` | `method`, `endpoint`, `params`, `json_data`, `include_secrets` (default false) | Execute arbitrary GET or POST calls to any OPNsense core or plugin endpoint. Known credential fields in the JSON response are redacted by default. |

### Secret redaction

Several OPNsense endpoints return secrets in clear text (`trust/cert/search` → private keys, `auth/user/search` → password hashes and API keys, `ipsec/pre_shared_keys` → EAP secrets, WireGuard → private keys and PSKs). By default the server replaces them with `[REDACTED]`:

- **JSON** (`opnsense_raw_api_call`): fields such as `password`, `prv`/`prv_payload`, `privkey`, `psk`, `Key`, `apikeys`, `otp_seed`, `*_token`, `*-hash`. Public material (`crt`, `pubkey`) is kept.
- **Text** (`opnsense_ssh_command`, `opnsense_get_config_xml`): secret config.xml elements, PEM private keys, OpenVPN static keys, `secret =` / `PrivateKey =` / `PresharedKey =` lines (swanctl.conf, WireGuard configs) and key fields of `wg show dump` / `private-key` / `preshared-keys`.

Pass `include_secrets=true` only when the value itself is needed. Redaction is pattern-based; formats it doesn't know are returned as-is.

### Read-only command allowlist

With `OPNSENSE_READONLY=true`, `opnsense_ssh_command` accepts a command only if **every** pipeline segment is an allowlisted read-only invocation and the command contains no `;`, `&`, redirection, backticks or `$(...)`. Allowed: `cat`, `grep`, `head`, `tail`, `ls`, `wc`, `netstat`, `sockstat`, `dmesg`, `host`, `dig`, `ping`, `traceroute`, …; with argument checks: `pfctl -s…`, `wg show`, `swanctl --list-…`, `pkg info|version|audit`, `ifconfig [-a|<if>]`, `arp -an`, `sysctl <name>` (no `=`), `configctl interface list|dump`. Anything else needs write access.

### Firewall rule field formats

`opnsense_add_firewall_rule` / `opnsense_update_firewall_rule` take MVC field values as strings. Common pitfalls: an interface's network is its identifier (`opt4`, not `opt4net`); `(self)` is the firewall itself; interface groups are `openvpn`, `wireguard`, `enc0` (IPsec); `icmptype` uses names (`echoreq`), not numbers; lower `sequence` runs first. Validation errors come back under `validations`.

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
- Non-modifying diagnostic tools (reading firewall rules, status, ARP table, logs, ping, traceroute, VPN overview/status) remain fully accessible.
- `opnsense_ssh_command` only runs commands that pass the [read-only allowlist](#read-only-command-allowlist).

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

### Prerequisites
- Python 3.10+ (Python 3.13 tested and supported)
- Network access from your machine to the OPNsense router (HTTPS port 443/444 and SSH port 22/custom)

### Local Python Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/opentreecz/mcp_opnsense.git
   cd mcp_opnsense
   ```

2. **Create virtual environment and install:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e .
   ```

3. **Configure environment:**
   ```bash
   cp .env.example .env
   # Edit .env with your router IP, API keys, and SSH credentials
   ```

### Docker Setup

Build and run as an SSE service:
```bash
docker compose up -d
```
The SSE endpoint will be available at `http://localhost:8000/sse`.

---

## Configuration Variables (`.env`)

| Variable | Description | Default |
|---|---|---|
| `OPNSENSE_URL` | Base HTTPS URL of your OPNsense GUI (e.g. `https://192.168.1.1` or `https://192.168.1.1:444`) | `https://127.0.0.1` |
| `OPNSENSE_API_KEY` | API Key generated in OPNsense under *System > Access > Users* | *Required for REST* |
| `OPNSENSE_API_SECRET` | API Secret generated with the key | *Required for REST* |
| `OPNSENSE_VERIFY_SSL` | Verify SSL certificate (`false` recommended for self-signed certificates) | `false` |
| `OPNSENSE_TIMEOUT` | HTTP REST API timeout in seconds | `30` |
| `OPNSENSE_SSH_ENABLED` | Enable direct SSH tools and fallbacks | `true` |
| `OPNSENSE_SSH_HOST` | SSH hostname/IP (defaults to hostname in `OPNSENSE_URL` if omitted) | Auto |
| `OPNSENSE_SSH_PORT` | SSH port (e.g. 22 or 2222) | `22` |
| `OPNSENSE_SSH_USER` | SSH username (OPNsense restricts direct root login by default; use an administrative user) | `admin` |
| `OPNSENSE_SSH_KEY_PATH` | Path to private SSH key (e.g. `~/.ssh/id_ed25519`) | `None` |
| `OPNSENSE_SSH_KEY_PASSPHRASE` | Passphrase for encrypted private key | `None` |
| `OPNSENSE_SSH_PASSWORD` | Password (for SSH login or sudo escalation) | `None` |
| `OPNSENSE_SSH_USE_SUDO` | Enable privilege escalation via `sudo su -` (auto-enabled when user != root) | `true` (if non-root) |
| `OPNSENSE_SSH_SUDO_PASSWORD` | Dedicated sudo password (defaults to `OPNSENSE_SSH_PASSWORD`) | `None` |
| `OPNSENSE_SSH_TIMEOUT` | SSH execution timeout in seconds | `20` |
| `OPNSENSE_READONLY` | Restrict destructive/modifying operations | `false` |

---

## Client Integration Guides

### 1. Claude Desktop
Add to your `~/.config/Claude/claude_desktop_config.json` (Linux) or `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

```json
{
  "mcpServers": {
    "opnsense": {
      "command": "/home/lukas/git/mcp_opnsense/.venv/bin/mcp-opnsense",
      "args": ["--transport", "stdio"],
      "env": {
        "OPNSENSE_URL": "https://192.168.1.1:444",
        "OPNSENSE_API_KEY": "your_api_key_here",
        "OPNSENSE_API_SECRET": "your_api_secret_here",
        "OPNSENSE_VERIFY_SSL": "false",
        "OPNSENSE_SSH_ENABLED": "true",
        "OPNSENSE_SSH_KEY_PATH": "/home/lukas/.ssh/id_ed25519",
        "OPNSENSE_READONLY": "false"
      }
    }
  }
}
```

### 2. Claude Code (CLI)
Register with the Claude Code CLI:
```bash
claude mcp add opnsense \
  -- /home/lukas/git/mcp_opnsense/.venv/bin/mcp-opnsense --transport stdio
```

### 3. OpenCode
In your global OpenCode config `~/.config/opencode/config.json` (under the `"mcp"` block):
```json
{
  "mcp": {
    "opnsense": {
      "type": "local",
      "command": [
        "/home/lukas/git/mcp_opnsense/.venv/bin/mcp-opnsense",
        "--env-file",
        "/home/lukas/git/mcp_opnsense/.env"
      ],
      "enabled": true,
      "timeout": 30000
    }
  }
}
```

### 4. Antigravity & Cursor
In your client settings (`mcp.json` or Antigravity tool settings):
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
3. Select an existing user (such as `root`) or create a dedicated administrative user (e.g., `mcp-admin`).
4. Scroll down to the **API keys** section and click the **+** (Add) button.
5. Your browser will download a text file with:
   - `key=...` &rarr; set as `OPNSENSE_API_KEY`
   - `secret=...` &rarr; set as `OPNSENSE_API_SECRET`
6. Verify that the user belongs to the `admins` group or has permission assigned for the relevant endpoints.

---

## Troubleshooting & Best Practices

1. **Self-Signed Certificates & InsecureRequestWarning**:
   Routers usually operate with self-signed SSL certificates. `mcp_opnsense` sets `OPNSENSE_VERIFY_SSL=false` by default and automatically suppresses urllib3 warnings to prevent spurious text from breaking the MCP stdio JSON-RPC stream.
2. **SSH Authentication (Key vs Password)**:
   SSH key authentication (`OPNSENSE_SSH_KEY_PATH`) is strongly recommended over passwords. Ensure the public key is saved in OPNsense under **System > Access > Users > (User) > Authorized keys**.
3. **Applying Firewall Changes**:
   Changes made using `opnsense_add_firewall_rule`, `opnsense_update_firewall_rule`, or `opnsense_delete_firewall_rule` modify the staged configuration. Always call `opnsense_apply_firewall_rules()` afterward to load the changes into the running FreeBSD packet filter (`pf`).

---

## Testing & Development

Run unit tests:
```bash
.venv/bin/pytest -v
```

Run linter:
```bash
.venv/bin/ruff check .
```

---

## License
MIT
