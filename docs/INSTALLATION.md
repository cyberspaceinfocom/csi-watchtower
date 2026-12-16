# CSI WatchTower — Complete Installation & Rollout Guide

This guide walks you through deploying:
1. **CSI WatchTower Server** (Docker Compose or Native Linux `systemd`)
2. **Supported Open-Source Companion Stack** (AdGuard Home, Wazuh SIEM, MeshCentral, NetAlertX, ActivityWatch, GLPI, Kimai, Uptime Kuma, Ollama)
3. **Upper-Layer Client Bridge Agent** on staff **Windows, Linux, and macOS** PCs
4. **Production Security & Office DNS Hardening**

---

## 1. Deploy CSI WatchTower Server

### Option A — 1-Command Installer (Recommended)
```bash
git clone https://github.com/cyberspaceinfocom/csi-watchtower.git
cd csi-watchtower
chmod +x install-server.sh

# Server only (Docker):
./install-server.sh

# Server + Core Open-Source Stack (AdGuard, MeshCentral, NetAlertX, ActivityWatch, Uptime Kuma, Ollama):
./install-server.sh --with-stack

# Native Linux systemd (without Docker):
sudo ./install-server.sh --native
```

### Option B — Manual Docker Compose
```bash
cp .env.example .env
# Optional: set WATCHTOWER_PASSWORD=<strong-password> for Web UI login
docker compose up -d --build
```
> **Tip (Connecting to localhost services on the same host):** If your companion stack runs on the same Linux host (`127.0.0.1`), add `network_mode: host` to `csi-watchtower` in `docker-compose.yml` so it can reach `127.0.0.1:8093`, `:55000`, `:9200`, `:20212`, etc. directly AND read the host ARP table.

Open **http://\<server-ip\>:8092** in your browser.

---

## 2. Deploy Supported Open-Source Stack (Optional / Modular)

CSI WatchTower works standalone out of the box, and unlocks deeper capabilities for every open-source server you connect in **Tab 6 → Open-Source Server Connectors**:

```bash
# Deploy all core companion services in one command:
docker compose -f stack/docker-compose.stack.yml --profile core up -d

# Or deploy only what you need (mix & match profiles):
docker compose -f stack/docker-compose.stack.yml --profile adguard --profile meshcentral --profile netalertx up -d

# Add GLPI CMDB & Kimai Timesheets:
docker compose -f stack/docker-compose.stack.yml --profile cmdb --profile timesheets up -d

# Pull a local AI model into Ollama for 1-click AI Incident Explainer:
docker exec -it csi-ollama ollama pull qwen2.5:latest
```

### Wazuh SIEM (Official Multi-Container Stack)
```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.9.2
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```
Then open CSI WatchTower **Tab 6 → Wazuh SIEM** and enter your Manager API (`https://<host>:55000`) & Indexer (`https://<host>:9200`) credentials.

See [SUPPORTED_STACK.md](SUPPORTED_STACK.md) for the full port, API, and companion-agent configuration matrix for all 9 applications.

---

## 3. Deploy the Upper-Layer Client Bridge Agent on Staff PCs

Open **CSI WatchTower → Tab 6 (`Policies, Connectors & Rollout`)** to copy your pre-filled 1-line command with your server URL and enrollment key!

### Linux Staff PCs (Permanent `systemd` Service)
**1-Line Install (served straight from your WatchTower server):**
```bash
curl -fsSL "http://<watchtower-server>:8092/api/onboarding/script?os_type=linux&key=<AGENT_KEY>" | sudo bash
```
**Or from a cloned repo:**
```bash
sudo ./agent/install-linux.sh http://<watchtower-server>:8092 <AGENT_KEY>
```
- **Verify:** `sudo systemctl status csi-watchtower-agent`
- **Logs:** `journalctl -u csi-watchtower-agent -f`
- **Uninstall:** `sudo systemctl disable --now csi-watchtower-agent && sudo rm -rf /etc/systemd/system/csi-watchtower-agent.service /opt/csi-watchtower-agent`

### Windows Staff PCs (Permanent Scheduled Task — Run PowerShell as Administrator)
**1-Line Install:**
```powershell
irm "http://<watchtower-server>:8092/api/onboarding/script?os_type=windows&key=<AGENT_KEY>" | iex
```
**Or from a cloned repo:**
```powershell
.\agent\install-windows.ps1 -Server "http://<watchtower-server>:8092" -Key "<AGENT_KEY>"
```
- **Prerequisite:** Python 3.10+ installed with *"Add Python to PATH"* enabled.
- **Verify:** `Get-ScheduledTask -TaskName "CSI-WatchTower-Agent"`
- **Uninstall:** `Unregister-ScheduledTask -TaskName "CSI-WatchTower-Agent" -Confirm:$false; Remove-Item -Recurse -Force "C:\ProgramData\CSI-WatchTower-Agent"`

### macOS Staff PCs (Permanent `LaunchAgent`)
**1-Line Install:**
```bash
curl -fsSL "http://<watchtower-server>:8092/api/onboarding/script?os_type=macos&key=<AGENT_KEY>" | bash
```
**Or from a cloned repo:**
```bash
./agent/install-macos.sh http://<watchtower-server>:8092 <AGENT_KEY>
```

---

## 4. Recommended Companion Agents on Staff PCs

CSI WatchTower's **Upper-Layer Agent** automatically detects and integrates with these official native agents when present on a staff PC:

1. **ActivityWatch** ([activitywatch.net](https://activitywatch.net/)) — Install on Windows/Linux/macOS for rich active-window, browser tab, and AFK/idle tracking. `watchtower_bridge.py` automatically reads local `http://127.0.0.1:5600` buckets with cursor deduplication.
2. **MeshCentral Agent** — Download the 1-click Windows/Linux/macOS agent from your MeshCentral dashboard (`https://<mesh-domain>`). Paste the device's `Mesh Node ID` in WatchTower **Tab 3 → 360° Inspector** for 1-click **🖥️ Live Screen**.
3. **Wazuh Agent** — Install from your Wazuh Dashboard (`Endpoints → Deploy new agent`). WatchTower automatically monitors `wazuh-agent` status and raises a **HIGH Tamper Alert** if anyone stops it!
4. **GLPI Agent** *(optional)* — Automatically monitored by WatchTower's tamper watch.

---

## 5. Office DNS Control (AdGuard Home) & Production Hardening

1. **Enable AdGuard Home for the Whole Office:**
   - Complete the initial wizard at `http://<server-ip>:3003` (set Web UI port to `80` inside container = host `:8093`, DNS port `53`).
   - In your office router / OPNsense DHCP server, set **Primary DNS = `<your-server-ip>`**.
   - *(Anti-Bypass Tip)* Add a firewall NAT/port-forward rule redirecting all outbound LAN `UDP/TCP 53` to `<your-server-ip>:53` so staff cannot bypass filtering by setting `8.8.8.8`.
2. **Enable Web Console Authentication:**
   - Set `WATCHTOWER_USER=admin` and `WATCHTOWER_PASSWORD=<strong-password>` in `.env` and restart CSI WatchTower.
3. **Use HTTPS in Production:**
   - Put CSI WatchTower (`:8092`) behind **Nginx Proxy Manager**, **Caddy**, or **Traefik** with TLS certificates.
