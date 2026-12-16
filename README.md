# 🛡️ CSI WatchTower

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Version](https://img.shields.io/badge/Release-v1.0.0-22c55e.svg)](#)

**100% Free & Open-Source (MIT) Unified Staff Activity Monitoring, Endpoint Hardware/App RMM, MeshCentral Remote Control, Office Network & Rogue Device Detection, AdGuard Home DNS Policy, USB/File DLP & Wazuh SIEM Command Center** — built by **Cyber Space Infocom**.

---

## Architecture — Upper-Layer Orchestrator Pattern

Instead of reinventing mature enterprise open-source engines from scratch, **CSI WatchTower** operates as a clean, MIT-licensed **Upper Layer** over your deployed open-source stack:

```
┌─────────────────────────────────────────────────────────────────────────┐
│             CSI WatchTower Server & 6-Tab Web Console (:8092)           │
│   Command Center │ Activity │ Endpoints/RMM │ Network/DNS │ DLP/SIEM    │
└──────────┬───────────────────────────────────────────────┬──────────────┘
           │ Clean REST / GraphQL APIs (Zero GPL bundled)  │ Authenticated HTTPS/JSON
           ▼                                               ▼
┌────────────────────────────────────────┐    ┌───────────────────────────┐
│     Open-Source Server Stack           │    │ Upper-Layer Client Bridge │
│  • Wazuh SIEM (Manager + Indexer)      │    │  watchtower_bridge.py     │
│  • MeshCentral (Live Remote Desktop)   │    │  (Windows / Linux / macOS)│
│  • AdGuard Home (DNS / Web Filtering)  │    │  • Reads ActivityWatch    │
│  • NetAlertX (+ Host ARP Fallback)     │    │  • Tamper-watches native  │
│  • ActivityWatch · GLPI · Kimai        │    │    agents (Wazuh/Mesh/…)  │
│  • Uptime Kuma · Ollama Local AI       │    │  • CPU/RAM/Disk/SMART     │
└────────────────────────────────────────┘    │  • Installed Apps diff    │
                                              │  • USB & Folder File DLP  │
                                              │  • Offline SQLite Buffer  │
                                              └───────────────────────────┘
```

---

## Features Across 6 Unified Tabs (Dark & Light Themes)

| Tab | Capabilities |
|---|---|
| **📊 1. Command Center** | Real-time KPI strip, 9-service Open-Source Stack Health grid, Unified Correlated Security & Activity Feed (DLP + Wazuh SIEM) with **1-click Local Ollama AI Explain**. |
| **👥 2. Staff Activity & Attendance** | Daily IN/OUT attendance, Active / Productive / Unproductive / Idle breakdown, 24-hour stacked timeline, Top Apps & Domains, CSV export, and optional Evidence Screenshots gallery. |
| **💻 3. Endpoints, Hardware & Remote** | Live CPU/RAM/Disk/Temp/SMART telemetry, Native Agent tamper-watch pills (`wazuh`, `meshagent`, `glpi`, `activitywatch`), Installed Software Inventory diff, **1-click MeshCentral Live Screen** deep links, and **360° Endpoint Inspector Modal**. |
| **🌐 4. Office Network & AdGuard DNS** | Live AdGuard Home stats, instant toggles (**DNS Filtering, SafeSearch, Safe Browsing, Adult/Parental**), 1-click Social Media & Streaming service blocking chips, live DNS Query Log, plus LAN device inventory with **Rogue / Trusted** classification. |
| **🛡️ 5. Wazuh SIEM & USB/File DLP** | Real-time USB removable storage alerts, watched-folder bulk deletion DLP, new-app install alerts, native-agent tamper alerts, plus live Wazuh Agents & Alerts with **AI Copilot** explanations. |
| **⚙️ 6. Policies, Connectors & Rollout** | 1-click Linux/macOS (`.sh`) & Windows PowerShell (`.ps1`) Agent Rollout scripts, Work-Hours & USB/Screenshot Policy Editor (with privacy keyword exclusions), App Productivity Rules, Secret-Masked Connector Settings, and Admin Audit Log. |

---

## Quick Start

### Option A — Native Python
```bash
git clone https://github.com/cyberspaceinfocom/csi-watchtower.git
cd csi-watchtower
cp .env.example .env
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --app-dir server --host 0.0.0.0 --port 8092
```
Open **http://127.0.0.1:8092**, configure your open-source stack connectors in **Tab 6**, and copy the enrollment script.

### Option B — Docker Compose
```bash
cp .env.example .env
docker compose up -d --build
```

### Deploy the Upper-Layer Client Bridge Agent on Staff PCs
```bash
export WATCHTOWER_SERVER="http://<watchtower-server>:8092"
export WATCHTOWER_AGENT_KEY="<key-from-tab-6>"
python3 -m pip install psutil httpx
python3 agent/watchtower_bridge.py
```
Pass `--once` for a single telemetry/inventory/activity check, or `--interval 30` to customize the heartbeat interval.

---

## Security & Privacy
See [SECURITY.md](SECURITY.md) for deployment hardening (`WATCHTOWER_PASSWORD`, HTTPS reverse proxy, privacy exclusion keywords, and secret hygiene).

## License
Released under the **MIT License** — see [LICENSE](LICENSE).  
All third-party open-source servers (Wazuh, MeshCentral, AdGuard Home, NetAlertX, ActivityWatch, GLPI, Kimai, Uptime Kuma, Ollama) remain separate services owned by their respective authors and are connected strictly over standard HTTP/REST/GraphQL APIs.
