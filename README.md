# 🛡️ CSI WatchTower

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Release](https://img.shields.io/badge/Release-v1.2.0-22c55e.svg)](https://github.com/cyberspaceinfocom/csi-watchtower/releases)

**100% Free & Open-Source (MIT) Unified Staff Activity Monitoring, Endpoint Hardware/App RMM, MeshCentral Remote Control, AdGuard Home DNS Policy, Office LAN Rogue Detection, USB/File DLP & Wazuh SIEM Command Center** — built by **Cyber Space Infocom**.

---

## Architecture — Upper-Layer Orchestrator Pattern

Instead of reinventing enterprise open-source engines from scratch, **CSI WatchTower** runs as a lightweight, MIT-licensed **Upper Layer** over your open-source stack:

```
┌─────────────────────────────────────────────────────────────────────────┐
│             CSI WatchTower Server & 6-Tab Web Console (:8092)           │
│   Command Center │ Activity │ Endpoints/RMM │ Network/DNS │ DLP/SIEM    │
└──────────┬───────────────────────────────────────────────┬──────────────┘
           │ Clean REST / GraphQL APIs (Zero GPL bundled)  │ Authenticated JSON
           ▼                                               ▼
┌────────────────────────────────────────┐    ┌───────────────────────────┐
│     Supported Open-Source Stack        │    │ Upper-Layer Client Bridge │
│  • Wazuh SIEM (Manager + Indexer)      │    │  watchtower_bridge.py     │
│  • MeshCentral (Live Remote Desktop)   │    │  (Windows / Linux / macOS)│
│  • AdGuard Home (DNS / Web Filtering)  │    │  • Bridges ActivityWatch  │
│  • NetAlertX (+ Host ARP Fallback)     │    │  • Native-Agent Tamper    │
│  • ActivityWatch · GLPI · Kimai        │    │    Watch (Wazuh/Mesh/GLPI)│
│  • Uptime Kuma · Ollama Local AI       │    │  • CPU/RAM/Disk/SMART     │
└────────────────────────────────────────┘    │  • Installed Apps Diff    │
                                              │  • USB & Folder File DLP  │
                                              │  • Offline SQLite Buffer  │
                                              └───────────────────────────┘
```

---

## 1-Command Server Installation

### Option A — Automated Installer (Docker or Native `systemd`)
```bash
git clone https://github.com/cyberspaceinfocom/csi-watchtower.git
cd csi-watchtower
chmod +x install-server.sh

# Deploy CSI WatchTower Server (Docker):
./install-server.sh

# Deploy CSI WatchTower + Core Open-Source Stack (AdGuard, MeshCentral, NetAlertX, ActivityWatch, Uptime Kuma, Ollama):
./install-server.sh --with-stack

# Or deploy natively on Linux without Docker (systemd service):
sudo ./install-server.sh --native
```

### Option B — Docker Compose Directly
```bash
cp .env.example .env
docker compose up -d --build
```
Open **http://\<your-server-ip\>:8092**, configure your stack connectors in **Tab 6**, and copy the 1-line client installer!

---

## 1-Click Zero-Config Client Agent Installers (Windows, Linux & macOS)

Open **CSI WatchTower → Tab 6 (`Policies, Connectors & Rollout`)** from any office PC and download a **pre-configured 1-click installer** (your Server URL & Agent Key are already baked inside — zero typing required!):

- **🐧 Ubuntu / Debian Linux:** Download **`csi-watchtower-agent_1.2.0_all.deb`** → double-click in Software Center (or `sudo apt install ./csi-watchtower-agent*.deb`)!
- **🪟 Windows 10 / 11:** Download **`CSI-WatchTower-Agent-Setup.bat`** → double-click (auto-prompts UAC Admin, auto-installs Python via `winget` if missing, registers permanent Scheduled Task & starts immediately)!
- **🍎 macOS:** Download **`CSI-WatchTower-Agent-Setup.command`** → double-click in Finder (registers LaunchAgent & starts immediately)!
- **➕ Optional ActivityWatch Companion:** Check **"Also auto-install ActivityWatch"** in Tab 6 to bundle ActivityWatch into the 1-click installer automatically.

Prefer terminal 1-liners? Tab 6 also provides copy-paste commands:

- **Linux (`systemd` service):**
  ```bash
  curl -fsSL "http://<server>:8092/api/onboarding/script?os_type=linux&key=<AGENT_KEY>" | sudo bash
  ```
- **Windows (PowerShell as Admin — Scheduled Task):**
  ```powershell
  irm "http://<server>:8092/api/onboarding/script?os_type=windows&key=<AGENT_KEY>" | iex
  ```
- **macOS (`LaunchAgent`):**
  ```bash
  curl -fsSL "http://<server>:8092/api/onboarding/script?os_type=macos&key=<AGENT_KEY>" | bash
  ```

Standalone offline scripts are also included in `agent/install-linux.sh`, `agent/install-windows.ps1`, and `agent/install-macos.sh`.

---

## Supported Open-Source Applications (Modular — Enable What You Need)

| Application | Role | Default Port | Deploy Template |
|---|---|---|---|
| **AdGuard Home** | Office DNS filtering, SafeSearch, Social/Streaming block & live query log | `:8093` / `:53` | `stack/docker-compose.stack.yml` (`--profile adguard`) |
| **Wazuh SIEM** | Endpoint threat detection, FIM, security alerts & compliance | `:55000` / `:9200` | Official `wazuh-docker` ([Guide](docs/INSTALLATION.md)) |
| **MeshCentral** | 1-click Live Remote Desktop, Terminal & File Transfer | `:8086` / `:443` | `stack/docker-compose.stack.yml` (`--profile meshcentral`) |
| **NetAlertX** | LAN device inventory, hardware vendor lookup & Rogue alerts *(+ Host ARP fallback)* | `:20211` / `:20212` | `stack/docker-compose.stack.yml` (`--profile netalertx`) |
| **ActivityWatch** | Cross-platform active window, app & domain time tracking | `:5600` | `stack/docker-compose.stack.yml` (`--profile activitywatch`) |
| **GLPI** | IT hardware asset CMDB & helpdesk ticketing | `:8087` | `stack/docker-compose.stack.yml` (`--profile cmdb`) |
| **Kimai** | Timesheet & project billing management | `:8089` | `stack/docker-compose.stack.yml` (`--profile timesheets`) |
| **Uptime Kuma** | Website, server & service uptime monitoring | `:3001` | `stack/docker-compose.stack.yml` (`--profile uptime-kuma`) |
| **Ollama Local AI** | Private 1-click AI Incident & Alert Explainer (`qwen2.5`, `llama3.2`) | `:11434` | `stack/docker-compose.stack.yml` (`--profile ollama`) |

---

## Full Documentation
- 📖 **[Complete Installation & Rollout Guide](docs/INSTALLATION.md)** — Server setup, Companion Stack profiles, Windows/Linux/macOS Agent install/uninstall, AdGuard office DNS setup & HTTPS hardening.
- 🧩 **[Supported Stack & API Integration Matrix](docs/SUPPORTED_STACK.md)** — Ports, config fields, and native agent tamper-watch reference.
- 🔐 **[Security & Privacy Policy](SECURITY.md)** — Responsible workplace monitoring, privacy exclusion keywords, and secret hygiene.

## License
Released under the **MIT License** — Copyright (c) 2026 **Cyber Space Infocom**.  
All companion open-source tools remain separate services owned by their respective authors and are connected strictly over standard HTTP/REST/GraphQL APIs.
