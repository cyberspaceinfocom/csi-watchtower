# 🛡️ CSI WatchTower

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Release](https://img.shields.io/badge/Release-v2.0.0-22c55e.svg)](https://github.com/cyberspaceinfocom/csi-watchtower/releases)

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
│  • Falco Runtime + OpenCanary Decoy    │    │  (Windows / Linux / macOS)│
│  • Trivy / Dockle / OpenVAS VAPT       │    │  • Bridges ActivityWatch  │
│  • MeshCentral (Live Remote Desktop)   │    │  • Native-Agent Tamper    │
│  • AdGuard Home & Technitium DNS       │    │    Watch (Wazuh/Mesh/GLPI)│
│  • NetAlertX (+ Host ARP Fallback)     │    │  • CPU/RAM/Disk/SMART     │
│  • ActivityWatch · GLPI · Kimai        │    │  • Installed Apps Diff    │
│  • Uptime Kuma · Prometheus · Ollama   │    │  • USB & Folder File DLP  │
└────────────────────────────────────────┘    │  • Installed Apps Diff    │
                                              │  • USB & Folder File DLP  │
                                              │  • Offline SQLite Buffer  │
                                              └───────────────────────────┘
```

---

## 1-Command Linux Server Setup → Single Master API Key

> **Server OS:** Linux (Ubuntu / Debian / RHEL). **Client PCs:** Windows 10/11, Ubuntu/Debian Linux, and macOS.

### Automated Linux Installer (Installs Everything + Auto-Wires All Apps + Prints 1 API Key)
```bash
git clone https://github.com/cyberspaceinfocom/csi-watchtower.git
cd csi-watchtower
chmod +x install-server.sh

# Full Stack (WatchTower + AdGuard, MeshCentral, NetAlertX, ActivityWatch, GLPI, Kimai, Uptime Kuma, Ollama + Auto-Wire):
./install-server.sh --all

# WatchTower Server Only (Docker):
./install-server.sh

# Native Linux systemd (without Docker):
sudo ./install-server.sh --native
```
At completion, `stack/bootstrap_stack.py` automatically configures AdGuard Home, creates the MeshCentral Device Group, enables GLPI Native Inventory, wires NetAlertX/Wazuh connectors, and prints your **Single Master API Key (`wt_...`)** + copy-paste **1-Line Full-Bundle Client Rollout Commands** right in the terminal!

---

## 1-Key Full-Bundle Client Auto-Installer (Windows, Linux & macOS)

Open **CSI WatchTower → Tab 6 (`Policies & Rollout`)** from any office PC and download a **pre-configured 1-click Full-Bundle installer** (your Server URL, Master API Key & all active companion servers are already baked inside — zero typing required!):

- **⚡ Full Auto-Bundle (Default ON):** Automatically installs & connects **CSI WatchTower Bridge Agent + Wazuh SIEM Agent + MeshCentral Remote Agent + GLPI Inventory Agent + ActivityWatch** in one shot!
- **🐧 Ubuntu / Debian Linux:** Download **`csi-watchtower-agent_2.0.0_all.deb`** → double-click in Software Center (or `sudo apt install ./csi-watchtower-agent*.deb`)!
- **🪟 Windows 10 / 11:** Download **`CSI-WatchTower-Agent-Setup.bat`** → double-click (auto-UAC Admin, auto-Python via `winget`, installs all agents & permanent Scheduled Task)!
- **🍎 macOS:** Download **`CSI-WatchTower-Agent-Setup.command`** → double-click in Finder!

Prefer terminal 1-liners? Tab 6 also provides pre-filled commands:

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
