# Supported Open-Source Stack & Integration Matrix

CSI WatchTower is **100% MIT licensed** and integrates with every open-source server strictly over standard **HTTP / REST / GraphQL APIs** (bundling zero GPL/AGPL code). All 9 integrations are modular — enable as few or as many as your organization uses.

| # | Application | License (Upstream) | What It Powers in CSI WatchTower | Default Port(s) | WatchTower Tab 6 Config Fields |
|---|---|---|---|---|---|
| 1 | **AdGuard Home** | GPLv3 | Live DNS query stats, instant toggles (Protection, SafeSearch, Safe Browsing, Adult/Parental), 1-click Social/Streaming service blocking, live DNS query log | `:8093` (API), `:53` (DNS) | `url`, `username`, `password` |
| 2 | **Wazuh SIEM** | GPLv2 | Live Wazuh Agents table, recent SIEM Alerts (configurable min level), Correlated Command Center Feed, AI Alert Explainer | `:55000` (Manager), `:9200` (Indexer), `:8443` (Dashboard) | `manager_url`, `api_user`, `api_password`, `indexer_url`, `indexer_user`, `indexer_password`, `dashboard_url` |
| 3 | **MeshCentral** | Apache-2.0 | Live Remote Desktop, Remote Terminal & File Transfer via 1-click `🖥️ Live Screen` deep links per endpoint | `:8086` (HTTP), `:443` (Public HTTPS) | `url`, `public_url` |
| 4 | **NetAlertX** | GPLv3 | Full office LAN device discovery, hardware MAC vendor lookup, Rogue vs. Trusted device controls *(auto-falls back to Host ARP if API token is unset)* | `:20211` (UI), `:20212` (GraphQL) | `url`, `ui_url`, `api_token` |
| 5 | **ActivityWatch** | MPL-2.0 | Staff daily IN/OUT attendance, Productive / Neutral / Unproductive / Idle classification, 24h timeline, Top Apps & Domains, CSV export | `:5600` (Server & Local Client) | `url` *(plus auto-bridged locally by `watchtower_bridge.py`)* |
| 6 | **GLPI** | GPLv2+ | IT Hardware Asset CMDB & Service Desk health status + quick-launch link + native `glpi-agent` tamper monitoring | `:8087` | `url`, `app_token`, `user_token` |
| 7 | **Kimai** | MIT | Project timesheet & billing system health + quick-launch link | `:8089` | `url`, `api_token` |
| 8 | **Uptime Kuma** | MIT | Server & website availability health check + quick-launch link | `:3001` | `url` |
| 9 | **Ollama** | MIT | 100% private on-premise **🤖 AI Security & IT Copilot** (`qwen2.5:latest`, `llama3.2:1b`, etc.) to explain Wazuh & DLP alerts in plain language | `:11434` | `url`, `model` |
| 10 | **Telegram / Webhooks** | — | Real-time push notifications for `HIGH` / `CRITICAL` USB, File DLP, and Native-Agent Tamper events | Outbound HTTPS | `enabled`, `telegram_bot_token`, `telegram_chat_id`, `webhook_url` |

---

## Extended SOC, Runtime & Vulnerability Modules (Via Wazuh SIEM & n8n)
These companion security modules feed alerts and audit summaries directly into **Wazuh SIEM** (surfaced automatically in **CSI WatchTower → DLP/SIEM**) and **n8n**:
- **Falco (`modern_ebpf`)**: Container runtime threat detection (shell-in-container, privilege escalation, sensitive file reads) → Wazuh Level 10/12 alerts (`falco_rules.xml`).
- **OpenCanary (LAN-Only Decoy)**: Isolated internal LAN honeypot (fake SSH, FTP, HTTP NAS login, RDP, SMB; zero WAN exposure) → Wazuh Level 12 intrusion alerts (`opencanary_rules.xml`).
- **Trivy CLI + Dockle + Docker Bench**: Weekly automated container image CVE, secret, misconfiguration, best-practice & host CIS benchmark audits (`0 MB idle` systemd timer → n8n webhook).
- **Greenbone OpenVAS (On-Demand)**: Scheduled network/CVE audits & client VAPT PDF reports (`0 MB idle` when stopped).
- **External Scan Suite (`testssl.sh`, OWASP ZAP, Amass)**: On-demand TLS, passive web baseline, and subdomain auditing (`0 MB idle`).
- **Prometheus (`>85%` Alert Rules) & Technitium DNS**: Resource threshold alerting (CPU/RAM/Disk/Swap/Container memory) and 27/27 Uptime Kuma availability monitoring.

---

## Native Client Agents Watched for Tampering
Every 30 seconds, `watchtower_bridge.py` checks these local services/processes and raises an automatic **HIGH `agent_tamper` DLP alert** if any previously running agent is stopped:
- `wazuh` (`wazuh-agentd` / `ossec-agentd` / `WazuhSvc`)
- `meshagent` (`meshagent` / `MeshAgent.exe`)
- `glpi` (`glpi-agent`)
- `activitywatch` (`http://127.0.0.1:5600/api/0/buckets/` or `aw-server`)
