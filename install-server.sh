#!/usr/bin/env bash
# CSI WatchTower v2.0.0 — 1-Command Linux Server & Full Stack Installer (MIT)
# Linux Server ONLY (Client PCs support Windows, Linux & macOS via 1 API Key!)
#
# Usage:
#   ./install-server.sh                # WatchTower Server (Docker) + Master API Key
#   ./install-server.sh --all          # WatchTower + ALL Open-Source Stack + Auto-Wire + Master API Key
#   ./install-server.sh --with-stack   # Alias for --all
#   sudo ./install-server.sh --native  # Native Linux systemd (without Docker)
set -euo pipefail

if [ "$(uname -s)" != "Linux" ]; then
  echo "ERROR: CSI WatchTower Server requires Linux (Ubuntu/Debian/RHEL). For Windows/macOS staff PCs, use the 1-Click Client Agent installer from Tab 6!"
  exit 1
fi

MODE="docker"
WITH_STACK=0
PORT="${WATCHTOWER_PORT:-8092}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for arg in "$@"; do
  case "$arg" in
    --native) MODE="native" ;;
    --all|--with-stack) WITH_STACK=1 ;;
    --help|-h)
      echo "Usage: $0 [--all | --with-stack | --native]"
      echo "  (default)          Install CSI WatchTower Server via Docker on port $PORT"
      echo "  --all/--with-stack Install WatchTower + Full Open-Source Stack + Auto-Configure Connectors + Print 1 Master API Key"
      echo "  --native           Install WatchTower as native Linux systemd service in /opt/csi-watchtower"
      exit 0
      ;;
  esac
done

gen_hex() {
  python3 -c "import secrets; print(secrets.token_hex($1))" 2>/dev/null || openssl rand -hex "$1"
}

echo "========================================================================="
echo "  CSI WatchTower v2.0.0 — Linux Server Installer (100% MIT Open-Source)"
echo "========================================================================="

cd "$REPO_DIR"
if [ ! -f .env ]; then
  cp .env.example .env
  SECRET="$(gen_hex 24)"
  AGENT_KEY="wt_$(gen_hex 16)"
  sed -i "s|^WATCHTOWER_SECRET=.*|WATCHTOWER_SECRET=$SECRET|" .env
  sed -i "s|^WATCHTOWER_AGENT_KEY=.*|WATCHTOWER_AGENT_KEY=$AGENT_KEY|" .env
  chmod 600 .env
  echo "[+] Generated .env with Master Agent API Key: $AGENT_KEY"
else
  echo "[*] Using existing .env"
fi

if [ "$MODE" = "docker" ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: Docker is not installed. Install Docker (https://get.docker.com) or run: sudo $0 --native"
    exit 1
  fi
  mkdir -p data
  if [ "$WITH_STACK" -eq 1 ]; then
    echo "[+] Deploying Supported Open-Source Stack (AdGuard, MeshCentral, NetAlertX, ActivityWatch, Uptime Kuma, Ollama, GLPI, Kimai)..."
    docker compose -f stack/docker-compose.stack.yml --profile core --profile cmdb --profile timesheets up -d
  fi
  echo "[+] Building & starting CSI WatchTower Server..."
  docker compose up -d --build
else
  if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: --native mode requires sudo: sudo $0 --native"
    exit 1
  fi
  INSTALL_DIR="/opt/csi-watchtower"
  mkdir -p "$INSTALL_DIR/data"
  cp -r server agent requirements.txt .env "$INSTALL_DIR/"
  python3 -m venv "$INSTALL_DIR/.venv"
  "$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade -r "$INSTALL_DIR/requirements.txt"

  cat > /etc/systemd/system/csi-watchtower.service <<EOF
[Unit]
Description=CSI WatchTower Server (Staff Activity, RMM, Network, DLP & SIEM)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
EnvironmentFile=$INSTALL_DIR/.env
Environment=WATCHTOWER_DATA_DIR=$INSTALL_DIR/data
ExecStart=$INSTALL_DIR/.venv/bin/uvicorn app:app --app-dir $INSTALL_DIR/server --host 0.0.0.0 --port $PORT
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now csi-watchtower
fi

# Auto-wire detected open-source containers & print Master API Key + 1-Line Client Commands
WATCHTOWER_PORT="$PORT" python3 "$REPO_DIR/stack/bootstrap_stack.py"

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  echo ""
  echo "[!] UFW firewall is active. Allow your office LAN subnet (e.g. 192.168.1.0/24):"
  echo "    sudo ufw allow from 192.168.1.0/24 to any port ${PORT} proto tcp"
  echo "    sudo ufw allow from 192.168.1.0/24 to any port 53 proto udp && sudo ufw allow from 192.168.1.0/24 to any port 8093 proto tcp"
fi
