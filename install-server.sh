#!/usr/bin/env bash
# CSI WatchTower — 1-Command Server Installer (Docker or Native Linux systemd)
# Usage:
#   ./install-server.sh                  # Docker deployment (default, recommended)
#   ./install-server.sh --with-stack     # Docker + Core Supported Open-Source Stack
#   ./install-server.sh --native         # Native Python + systemd service (no Docker)
set -euo pipefail

MODE="docker"
WITH_STACK=0
PORT="${WATCHTOWER_PORT:-8092}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for arg in "$@"; do
  case "$arg" in
    --native) MODE="native" ;;
    --with-stack) WITH_STACK=1 ;;
    --help|-h)
      echo "Usage: $0 [--native] [--with-stack]"
      echo "  (default)      Build & start CSI WatchTower via Docker Compose on port $PORT"
      echo "  --with-stack   Also deploy companion open-source stack (AdGuard, MeshCentral, NetAlertX, ActivityWatch, Uptime Kuma, Ollama)"
      echo "  --native       Install as native Python systemd service in /opt/csi-watchtower"
      exit 0
      ;;
  esac
done

gen_hex() {
  python3 -c "import secrets; print(secrets.token_hex($1))" 2>/dev/null || openssl rand -hex "$1"
}

echo "================================================================"
echo "  CSI WatchTower Server Installer (MIT Open-Source)"
echo "================================================================"

cd "$REPO_DIR"
if [ ! -f .env ]; then
  cp .env.example .env
  SECRET="$(gen_hex 24)"
  AGENT_KEY="wt_$(gen_hex 16)"
  sed -i "s|^WATCHTOWER_SECRET=.*|WATCHTOWER_SECRET=$SECRET|" .env
  sed -i "s|^WATCHTOWER_AGENT_KEY=.*|WATCHTOWER_AGENT_KEY=$AGENT_KEY|" .env
  chmod 600 .env
  echo "[+] Created .env with auto-generated WATCHTOWER_SECRET and WATCHTOWER_AGENT_KEY"
else
  echo "[*] Using existing .env"
fi

if [ "$MODE" = "docker" ]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: Docker is not installed. Install Docker or re-run with --native"
    exit 1
  fi
  mkdir -p data
  echo "[+] Building and starting CSI WatchTower container..."
  docker compose up -d --build

  if [ "$WITH_STACK" -eq 1 ]; then
    echo "[+] Starting Supported Open-Source Core Stack (AdGuard, MeshCentral, NetAlertX, ActivityWatch, Uptime Kuma, Ollama)..."
    docker compose -f stack/docker-compose.stack.yml --profile core up -d
  fi
else
  if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: --native mode requires sudo/root (sudo ./install-server.sh --native)"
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
  systemctl --no-pager status csi-watchtower | head -n 10
fi

LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
LAN_IP="${LAN_IP:-127.0.0.1}"
echo ""
echo "================================================================"
echo "  CSI WatchTower is LIVE!"
echo "  Web Console:  http://${LAN_IP}:${PORT}"
echo "  Next Steps:"
echo "    1. Open Tab 6 (Policies, Connectors & Rollout)"
echo "    2. Configure your open-source connectors (AdGuard, Wazuh, MeshCentral, etc.)"
echo "    3. Copy the 1-line Windows / Linux / macOS Client Agent install command!"
echo "================================================================"
