#!/usr/bin/env bash
# CSI WatchTower — Standalone Linux Client Agent Installer (systemd)
# Usage: sudo ./agent/install-linux.sh http://<watchtower-server>:8092 <WATCHTOWER_AGENT_KEY>
set -euo pipefail

SERVER_URL="${1:-${WATCHTOWER_SERVER:-}}"
AGENT_KEY="${2:-${WATCHTOWER_AGENT_KEY:-}}"

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: Please run with sudo: sudo $0 <SERVER_URL> <AGENT_KEY>"
  exit 1
fi
if [ -z "$SERVER_URL" ] || [ -z "$AGENT_KEY" ]; then
  echo "Usage: sudo $0 http://<watchtower-server>:8092 <WATCHTOWER_AGENT_KEY>"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/csi-watchtower-agent"
HOST_USER="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"

mkdir -p "$INSTALL_DIR"
cp "$SCRIPT_DIR/watchtower_bridge.py" "$INSTALL_DIR/watchtower_bridge.py"
chmod 755 "$INSTALL_DIR/watchtower_bridge.py"

if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq python3-venv python3-pip smartmontools >/dev/null 2>&1 || true
fi

python3 -m venv --system-site-packages "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade psutil httpx

cat > "$INSTALL_DIR/agent.env" <<EOF
WATCHTOWER_SERVER=${SERVER_URL%/}
WATCHTOWER_AGENT_KEY=$AGENT_KEY
WATCHTOWER_HOST_USER=$HOST_USER
WATCHTOWER_STATE_DIR=$INSTALL_DIR/state
EOF
chmod 600 "$INSTALL_DIR/agent.env"

cat > /etc/systemd/system/csi-watchtower-agent.service <<EOF
[Unit]
Description=CSI WatchTower Upper-Layer Client Bridge Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$INSTALL_DIR/agent.env
ExecStart=$INSTALL_DIR/venv/bin/python $INSTALL_DIR/watchtower_bridge.py --interval 30
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now csi-watchtower-agent
echo "[+] CSI WatchTower Agent installed & active! Check logs: journalctl -u csi-watchtower-agent -f"
