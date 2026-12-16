#!/usr/bin/env bash
# CSI WatchTower — Standalone macOS Client Agent Installer (LaunchAgent)
# Usage: ./agent/install-macos.sh http://<watchtower-server>:8092 <WATCHTOWER_AGENT_KEY>
set -euo pipefail

SERVER_URL="${1:-${WATCHTOWER_SERVER:-}}"
AGENT_KEY="${2:-${WATCHTOWER_AGENT_KEY:-}}"
if [ -z "$SERVER_URL" ] || [ -z "$AGENT_KEY" ]; then
  echo "Usage: $0 http://<watchtower-server>:8092 <WATCHTOWER_AGENT_KEY>"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="$HOME/.csi-watchtower-agent"
PLIST="$HOME/Library/LaunchAgents/com.cyberspaceinfocom.watchtower.plist"

mkdir -p "$INSTALL_DIR" "$HOME/Library/LaunchAgents"
cp "$SCRIPT_DIR/watchtower_bridge.py" "$INSTALL_DIR/watchtower_bridge.py"
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade psutil httpx

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.cyberspaceinfocom.watchtower</string>
  <key>ProgramArguments</key><array>
    <string>$INSTALL_DIR/venv/bin/python</string>
    <string>$INSTALL_DIR/watchtower_bridge.py</string>
    <string>--interval</string><string>30</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>WATCHTOWER_SERVER</key><string>${SERVER_URL%/}</string>
    <key>WATCHTOWER_AGENT_KEY</key><string>$AGENT_KEY</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$INSTALL_DIR/agent.log</string>
  <key>StandardErrorPath</key><string>$INSTALL_DIR/agent.err.log</string>
</dict></plist>
EOF

launchctl unload "$PLIST" 2>/dev/null || true
launchctl load -w "$PLIST"
echo "[+] CSI WatchTower Agent installed & active via LaunchAgent!"
