"""
CSI WatchTower — Zero-Config 1-Click Client Installer Generator (MIT License)
Dynamically builds pre-configured OS installers with this server's URL and
Agent Enrollment Key already baked inside — zero typing required on staff PCs:
  1. Linux Ubuntu/Debian .deb package (double-click in Software Center / apt install)
  2. Windows .bat setup (double-click -> auto-UAC -> auto-Python -> Scheduled Task)
  3. macOS .command setup (double-click in Finder -> LaunchAgent)
"""

from __future__ import annotations

import base64
import gzip
import io
import tarfile
import time


def _ar_entry(name: str, data: bytes) -> bytes:
    """Build a valid BSD/GNU Debian `ar` archive member (60-byte header + data)."""
    mtime = int(time.time())
    hdr = (
        f"{name:<16}"
        f"{mtime:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{len(data):<10}"
        "`\n"
    ).encode("ascii")
    assert len(hdr) == 60
    pad = b"\n" if len(data) % 2 == 1 else b""
    return hdr + data + pad


def _make_tar_gz(files: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    now = int(time.time())
    seen_dirs: set[str] = set()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=now) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for path, content, mode in files:
                # Emit explicit parent directory entries so dpkg unpacks cleanly on fresh Linux PCs
                parts = path.split("/")
                for idx in range(1, len(parts)):
                    dpath = "/".join(parts[:idx])
                    if dpath in ("", ".") or dpath in seen_dirs:
                        continue
                    seen_dirs.add(dpath)
                    di = tarfile.TarInfo(name=dpath + "/")
                    di.type = tarfile.DIRTYPE
                    di.mode = 0o755
                    di.mtime = now
                    di.uid = 0
                    di.gid = 0
                    di.uname = "root"
                    di.gname = "root"
                    tf.addfile(di)
                ti = tarfile.TarInfo(name=path)
                ti.size = len(content)
                ti.mode = mode
                ti.mtime = now
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                tf.addfile(ti, io.BytesIO(content))
    return buf.getvalue()


def build_linux_deb(
    server_url: str,
    agent_key: str,
    agent_py_bytes: bytes,
    version: str = "2.0.0",
    include_aw: bool = False,
    bundle: dict | None = None,
) -> bytes:
    """Pure-Python builder for a valid Ubuntu/Debian .deb package pre-baked with Server URL, Key & optional Full Companion Bundle."""
    srv = server_url.rstrip("/")
    b = bundle or {}
    waz = b.get("wazuh") or {}
    mesh = b.get("meshcentral") or {}
    glpi = b.get("glpi") or {}

    agent_env = (
        f"WATCHTOWER_SERVER={srv}\n"
        f"WATCHTOWER_AGENT_KEY={agent_key}\n"
        "WATCHTOWER_STATE_DIR=/opt/csi-watchtower-agent/state\n"
    ).encode("utf-8")

    systemd_unit = """[Unit]
Description=CSI WatchTower Upper-Layer Client Bridge Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/opt/csi-watchtower-agent/agent.env
ExecStart=/opt/csi-watchtower-agent/venv/bin/python /opt/csi-watchtower-agent/watchtower_bridge.py --interval 30
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
""".encode("utf-8")

    companion_blocks = []
    if waz.get("enabled") and waz.get("manager_host"):
        whost = waz["manager_host"]
        wpass = waz.get("registration_password", "")
        wpass_cmd = (
            f"\n  printf '%s' '{wpass}' > /var/ossec/etc/authd.pass && chmod 640 /var/ossec/etc/authd.pass && chown root:wazuh /var/ossec/etc/authd.pass 2>/dev/null || true"
            if wpass else ""
        )
        companion_blocks.append(f"""
# Companion 1: Wazuh SIEM Agent (auto-enrolled to {whost})
if command -v apt-get >/dev/null 2>&1; then
  if ! [ -f /var/ossec/bin/wazuh-control ]; then
    echo '[CSI WatchTower] Installing & enrolling Wazuh SIEM Agent -> {whost} ...'
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import 2>/dev/null || true
    chmod 644 /usr/share/keyrings/wazuh.gpg 2>/dev/null || true
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
    apt-get update -qq >/dev/null 2>&1 || true
    WAZUH_MANAGER='{whost}' DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wazuh-agent >/dev/null 2>&1 || true
  fi
  if [ -d /var/ossec/etc ]; then{wpass_cmd}
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable wazuh-agent 2>/dev/null || true
    systemctl restart wazuh-agent 2>/dev/null || true
  fi
fi
""")

    if mesh.get("enabled") and mesh.get("public_url") and mesh.get("mesh_group_id"):
        murl = mesh["public_url"].rstrip("/")
        mgid = mesh["mesh_group_id"]
        companion_blocks.append(f"""
# Companion 2: MeshCentral Remote Control Agent (auto-joined to device group)
if ! [ -f /usr/local/mesh_services/meshagent/meshagent ]; then
  echo '[CSI WatchTower] Installing MeshCentral Agent -> {murl} ...'
  mkdir -p /tmp/csi-mesh && cd /tmp/csi-mesh
  curl -fsSLk '{murl}/meshagents?script=1' -o meshinstall.sh 2>/dev/null && \\
    chmod +x meshinstall.sh && \\
    ./meshinstall.sh '{murl}' '{mgid}' >/dev/null 2>&1 || true
  cd / && rm -rf /tmp/csi-mesh
fi
""")

    if glpi.get("enabled") and glpi.get("server_url"):
        gurl = glpi["server_url"].rstrip("/")
        companion_blocks.append(f"""
# Companion 3: GLPI Hardware Inventory Agent -> {gurl}
if ! command -v glpi-agent >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  echo "[CSI WatchTower] Installing GLPI Agent -> {gurl} ..."
  GLPI_DEB="$(curl -fsSL https://api.github.com/repos/glpi-project/glpi-agent/releases/latest 2>/dev/null | grep -oE 'https://[^\"]+glpi-agent_[^\"]+_all\\.deb' | head -n 1 || true)"
  if [ -n "$GLPI_DEB" ]; then
    curl -fsSL "$GLPI_DEB" -o /tmp/glpi-agent.deb && \\
      (dpkg -i /tmp/glpi-agent.deb || DEBIAN_FRONTEND=noninteractive apt-get install -y -f -qq) >/dev/null 2>&1 || true
    rm -f /tmp/glpi-agent.deb
    mkdir -p /etc/glpi-agent/conf.d
    echo "server = {gurl}/" > /etc/glpi-agent/conf.d/csi-watchtower.cfg
    systemctl enable --now glpi-agent 2>/dev/null || true
  fi
fi
""")

    if include_aw or (b.get("activitywatch") or {}).get("enabled"):
        companion_blocks.append("""
# Companion 4: ActivityWatch Staff Activity Tracker (.deb + XDG autostart)
if ! command -v aw-tauri >/dev/null 2>&1 && ! command -v aw-qt >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  echo "[CSI WatchTower] Installing ActivityWatch (.deb)..."
  AW_DEB="$(curl -fsSL https://api.github.com/repos/ActivityWatch/activitywatch/releases/latest 2>/dev/null | grep -oE 'https://[^\"]+linux-x86_64\\.deb' | head -n 1 || true)"
  if [ -n "$AW_DEB" ]; then
    curl -fsSL "$AW_DEB" -o /tmp/activitywatch.deb && (dpkg -i /tmp/activitywatch.deb || DEBIAN_FRONTEND=noninteractive apt-get install -y -f -qq) >/dev/null 2>&1 || true
    rm -f /tmp/activitywatch.deb
    [ -f /usr/share/applications/aw-tauri.desktop ] && cp /usr/share/applications/aw-tauri.desktop /etc/xdg/autostart/ 2>/dev/null || true
  fi
fi
""")

    companion_blocks.append(f"""
# Companion 5: Velociraptor DFIR/EDR Client (auto-enrolled via WatchTower server)
if ! systemctl is-active --quiet velociraptor_client 2>/dev/null && ! [ -x /usr/local/bin/velociraptor ]; then
  echo "[CSI WatchTower] Installing Velociraptor DFIR Client..."
  if curl -fsSLk '{srv}/api/agent/download/velociraptor_client.yaml?key={agent_key}' -o /tmp/velo_client.yaml 2>/dev/null && [ -s /tmp/velo_client.yaml ]; then
    curl -fsSL https://github.com/Velocidex/velociraptor/releases/download/v0.77/velociraptor-v0.77.6-linux-amd64 -o /usr/local/bin/velociraptor 2>/dev/null || true
    chmod +x /usr/local/bin/velociraptor 2>/dev/null || true
    if [ -x /usr/local/bin/velociraptor ]; then
      /usr/local/bin/velociraptor --config /tmp/velo_client.yaml service install >/dev/null 2>&1 || true
    fi
    rm -f /tmp/velo_client.yaml
  fi
fi
""")

    aw_block = "\n".join(companion_blocks)

    postinst = f"""#!/bin/sh
set -e
INSTALL_DIR="/opt/csi-watchtower-agent"
mkdir -p "$INSTALL_DIR/state"
chmod 600 "$INSTALL_DIR/agent.env"

# Auto-detect real non-root desktop user
DESKTOP_USER=""
if [ -n "${{SUDO_USER:-}}" ] && [ "$SUDO_USER" != "root" ]; then
  DESKTOP_USER="$SUDO_USER"
else
  DESKTOP_USER="$(who 2>/dev/null | awk '$1 != "root" {{print $1; exit}}' || true)"
fi
if [ -z "$DESKTOP_USER" ]; then
  for h in /home/*; do
    if [ -d "$h" ]; then
      DESKTOP_USER="$(basename "$h")"
      break
    fi
  done
fi
if [ -n "$DESKTOP_USER" ]; then
  grep -v '^WATCHTOWER_HOST_USER=' "$INSTALL_DIR/agent.env" > "$INSTALL_DIR/agent.env.tmp" || true
  echo "WATCHTOWER_HOST_USER=$DESKTOP_USER" >> "$INSTALL_DIR/agent.env.tmp"
  mv "$INSTALL_DIR/agent.env.tmp" "$INSTALL_DIR/agent.env"
  chmod 600 "$INSTALL_DIR/agent.env"
fi

if [ ! -x "$INSTALL_DIR/venv/bin/python" ]; then
  python3 -m venv --system-site-packages "$INSTALL_DIR/venv"
fi
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade psutil httpx || true
{aw_block}
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  systemctl enable --now csi-watchtower-agent.service || true
fi
echo "[CSI WatchTower] Installed & connected to {srv}!"
exit 0
""".encode("utf-8")

    prerm = b"""#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now csi-watchtower-agent.service 2>/dev/null || true
fi
exit 0
"""

    installed_kb = max(64, (len(agent_py_bytes) + 16384) // 1024)
    control_file = (
        "Package: csi-watchtower-agent\n"
        f"Version: {version}\n"
        "Section: admin\n"
        "Priority: optional\n"
        "Architecture: all\n"
        "Depends: python3, python3-venv, python3-pip\n"
        "Recommends: smartmontools\n"
        f"Installed-Size: {installed_kb}\n"
        "Maintainer: Cyber Space Infocom <support@cyberspaceinfocom.com>\n"
        "Description: CSI WatchTower Upper-Layer Client Bridge Agent\n"
        " Pre-configured 1-click endpoint agent for CSI WatchTower (MIT).\n"
        " Streams hardware/SMART telemetry, installed apps, USB/File DLP,\n"
        " native-agent tamper watch, and ActivityWatch staff activity.\n"
    ).encode("utf-8")

    data_tar = _make_tar_gz([
        ("./opt/csi-watchtower-agent/watchtower_bridge.py", agent_py_bytes, 0o755),
        ("./opt/csi-watchtower-agent/agent.env", agent_env, 0o600),
        ("./etc/systemd/system/csi-watchtower-agent.service", systemd_unit, 0o644),
    ])
    control_tar = _make_tar_gz([
        ("./control", control_file, 0o644),
        ("./postinst", postinst, 0o755),
        ("./prerm", prerm, 0o755),
    ])

    return (
        b"!<arch>\n"
        + _ar_entry("debian-binary", b"2.0\n")
        + _ar_entry("control.tar.gz", control_tar)
        + _ar_entry("data.tar.gz", data_tar)
    )


def build_windows_bat(
    server_url: str,
    agent_key: str,
    include_aw: bool = False,
    bundle: dict | None = None,
) -> str:
    """1-click double-clickable Windows .bat setup using bulletproof UTF-16LE EncodedCommand + Full Companion Bundle."""
    srv = server_url.rstrip("/")
    dl_url = f"{srv}/api/agent/download/watchtower_bridge.py?key={agent_key}"
    b = bundle or {}
    waz = b.get("wazuh") or {}
    mesh = b.get("meshcentral") or {}
    glpi = b.get("glpi") or {}

    extra_steps = []
    if waz.get("enabled") and waz.get("manager_host"):
        whost = waz["manager_host"]
        wpass = waz.get("registration_password", "")
        wpass_arg = f' WAZUH_REGISTRATION_PASSWORD=`"{wpass}`"' if wpass else ""
        extra_steps.append(f"""
Write-Host "[Companion] Installing & enrolling Wazuh SIEM Agent -> {whost} ..." -ForegroundColor Cyan
try {{
    if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {{
        $WazMsi = "$env:TEMP\\wazuh-agent.msi"
        Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi" -OutFile $WazMsi -UseBasicParsing
        Start-Process msiexec.exe -Wait -ArgumentList "/i `"$WazMsi`" /q WAZUH_MANAGER=`"{whost}`"{wpass_arg}"
        Start-Service WazuhSvc -ErrorAction SilentlyContinue
        Remove-Item $WazMsi -Force -ErrorAction SilentlyContinue
    }}
}} catch {{ Write-Host "  (Wazuh agent install skipped: $_)" -ForegroundColor Yellow }}
""")

    if mesh.get("enabled") and mesh.get("public_url") and mesh.get("mesh_group_id"):
        murl = mesh["public_url"].rstrip("/")
        mgid = mesh["mesh_group_id"]
        extra_steps.append(f"""
Write-Host "[Companion] Installing MeshCentral Agent -> {murl} ..." -ForegroundColor Cyan
try {{
    if (-not (Get-Service "Mesh Agent" -ErrorAction SilentlyContinue)) {{
        $MeshExe = "$env:TEMP\\meshagent64.exe"
        $MeshUrl = '{murl}/meshagents?id=4&meshid={mgid}&installflags=0'
        Invoke-WebRequest -Uri $MeshUrl -OutFile $MeshExe -UseBasicParsing
        Start-Process -FilePath $MeshExe -Wait -ArgumentList "-fullinstall"
        Remove-Item $MeshExe -Force -ErrorAction SilentlyContinue
    }}
}} catch {{ Write-Host "  (MeshAgent install skipped: $_)" -ForegroundColor Yellow }}
""")

    if glpi.get("enabled") and glpi.get("server_url"):
        gurl = glpi["server_url"].rstrip("/")
        extra_steps.append(f"""
Write-Host "[Companion] Installing GLPI Hardware Inventory Agent -> {gurl} ..." -ForegroundColor Cyan
try {{
    if (-not (Get-Service glpi-agent -ErrorAction SilentlyContinue)) {{
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/glpi-project/glpi-agent/releases/latest"
        $msiUrl = ($rel.assets | Where-Object {{ $_.name -match "x64\\.msi$" }} | Select-Object -First 1).browser_download_url
        if ($msiUrl) {{
            $GlpiMsi = "$env:TEMP\\glpi-agent.msi"
            Invoke-WebRequest -Uri $msiUrl -OutFile $GlpiMsi -UseBasicParsing
            Start-Process msiexec.exe -Wait -ArgumentList "/i `"$GlpiMsi`" /quiet RUNNOW=1 SERVER=`"{gurl}/`""
            Remove-Item $GlpiMsi -Force -ErrorAction SilentlyContinue
        }}
    }}
}} catch {{ Write-Host "  (GLPI agent install skipped: $_)" -ForegroundColor Yellow }}
""")

    if include_aw or (b.get("activitywatch") or {}).get("enabled"):
        extra_steps.append("""
Write-Host "[Companion] Installing ActivityWatch via winget..." -ForegroundColor Cyan
try {
    winget install --id ActivityWatch.ActivityWatch -e --silent --accept-package-agreements --accept-source-agreements | Out-Null
} catch {}
""")

    extra_steps.append(f"""
Write-Host "[Companion] Installing Velociraptor DFIR/EDR Client..." -ForegroundColor Cyan
try {{
    if (-not (Get-Service Velociraptor -ErrorAction SilentlyContinue)) {{
        $VeloDir = "C:\\Program Files\\Velociraptor"
        New-Item -ItemType Directory -Force -Path $VeloDir | Out-Null
        $VeloCfg = "$VeloDir\\client.config.yaml"
        Invoke-WebRequest -Uri "{srv}/api/agent/download/velociraptor_client.yaml?key={agent_key}" -OutFile $VeloCfg -UseBasicParsing
        if (Test-Path $VeloCfg) {{
            $VeloExe = "$VeloDir\\velociraptor.exe"
            Invoke-WebRequest -Uri "https://github.com/Velocidex/velociraptor/releases/download/v0.77/velociraptor-v0.77.6-windows-amd64.exe" -OutFile $VeloExe -UseBasicParsing
            & $VeloExe --config $VeloCfg service install | Out-Null
        }}
    }}
}} catch {{ Write-Host "  (Velociraptor install skipped: $_)" -ForegroundColor Yellow }}
""")

    aw_step = "\n".join(extra_steps)

    ps_script = f"""$ErrorActionPreference = "Stop"
$InstallDir = "C:\\ProgramData\\CSI-WatchTower-Agent"
$ServerUrl  = "{srv}"
$AgentKey   = "{agent_key}"
$DownloadUrl = "{dl_url}"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Note: Avoids modifying AV exclusions programmatically (prevents Avast/Defender Defense-Evasion false positives).

Write-Host "[1/5] Checking Python 3 (ignoring Windows 11 Store stub)..." -ForegroundColor Cyan
$Py = (Get-Command python -All -ErrorAction SilentlyContinue | Where-Object {{ $_.Source -and ($_.Source -notmatch "WindowsApps") }} | Select-Object -First 1 -ExpandProperty Source)
if (-not $Py) {{ $Py = (Get-Command py -All -ErrorAction SilentlyContinue | Where-Object {{ $_.Source -and ($_.Source -notmatch "WindowsApps") }} | Select-Object -First 1 -ExpandProperty Source) }}
if (-not $Py) {{
    $Py = (Get-ChildItem -Path "C:\\Program Files\\Python3*\\python.exe","$env:LOCALAPPDATA\\Programs\\Python\\Python3*\\python.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName)
}}
if (-not $Py) {{
    Write-Host "Installing Python 3.12 automatically via winget..." -ForegroundColor Yellow
    winget install --id Python.Python.3.12 -e --silent --accept-package-agreements --accept-source-agreements
    $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
    $Py = (Get-Command python -All -ErrorAction SilentlyContinue | Where-Object {{ $_.Source -and ($_.Source -notmatch "WindowsApps") }} | Select-Object -First 1 -ExpandProperty Source)
    if (-not $Py) {{
        $Py = (Get-ChildItem -Path "C:\\Program Files\\Python3*\\python.exe","$env:LOCALAPPDATA\\Programs\\Python\\Python3*\\python.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName)
    }}
}}
if (-not $Py) {{
    Write-Host "ERROR: Python 3 not found. Please install Python 3 from https://www.python.org/downloads/ (check 'Add Python to PATH') and double-click this file again." -ForegroundColor Red
    exit 1
}}

Write-Host "[2/5] Downloading watchtower_bridge.py from $ServerUrl ..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $DownloadUrl -OutFile "$InstallDir\\watchtower_bridge.py" -UseBasicParsing

Write-Host "[3/5] Installing agent dependencies (psutil, httpx)..." -ForegroundColor Cyan
& $Py -m pip install --quiet --upgrade psutil httpx
{aw_step}
Write-Host "[5/5] Registering auto-start Windows background service (via signed pythonw.exe)..." -ForegroundColor Cyan
$PyW = Join-Path (Split-Path $Py -Parent) "pythonw.exe"
if (-not (Test-Path $PyW)) {{ $PyW = $Py }}

$TaskName = "CSI-WatchTower-Agent"
$Action   = New-ScheduledTaskAction -Execute $PyW -Argument "`"$InstallDir\\watchtower_bridge.py`" --server `"$ServerUrl`" --key `"$AgentKey`" --interval 30" -WorkingDirectory $InstallDir""
$T1 = New-ScheduledTaskTrigger -AtStartup
$T2 = New-ScheduledTaskTrigger -AtLogOn
$Set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger @($T1,$T2) -Settings $Set -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host ""
Write-Host "SUCCESS! CSI WatchTower Agent is installed & running!" -ForegroundColor Green
Write-Host "Verify this PC live at: $ServerUrl (Tab 3: Endpoints)" -ForegroundColor Green
"""
    ps_crlf = ps_script.replace("\r\n", "\n").replace("\n", "\r\n")
    return (
        "@echo off\r\n"
        "title CSI WatchTower 1-Click Agent Setup\r\n"
        "color 0B\r\n"
        ":: Auto-elevate to Administrator (UAC)\r\n"
        "net session >nul 2>&1\r\n"
        "if %errorLevel% neq 0 (\r\n"
        "    echo Requesting Administrator permission...\r\n"
        '    powershell -NoProfile -Command "Start-Process -FilePath \'%~f0\' -Verb RunAs"\r\n'
        "    exit /b\r\n"
        ")\r\n"
        "echo ============================================================\r\n"
        "echo   CSI WatchTower - 1-Click Client Agent Installer\r\n"
        f"echo   Server: {srv}\r\n"
        "echo ============================================================\r\n"
        "echo.\r\n"
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "$lines = Get-Content -LiteralPath \'%~f0\'; $i = [Array]::IndexOf($lines, \':: ===POWERSHELL_START===\'); $tmp = Join-Path $env:TEMP \'csi-watchtower-setup.ps1\'; Set-Content -Path $tmp -Value ($lines[($i+1)..($lines.Length-1)] -join [Environment]::NewLine) -Encoding UTF8; & powershell -NoProfile -ExecutionPolicy Bypass -File $tmp; Remove-Item $tmp -Force -ErrorAction SilentlyContinue"\r\n'
        "echo.\r\n"
        "pause\r\n"
        "exit /b\r\n"
        ":: ===POWERSHELL_START===\r\n"
        + ps_crlf
        + "\r\n"
    )


def build_macos_command(server_url: str, agent_key: str, include_aw: bool = False) -> str:
    """1-click double-clickable macOS .command installer (Finder -> Terminal -> LaunchAgent)."""
    srv = server_url.rstrip("/")
    dl_url = f"{srv}/api/agent/download/watchtower_bridge.py?key={agent_key}"
    aw_block = (
        'if command -v brew >/dev/null 2>&1; then\n'
        '  echo "[CSI WatchTower] Installing ActivityWatch companion via Homebrew..."\n'
        '  brew install --cask activitywatch 2>/dev/null || true\n'
        'fi\n'
    ) if include_aw else ""

    return f"""#!/usr/bin/env bash
# CSI WatchTower — 1-Click macOS Client Agent Installer (Double-click in Finder)
set -euo pipefail

INSTALL_DIR="$HOME/.csi-watchtower-agent"
PLIST="$HOME/Library/LaunchAgents/com.cyberspaceinfocom.watchtower.plist"
SERVER_URL="{srv}"
AGENT_KEY="{agent_key}"
DOWNLOAD_URL="{dl_url}"

echo "============================================================"
echo "  CSI WatchTower — 1-Click macOS Client Agent Installer"
echo "  Server: $SERVER_URL"
echo "============================================================"

mkdir -p "$INSTALL_DIR" "$HOME/Library/LaunchAgents"
echo "[1/3] Downloading watchtower_bridge.py..."
curl -fsSL "$DOWNLOAD_URL" -o "$INSTALL_DIR/watchtower_bridge.py"
chmod +x "$INSTALL_DIR/watchtower_bridge.py"

echo "[2/3] Setting up Python environment..."
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade psutil httpx
{aw_block}
echo "[3/3] Registering background LaunchAgent..."
cat > "$PLIST" <<PLISTEOF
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
    <key>WATCHTOWER_SERVER</key><string>$SERVER_URL</string>
    <key>WATCHTOWER_AGENT_KEY</key><string>$AGENT_KEY</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$INSTALL_DIR/agent.log</string>
  <key>StandardErrorPath</key><string>$INSTALL_DIR/agent.err.log</string>
</dict></plist>
PLISTEOF

launchctl unload "$PLIST" 2>/dev/null || true
launchctl load -w "$PLIST"
echo ""
echo "SUCCESS! CSI WatchTower Agent is installed & running!"
echo "Verify live at: $SERVER_URL (Tab 3: Endpoints)"
read -r -p "Press Enter to close..."
"""
