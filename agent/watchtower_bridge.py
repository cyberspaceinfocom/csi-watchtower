#!/usr/bin/env python3
"""
CSI WatchTower — Upper-Layer Client Bridge Agent (Windows / Linux / macOS)
100% Free & Open-Source under the MIT License — Built by Cyber Space Infocom.

Architecture ("Upper-Layer Orchestrator Pattern"):
  Instead of re-implementing SIEM, Remote Desktop, or Activity tracking from scratch,
  this thin agent runs alongside your native open-source agents (ActivityWatch, Wazuh,
  MeshCentral Agent, GLPI Agent) and:
    1. Reads local ActivityWatch (:5600) buckets (with OS active-window fallback)
    2. Monitors native agent health (tamper detection if Wazuh/MeshAgent/GLPI is killed)
    3. Collects live Hardware/CPU/RAM/Disk/Temp/SMART & Installed Apps inventory
    4. Monitors USB removable storage insert/eject & Watched-Folder File DLP
    5. Captures optional policy-driven WebP screenshots (honoring privacy keywords)
    6. Buffers offline events in local SQLite when the office server is unreachable
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import io
import json
import os
import platform
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

try:
    import psutil  # type: ignore
except ImportError:
    psutil = None

AGENT_VERSION = "2.2.1"
DEFAULT_STATE_DIR = Path(os.getenv("WATCHTOWER_STATE_DIR", str(Path.home() / ".csi-watchtower-agent")))


def _detect_active_user() -> str:
    env_u = (os.getenv("WATCHTOWER_HOST_USER") or "").strip()
    if env_u and env_u.lower() != "root":
        return env_u
    if psutil:
        try:
            for u in psutil.users():
                nm = (u.name or "").strip()
                if nm and nm.lower() not in ("root", "system", "local service", "network service"):
                    return nm
        except Exception:
            pass
    cur = getpass.getuser()
    if cur and cur.lower() != "root":
        return cur
    if platform.system() == "Linux":
        try:
            for h in sorted(Path("/home").iterdir()):
                if h.is_dir() and not h.name.startswith("."):
                    return h.name
        except Exception:
            pass
    return cur or "user"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return dict(default)


def _save_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


# ---------- Offline SQLite Buffer ----------

class OfflineBuffer:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def enqueue(self, endpoint: str, payload: dict[str, Any]) -> None:
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                "INSERT INTO queue (endpoint, payload, created_at) VALUES (?, ?, ?)",
                (endpoint, json.dumps(payload), _utc_now()),
            )
            conn.execute("DELETE FROM queue WHERE id NOT IN (SELECT id FROM queue ORDER BY id DESC LIMIT 500)")

    def flush(self, client: httpx.Client, base_url: str, headers: dict[str, str]) -> int:
        sent = 0
        with sqlite3.connect(str(self.db_path)) as conn:
            rows = conn.execute("SELECT id, endpoint, payload FROM queue ORDER BY id ASC LIMIT 50").fetchall()
            for row_id, ep, body in rows:
                try:
                    r = client.post(f"{base_url}{ep}", headers=headers, content=body, timeout=10.0)
                    if r.status_code < 500:
                        conn.execute("DELETE FROM queue WHERE id = ?", (row_id,))
                        sent += 1
                    else:
                        break
                except Exception:
                    break
        return sent


# ---------- Identity & Hardware Telemetry ----------

def get_endpoint_id(state_dir: Path) -> str:
    st_file = state_dir / "agent_state.json"
    st = _load_json(st_file, {})
    if st.get("endpoint_id"):
        return str(st["endpoint_id"])
    raw_seed = f"{socket.gethostname()}:{uuid.getnode()}:{platform.system()}"
    for mid_path in (Path("/host/etc/machine-id"), Path("/etc/machine-id")):
        if mid_path.exists():
            try:
                raw_seed += ":" + mid_path.read_text(encoding="utf-8").strip()
                break
            except Exception:
                pass
    eid = "ep_" + hashlib.sha256(raw_seed.encode("utf-8")).hexdigest()[:12]
    st["endpoint_id"] = eid
    _save_json(st_file, st)
    return eid


def get_primary_ip_mac() -> tuple[str, str]:
    ip = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            ip = "127.0.0.1"
    mac_int = uuid.getnode()
    mac = ":".join(f"{(mac_int >> shift) & 0xFF:02x}" for shift in range(40, -1, -8))
    return ip, mac


def get_cpu_model() -> str:
    sys_name = platform.system()
    if sys_name == "Linux":
        try:
            for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()[:80]
        except Exception:
            pass
    return (platform.processor() or platform.machine() or "CPU")[:80]


def get_smart_health() -> str:
    if not shutil.which("smartctl"):
        return "UNKNOWN"
    try:
        r = subprocess.run(["smartctl", "--scan-open"], capture_output=True, text=True, timeout=4)
        devs = [ln.split()[0] for ln in r.stdout.splitlines() if ln.strip() and not ln.startswith("#")]
        if not devs:
            return "UNKNOWN"
        for dev in devs[:2]:
            h = subprocess.run(["smartctl", "-H", dev], capture_output=True, text=True, timeout=4)
            out = (h.stdout + h.stderr).upper()
            if "FAILED" in out:
                return "FAIL"
            if "PASSED" in out or "OK" in out:
                return "OK"
    except Exception:
        pass
    return "UNKNOWN"


def detect_native_agents(aw_url: str) -> dict[str, str]:
    """Inspect whether companion open-source agents are running on this PC."""
    proc_names: set[str] = set()
    if psutil:
        try:
            for p in psutil.process_iter(["name"]):
                nm = (p.info.get("name") or "").lower()
                if nm:
                    proc_names.add(nm)
        except Exception:
            pass
    elif platform.system() == "Linux":
        try:
            r = subprocess.run(["ps", "-eo", "comm="], capture_output=True, text=True, timeout=3)
            for ln in r.stdout.splitlines():
                proc_names.add(ln.strip().lower())
        except Exception:
            pass

    def _check(running_hints: tuple[str, ...], install_paths: tuple[str, ...]) -> str:
        for h in running_hints:
            if any(h in pn for pn in proc_names):
                return "running"
        for p in install_paths:
            if Path(p).exists():
                return "stopped"
        return "missing"

    aw_status = "missing"
    try:
        r = httpx.get(f"{aw_url.rstrip('/')}/api/0/buckets/", timeout=1.5)
        if r.status_code == 200:
            aw_status = "running"
    except Exception:
        if any("aw-server" in pn or "aw-qt" in pn or "aw-tauri" in pn for pn in proc_names):
            aw_status = "running"

    return {
        "wazuh": _check(("wazuh-agent", "ossec-agent", "wazuhsvc"), ("/var/ossec/bin/wazuh-control", r"C:\Program Files (x86)\ossec-agent")),
        "meshagent": _check(("meshagent",), ("/usr/local/mesh_services/meshagent/meshagent", r"C:\Program Files\Mesh Agent\MeshAgent.exe")),
        "glpi": _check(("glpi-agent",), ("/usr/bin/glpi-agent", r"C:\Program Files\GLPI-Agent\glpi-agent.bat")),
        "activitywatch": aw_status,
        "velociraptor": _check(("velociraptor",), ("/usr/local/bin/velociraptor", "/opt/velociraptor/velociraptor", r"C:\Program Files\Velociraptor\Velociraptor.exe")),
    }


def collect_telemetry(endpoint_id: str, aw_url: str, prev_net: dict[str, float]) -> tuple[dict[str, Any], dict[str, float]]:
    ip, mac = get_primary_ip_mac()
    cpu_pct = 0.0
    ram_gb = 0.0
    ram_pct = 0.0
    disk_total_gb = 0.0
    disk_free_gb = 0.0
    disk_pct = 0.0
    net_rx_kbps = 0.0
    net_tx_kbps = 0.0
    temp_c = None
    uptime_sec = 0
    top_procs: list[dict[str, Any]] = []
    now_t = time.time()
    new_net = dict(prev_net)

    if psutil:
        cpu_pct = float(psutil.cpu_percent(interval=0.25))
        vm = psutil.virtual_memory()
        ram_gb = round(vm.total / (1024 ** 3), 2)
        ram_pct = float(vm.percent)
        du = psutil.disk_usage("/" if platform.system() != "Windows" else "C:\\")
        disk_total_gb = round(du.total / (1024 ** 3), 2)
        disk_free_gb = round(du.free / (1024 ** 3), 2)
        disk_pct = float(du.percent)
        uptime_sec = int(max(0, now_t - psutil.boot_time()))

        nio = psutil.net_io_counters()
        if prev_net.get("ts"):
            dt = max(1.0, now_t - prev_net["ts"])
            net_rx_kbps = round(max(0.0, (nio.bytes_recv - prev_net["rx"]) / dt / 1024.0), 1)
            net_tx_kbps = round(max(0.0, (nio.bytes_sent - prev_net["tx"]) / dt / 1024.0), 1)
        new_net = {"ts": now_t, "rx": float(nio.bytes_recv), "tx": float(nio.bytes_sent)}

        if hasattr(psutil, "sensors_temperatures"):
            try:
                temps = psutil.sensors_temperatures() or {}
                for arr in temps.values():
                    if arr and arr[0].current:
                        temp_c = round(float(arr[0].current), 1)
                        break
            except Exception:
                pass

        try:
            procs = []
            for p in psutil.process_iter(["name", "cpu_percent", "memory_percent"]):
                info = p.info
                procs.append({
                    "name": (info.get("name") or "")[:40],
                    "cpu_pct": round(float(info.get("cpu_percent") or 0.0), 1),
                    "mem_pct": round(float(info.get("memory_percent") or 0.0), 1),
                })
            procs.sort(key=lambda x: (x["cpu_pct"], x["mem_pct"]), reverse=True)
            top_procs = procs[:10]
        except Exception:
            pass
    else:
        # Pure stdlib Linux fallback
        try:
            st_fs = os.statvfs("/")
            disk_total_gb = round((st_fs.f_blocks * st_fs.f_frsize) / (1024 ** 3), 2)
            disk_free_gb = round((st_fs.f_bavail * st_fs.f_frsize) / (1024 ** 3), 2)
            disk_pct = round(((disk_total_gb - disk_free_gb) / max(0.01, disk_total_gb)) * 100, 1)
        except Exception:
            pass
        if Path("/proc/meminfo").exists():
            try:
                mi = {}
                for ln in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        mi[k.strip()] = int(v.strip().split()[0])
                tot_kb = mi.get("MemTotal", 0)
                avail_kb = mi.get("MemAvailable", mi.get("MemFree", 0))
                if tot_kb > 0:
                    ram_gb = round(tot_kb / (1024 ** 2), 2)
                    ram_pct = round(((tot_kb - avail_kb) / tot_kb) * 100, 1)
            except Exception:
                pass
        if Path("/proc/uptime").exists():
            try:
                uptime_sec = int(float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0]))
            except Exception:
                pass
        try:
            cpu_pct = round(min(100.0, (os.getloadavg()[0] / max(1, os.cpu_count() or 1)) * 100), 1)
        except Exception:
            pass

    payload = {
        "endpoint_id": endpoint_id,
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "os_version": platform.release()[:60],
        "ip": ip,
        "mac": mac,
        "cpu_model": get_cpu_model(),
        "cpu_cores": os.cpu_count() or 1,
        "ram_gb": ram_gb,
        "disk_total_gb": disk_total_gb,
        "disk_free_gb": disk_free_gb,
        "cpu_pct": round(cpu_pct, 1),
        "ram_pct": round(ram_pct, 1),
        "disk_pct": round(disk_pct, 1),
        "net_rx_kbps": net_rx_kbps,
        "net_tx_kbps": net_tx_kbps,
        "temp_c": temp_c,
        "smart_health": get_smart_health(),
        "current_user": _detect_active_user(),
        "uptime_sec": uptime_sec,
        "agent_version": AGENT_VERSION,
        "native_agents": detect_native_agents(aw_url),
        "hardware": {"arch": platform.machine(), "python": platform.python_version()},
        "top_processes": top_procs,
    }
    return payload, new_net


# ---------- Installed Applications Inventory ----------

def collect_installed_apps() -> list[dict[str, str]]:
    sys_name = platform.system()
    apps: list[dict[str, str]] = []
    seen: set[str] = set()

    if sys_name == "Linux":
        if shutil.which("dpkg-query"):
            try:
                cmd = ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n"]
                if Path("/host/var/lib/dpkg/status").exists():
                    cmd.insert(1, "--admindir=/host/var/lib/dpkg")
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                for ln in r.stdout.splitlines():
                    parts = ln.split("\t")
                    if len(parts) >= 2 and parts[0] not in seen:
                        seen.add(parts[0])
                        apps.append({"app_name": parts[0][:120], "version": parts[1][:60], "publisher": (parts[2] if len(parts) > 2 else "")[:80]})
            except Exception:
                pass
        elif shutil.which("rpm"):
            try:
                r = subprocess.run(
                    ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\t%{VENDOR}\n"],
                    capture_output=True, text=True, timeout=15,
                )
                for ln in r.stdout.splitlines():
                    parts = ln.split("\t")
                    if len(parts) >= 2 and parts[0] not in seen:
                        seen.add(parts[0])
                        apps.append({"app_name": parts[0][:120], "version": parts[1][:60], "publisher": (parts[2] if len(parts) > 2 else "")[:80]})
            except Exception:
                pass
    elif sys_name == "Windows":
        try:
            import winreg  # type: ignore
            roots = [
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            ]
            for root, sub in roots:
                try:
                    with winreg.OpenKey(root, sub) as k:
                        for i in range(winreg.QueryInfoKey(k)[0]):
                            try:
                                sk_name = winreg.EnumKey(k, i)
                                with winreg.OpenKey(k, sk_name) as sk:
                                    name, _ = winreg.QueryValueEx(sk, "DisplayName")
                                    name = str(name).strip()
                                    if name and name not in seen:
                                        seen.add(name)
                                        try:
                                            ver, _ = winreg.QueryValueEx(sk, "DisplayVersion")
                                        except Exception:
                                            ver = ""
                                        try:
                                            pub, _ = winreg.QueryValueEx(sk, "Publisher")
                                        except Exception:
                                            pub = ""
                                        apps.append({"app_name": name[:120], "version": str(ver)[:60], "publisher": str(pub)[:80]})
                            except Exception:
                                continue
                except Exception:
                    continue
        except Exception:
            pass
    elif sys_name == "Darwin":
        apps_dir = Path("/Applications")
        if apps_dir.exists():
            for p in sorted(apps_dir.glob("*.app")):
                apps.append({"app_name": p.stem[:120], "version": "", "publisher": "macOS"})

    return apps[:3000]


# ---------- ActivityWatch Bridge + OS Fallback ----------

_TITLE_DOMAIN_HINTS: tuple[tuple[str, str], ...] = (
    ("youtube", "youtube.com"),
    ("github", "github.com"),
    ("gitlab", "gitlab.com"),
    ("gmail", "mail.google.com"),
    ("google docs", "docs.google.com"),
    ("google sheets", "sheets.google.com"),
    ("google drive", "drive.google.com"),
    ("google meet", "meet.google.com"),
    ("google calendar", "calendar.google.com"),
    ("chatgpt", "chatgpt.com"),
    ("claude", "claude.ai"),
    ("gemini", "gemini.google.com"),
    ("whatsapp", "web.whatsapp.com"),
    ("instagram", "instagram.com"),
    ("facebook", "facebook.com"),
    ("linkedin", "linkedin.com"),
    ("stack overflow", "stackoverflow.com"),
    ("reddit", "reddit.com"),
    ("netflix", "netflix.com"),
    ("twitch", "twitch.tv"),
    ("discord", "discord.com"),
    ("slack", "slack.com"),
    ("microsoft teams", "teams.microsoft.com"),
    ("trello", "trello.com"),
    ("notion", "notion.so"),
    ("figma", "figma.com"),
    ("canva", "canva.com"),
    ("erpnext", "erpnext.local"),
    ("amazon", "amazon.in"),
    ("flipkart", "flipkart.com"),
    ("wikipedia", "wikipedia.org"),
    ("google search", "google.com"),
)


def _extract_domain(url_or_title: str) -> str:
    if not url_or_title:
        return ""
    if "://" in url_or_title:
        try:
            host = (urllib.parse.urlparse(url_or_title).hostname or "").lower()
            if host:
                return host.removeprefix("www.")
        except Exception:
            pass
    low = url_or_title.lower()
    m = re.search(r"([a-z0-9-]+\.(?:com|org|net|in|io|ai|dev|co|gov|edu|tv|so|app|cloud))", low)
    if m:
        return m.group(1).removeprefix("www.")
    # Infer domain from common browser tab titles (works even without aw-watcher-web extension)
    is_browser_title = any(
        b in low for b in ("chrome", "firefox", "brave", "edge", "chromium", "opera", "vivaldi", "safari")
    )
    if is_browser_title or " - " in low or " | " in low:
        for kw, dom in _TITLE_DOMAIN_HINTS:
            if kw in low:
                return dom
    return ""


def collect_activity_from_aw(aw_url: str, cursors: dict[str, str], username: str) -> tuple[list[dict[str, Any]], dict[str, str]]:
    events_out: list[dict[str, Any]] = []
    new_cursors = dict(cursors)
    try:
        r = httpx.get(f"{aw_url.rstrip('/')}/api/0/buckets/", timeout=3.0)
        if r.status_code != 200:
            return events_out, new_cursors
        buckets = r.json()
        if not isinstance(buckets, dict):
            return events_out, new_cursors

        for bid in buckets.keys():
            if not (bid.startswith("aw-watcher-window") or bid.startswith("aw-watcher-web") or bid.startswith("aw-watcher-afk")):
                continue
            params: dict[str, Any] = {"limit": 100}
            if new_cursors.get(bid):
                params["start"] = new_cursors[bid]
            er = httpx.get(f"{aw_url.rstrip('/')}/api/0/buckets/{urllib.parse.quote(bid, safe='')}/events", params=params, timeout=4.0)
            if er.status_code != 200:
                continue
            evs = er.json()
            if not isinstance(evs, list) or not evs:
                continue
            latest_ts = new_cursors.get(bid, "")
            for ev in reversed(evs):
                ts = str(ev.get("timestamp") or "")
                dur = int(round(float(ev.get("duration") or 0)))
                if dur < 1:
                    continue
                if ts and ts == new_cursors.get(bid):
                    continue
                if ts > latest_ts:
                    latest_ts = ts
                data = ev.get("data") or {}
                if bid.startswith("aw-watcher-afk"):
                    if data.get("status") == "afk":
                        events_out.append({
                            "username": username,
                            "app_name": "idle",
                            "window_title": "AFK / Idle",
                            "domain": "",
                            "started_at": ts,
                            "duration_sec": min(dur, 86400),
                            "source": "activitywatch_afk",
                        })
                elif bid.startswith("aw-watcher-web"):
                    url_s = str(data.get("url") or "")
                    title = str(data.get("title") or "")
                    events_out.append({
                        "username": username,
                        "app_name": "browser",
                        "window_title": title[:220],
                        "domain": _extract_domain(url_s or title),
                        "started_at": ts,
                        "duration_sec": min(dur, 86400),
                        "source": "activitywatch_web",
                    })
                else:
                    app = str(data.get("app") or "unknown")
                    title = str(data.get("title") or "")
                    events_out.append({
                        "username": username,
                        "app_name": app[:100],
                        "window_title": title[:220],
                        "domain": _extract_domain(title),
                        "started_at": ts,
                        "duration_sec": min(dur, 86400),
                        "source": "activitywatch",
                    })
            if latest_ts:
                new_cursors[bid] = latest_ts
    except Exception:
        pass
    return events_out, new_cursors


def _is_linux_idle_or_locked(env: dict[str, str]) -> bool:
    """Detect AFK (>5 min idle) or locked desktop session so we log 'idle' instead of 'desktop-session'."""
    if shutil.which("xprintidle"):
        try:
            ms = int(subprocess.check_output(["xprintidle"], text=True, stderr=subprocess.DEVNULL, env=env, timeout=2).strip())
            if ms >= 300_000:
                return True
        except Exception:
            pass
    if shutil.which("loginctl"):
        try:
            out = subprocess.check_output(["loginctl", "list-sessions", "--no-legend"], text=True, stderr=subprocess.DEVNULL, timeout=2)
            for line in out.splitlines():
                sid = line.split()[0] if line.split() else ""
                if not sid:
                    continue
                locked = subprocess.check_output(
                    ["loginctl", "show-session", sid, "-p", "LockedHint", "--value"],
                    text=True, stderr=subprocess.DEVNULL, timeout=2,
                ).strip().lower()
                if locked == "yes":
                    return True
        except Exception:
            pass
    return False


def probe_active_window_fallback(desktop_user: str = "") -> tuple[str, str]:
    sys_name = platform.system()
    if sys_name == "Linux":
        env = _linux_x11_env(desktop_user)
        if _is_linux_idle_or_locked(env):
            return "idle", "AFK / Screen Locked"
        if shutil.which("xdotool"):
            try:
                wid = subprocess.check_output(["xdotool", "getactivewindow"], text=True, stderr=subprocess.DEVNULL, env=env, timeout=2).strip()
                title = subprocess.check_output(["xdotool", "getwindowname", wid], text=True, stderr=subprocess.DEVNULL, env=env, timeout=2).strip()
                pid = subprocess.check_output(["xdotool", "getwindowpid", wid], text=True, stderr=subprocess.DEVNULL, env=env, timeout=2).strip()
                app = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip() if pid.isdigit() else "desktop"
                return app, title
            except Exception:
                pass
    elif sys_name == "Darwin":
        try:
            app = subprocess.check_output(
                ["osascript", "-e", 'tell application "System Events" to get name of first application process whose frontmost is true'],
                text=True, timeout=2,
            ).strip()
            return app or "macOS", ""
        except Exception:
            pass
    return "", ""


# ---------- USB & Watched Folder DLP Monitors ----------

def scan_removable_usb() -> dict[str, str]:
    found: dict[str, str] = {}
    sys_name = platform.system()
    if sys_name == "Linux":
        sys_block = Path("/sys/block")
        if sys_block.exists():
            for dev in sys_block.iterdir():
                rem = dev / "removable"
                try:
                    if rem.exists() and rem.read_text(encoding="utf-8").strip() == "1":
                        model_p = dev / "device" / "model"
                        model = model_p.read_text(encoding="utf-8").strip() if model_p.exists() else "USB Storage"
                        found[dev.name] = model
                except Exception:
                    continue
    elif sys_name == "Darwin":
        vols = Path("/Volumes")
        if vols.exists():
            for v in vols.iterdir():
                if v.is_dir() and v.name != "Macintosh HD" and not v.is_symlink():
                    found[v.name] = "External Volume"
    elif sys_name == "Windows":
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=2' | Select-Object DeviceID,VolumeName | ConvertTo-Json"],
                capture_output=True, text=True, timeout=5,
            )
            if r.stdout.strip():
                parsed = json.loads(r.stdout)
                items = parsed if isinstance(parsed, list) else [parsed]
                for it in items:
                    did = str(it.get("DeviceID") or "")
                    if did:
                        found[did] = str(it.get("VolumeName") or "USB Drive")
        except Exception:
            pass
    return found


def snapshot_watched_folders(folders: list[str]) -> dict[str, dict[str, float]]:
    snap: dict[str, dict[str, float]] = {}
    for folder in folders[:10]:
        p = Path(folder)
        if not p.exists() or not p.is_dir():
            continue
        files: dict[str, float] = {}
        try:
            for idx, f in enumerate(p.rglob("*")):
                if idx > 500:
                    break
                if f.is_file():
                    files[str(f)] = f.stat().st_mtime
        except Exception:
            pass
        snap[folder] = files
    return snap


# ---------- Optional Policy-Driven WebP Screenshot ----------

def _linux_x11_env(desktop_user: str) -> dict[str, str]:
    env = dict(os.environ)
    if not env.get("DISPLAY"):
        env["DISPLAY"] = ":0"
    if not env.get("XAUTHORITY"):
        candidates = [Path("/host/xauthority")]
        if desktop_user and desktop_user != "root":
            candidates.append(Path(f"/home/{desktop_user}/.Xauthority"))
            # Also check Mint/Ubuntu LightDM / GDM / XDG_RUNTIME_DIR authority files
            try:
                import pwd
                uid = pwd.getpwnam(desktop_user).pw_uid
                candidates.append(Path(f"/run/user/{uid}/gdm/Xauthority"))
                candidates.append(Path(f"/run/user/{uid}/.Xauthority"))
            except Exception:
                pass
        for c in candidates:
            if c.exists():
                env["XAUTHORITY"] = str(c)
                break
    return env


def try_capture_screenshot(privacy_keywords: str, active_title: str, desktop_user: str = "") -> bytes | None:
    kws = [k.strip().lower() for k in (privacy_keywords or "").split(",") if k.strip()]
    tl = (active_title or "").lower()
    if any(k in tl for k in kws):
        return None

    import tempfile
    sys_name = platform.system()
    raw_bytes: bytes | None = None

    if sys_name == "Linux":
        env = _linux_x11_env(desktop_user)
        with tempfile.TemporaryDirectory() as td:
            tmp_jpg = Path(td) / "shot.jpg"
            tmp_png = Path(td) / "shot.png"
            # 1. Try native Linux X11 tools (fast, reliable under systemd)
            cmds = []
            if shutil.which("scrot"):
                cmds.append((["scrot", "-z", "-q", "65", str(tmp_jpg)], tmp_jpg))
            if shutil.which("import"):
                cmds.append((["import", "-window", "root", "-quality", "65", str(tmp_jpg)], tmp_jpg))
            if shutil.which("gnome-screenshot"):
                cmds.append((["gnome-screenshot", "-f", str(tmp_png)], tmp_png))
            if shutil.which("xfce4-screenshooter"):
                cmds.append((["xfce4-screenshooter", "-f", "-s", str(tmp_png)], tmp_png))
            if shutil.which("ffmpeg"):
                cmds.append((["ffmpeg", "-y", "-f", "x11grab", "-i", env.get("DISPLAY", ":0"), "-vframes", "1", "-q:v", "6", str(tmp_jpg)], tmp_jpg))
            for cmd, out_p in cmds:
                try:
                    subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
                    if out_p.exists() and out_p.stat().st_size > 1000:
                        raw_bytes = out_p.read_bytes()
                        break
                except Exception:
                    continue
        if not raw_bytes:
            try:
                from PIL import ImageGrab  # type: ignore
                img = ImageGrab.grab(xdisplay=env.get("DISPLAY", ":0"))
                img.thumbnail((1280, 720))
                buf = io.BytesIO()
                img.save(buf, format="WEBP", quality=60)
                return buf.getvalue()
            except Exception:
                return None
    elif sys_name == "Darwin":
        with tempfile.TemporaryDirectory() as td:
            tmp_jpg = Path(td) / "shot.jpg"
            try:
                subprocess.run(["screencapture", "-x", "-t", "jpg", str(tmp_jpg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
                if tmp_jpg.exists() and tmp_jpg.stat().st_size > 1000:
                    raw_bytes = tmp_jpg.read_bytes()
            except Exception:
                pass
    elif sys_name == "Windows":
        try:
            from PIL import ImageGrab  # type: ignore
            img = ImageGrab.grab()
            img.thumbnail((1280, 720))
            buf = io.BytesIO()
            img.save(buf, format="WEBP", quality=60)
            return buf.getvalue()
        except Exception:
            with tempfile.TemporaryDirectory() as td:
                tmp_jpg = Path(td) / "shot.jpg"
                ps = (
                    "Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
                    "$b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds;"
                    "$bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height;"
                    "$g=[System.Drawing.Graphics]::FromImage($bmp);"
                    "$g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size);"
                    f"$bmp.Save('{tmp_jpg}',[System.Drawing.Imaging.ImageFormat]::Jpeg);"
                )
                try:
                    subprocess.run(["powershell", "-NoProfile", "-Command", ps], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
                    if tmp_jpg.exists() and tmp_jpg.stat().st_size > 1000:
                        raw_bytes = tmp_jpg.read_bytes()
                except Exception:
                    pass

    if not raw_bytes:
        return None
    # Compress & resize to lightweight 1280x720 WebP if Pillow is installed
    try:
        from PIL import Image  # type: ignore
        img = Image.open(io.BytesIO(raw_bytes))
        img.thumbnail((1280, 720))
        buf = io.BytesIO()
        img.save(buf, format="WEBP", quality=60)
        return buf.getvalue()
    except Exception:
        return raw_bytes if len(raw_bytes) <= 1_900_000 else None


# ---------- Main Agent Loop ----------

def post_or_buffer(client: httpx.Client, buf: OfflineBuffer, server: str, headers: dict[str, str], path: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    try:
        r = client.post(f"{server}{path}", headers=headers, json=payload, timeout=10.0)
        if r.status_code == 200:
            return r.json()
        print(f"[WatchTower Agent] {path} -> HTTP {r.status_code}: {r.text[:160]}", file=sys.stderr)
    except Exception as exc:
        print(f"[WatchTower Agent] Offline/Error posting {path}: {exc} (buffered locally)", file=sys.stderr)
        if path in ("/api/agent/activity", "/api/agent/dlp"):
            buf.enqueue(path, payload)
    return None


def sync_webshield_policy(ws_cfg: Any, state_dir: Path) -> None:
    """Apply centralized CSI WebShield browser policies (Firefox + Chromium) when revision changes."""
    if not isinstance(ws_cfg, dict):
        return
    rev = str(ws_cfg.get("revision") or "").strip()
    if not rev:
        return
    rev_file = state_dir / "webshield_rev.txt"
    try:
        if rev_file.exists() and rev_file.read_text(encoding="utf-8").strip() == rev:
            return
    except Exception:
        pass

    ff_pol = ws_cfg.get("firefox_policy")
    ch_pol = ws_cfg.get("chromium_policy")
    applied = False

    if sys.platform.startswith("linux"):
        try:
            if isinstance(ff_pol, dict):
                ff_txt = json.dumps(ff_pol, indent=2) + "\n"
                for target in (
                    Path("/etc/firefox/policies/policies.json"),
                    Path("/usr/lib/firefox/distribution/policies.json"),
                ):
                    try:
                        if target.parent.name == "distribution" and not target.parent.exists():
                            continue
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_text(ff_txt, encoding="utf-8")
                        applied = True
                    except PermissionError:
                        pass
            if isinstance(ch_pol, dict):
                ch_txt = json.dumps(ch_pol, indent=2) + "\n"
                for d in (
                    Path("/etc/opt/chrome/policies/managed"),
                    Path("/etc/chromium/policies/managed"),
                    Path("/etc/brave/policies/managed"),
                    Path("/etc/opt/edge/policies/managed"),
                ):
                    try:
                        d.mkdir(parents=True, exist_ok=True)
                        (d / "csi_webshield.json").write_text(ch_txt, encoding="utf-8")
                        applied = True
                    except PermissionError:
                        pass
        except Exception as exc:
            print(f"[WatchTower Agent] WebShield Linux sync error: {exc}")

    elif sys.platform.startswith("win"):
        try:
            if isinstance(ff_pol, dict):
                ff_txt = json.dumps(ff_pol, indent=2) + "\n"
                for base in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
                    ff_root = Path(base) / "Mozilla Firefox"
                    if ff_root.exists():
                        dist = ff_root / "distribution"
                        dist.mkdir(parents=True, exist_ok=True)
                        (dist / "policies.json").write_text(ff_txt, encoding="utf-8")
                        applied = True
            if isinstance(ch_pol, dict):
                import winreg  # type: ignore
                for subkey in (
                    r"SOFTWARE\Policies\Google\Chrome",
                    r"SOFTWARE\Policies\Microsoft\Edge",
                    r"SOFTWARE\Policies\BraveSoftware\Brave",
                ):
                    try:
                        with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, subkey) as k:
                            if "DnsOverHttpsMode" in ch_pol:
                                winreg.SetValueEx(k, "DnsOverHttpsMode", 0, winreg.REG_SZ, str(ch_pol["DnsOverHttpsMode"]))
                            if "ForceGoogleSafeSearch" in ch_pol:
                                winreg.SetValueEx(k, "ForceGoogleSafeSearch", 0, winreg.REG_DWORD, 1 if ch_pol["ForceGoogleSafeSearch"] else 0)
                            if "ForceYouTubeRestrict" in ch_pol:
                                winreg.SetValueEx(k, "ForceYouTubeRestrict", 0, winreg.REG_DWORD, int(ch_pol["ForceYouTubeRestrict"]))
                        for list_name in ("URLBlocklist", "URLAllowlist"):
                            list_sub = f"{subkey}\\{list_name}"
                            try:
                                winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, list_sub)
                            except OSError:
                                pass
                            items = ch_pol.get(list_name) or []
                            if items:
                                with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, list_sub) as lk:
                                    for idx, val in enumerate(items, 1):
                                        winreg.SetValueEx(lk, str(idx), 0, winreg.REG_SZ, str(val))
                        applied = True
                    except PermissionError:
                        pass
        except Exception as exc:
            print(f"[WatchTower Agent] WebShield Windows sync error: {exc}")

    elif sys.platform == "darwin":
        try:
            if isinstance(ff_pol, dict):
                ff_res = Path("/Applications/Firefox.app/Contents/Resources")
                if ff_res.exists():
                    dist = ff_res / "distribution"
                    try:
                        dist.mkdir(parents=True, exist_ok=True)
                        (dist / "policies.json").write_text(json.dumps(ff_pol, indent=2) + "\n", encoding="utf-8")
                        applied = True
                    except PermissionError:
                        pass
            if isinstance(ch_pol, dict):
                import plistlib
                mp_dir = Path("/Library/Managed Preferences")
                try:
                    mp_dir.mkdir(parents=True, exist_ok=True)
                    for fname in ("com.google.Chrome.plist", "com.brave.Browser.plist", "com.microsoft.Edge.plist"):
                        p = mp_dir / fname
                        with p.open("wb") as f:
                            plistlib.dump(ch_pol, f)
                    applied = True
                except PermissionError:
                    pass
        except Exception as exc:
            print(f"[WatchTower Agent] WebShield macOS sync error: {exc}")

    if applied:
        try:
            rev_file.write_text(rev, encoding="utf-8")
            print(f"[WatchTower Agent] Applied CSI WebShield policy (rev {rev})")
        except Exception:
            pass


def main() -> None:
    ap = argparse.ArgumentParser(description="CSI WatchTower Upper-Layer Client Bridge Agent")
    ap.add_argument("--server", default=os.getenv("WATCHTOWER_SERVER", "http://127.0.0.1:8092"), help="CSI WatchTower Server URL")
    ap.add_argument("--key", default=os.getenv("WATCHTOWER_AGENT_KEY", ""), help="X-WatchTower-Agent-Key enrollment key")
    ap.add_argument("--aw-url", default=os.getenv("ACTIVITYWATCH_LOCAL_URL", "http://127.0.0.1:5600"), help="Local ActivityWatch URL")
    ap.add_argument("--interval", type=int, default=30, help="Heartbeat & collection interval in seconds")
    ap.add_argument("--once", action="store_true", help="Run a single telemetry + apps + activity + USB pass and exit")
    args = ap.parse_args()

    server = args.server.rstrip("/")
    if not args.key:
        print("ERROR: Set WATCHTOWER_AGENT_KEY or pass --key <agent_key>", file=sys.stderr)
        sys.exit(1)

    state_dir = DEFAULT_STATE_DIR
    state_dir.mkdir(parents=True, exist_ok=True)
    endpoint_id = get_endpoint_id(state_dir)
    cursor_file = state_dir / "aw_cursors.json"
    buf = OfflineBuffer(state_dir / "offline_queue.db")
    headers = {"X-WatchTower-Agent-Key": args.key.strip(), "Content-Type": "application/json"}

    prev_net: dict[str, float] = {}
    prev_usb = scan_removable_usb()
    prev_folders: dict[str, dict[str, float]] = {}
    last_apps_ts = 0.0
    last_ss_ts = 0.0
    last_self_update_ts = time.time() - 21540.0  # first check ~60s after boot
    last_comp_update_ts = time.time() - 85500.0  # wait 15 min after boot before companion check
    policy: dict[str, Any] = {}

    def _try_self_update(c: httpx.Client) -> None:
        try:
            script_path = Path(__file__).resolve()
            if not script_path.is_file() or not os.access(script_path, os.W_OK):
                return
            r = c.get(f"{server}/api/agent/version", headers=headers, timeout=10.0)
            if r.status_code != 200:
                return
            remote_sha = (r.json() or {}).get("sha256", "")
            local_sha = hashlib.sha256(script_path.read_bytes()).hexdigest()
            if not remote_sha or remote_sha == local_sha:
                return
            dl = c.get(f"{server}/api/agent/download/watchtower_bridge.py", headers=headers, timeout=20.0)
            if dl.status_code != 200 or len(dl.content) < 5000:
                return
            if hashlib.sha256(dl.content).hexdigest() != remote_sha:
                return
            tmp_path = script_path.with_suffix(".py.new")
            tmp_path.write_bytes(dl.content)
            chk = subprocess.run([sys.executable, "-m", "py_compile", str(tmp_path)], capture_output=True, timeout=15)
            if chk.returncode != 0:
                tmp_path.unlink(missing_ok=True)
                return
            os.replace(tmp_path, script_path)
            print(f"[WatchTower Agent] Auto-updated to {(r.json() or {}).get('version', 'latest')}; restarting...")
            os.execv(sys.executable, [sys.executable] + sys.argv)
        except Exception:
            pass

    def _try_companion_updates() -> None:
        try:
            sys_os = platform.system().lower()
            if sys_os == "linux" and os.geteuid() == 0 and shutil.which("apt-get"):
                subprocess.Popen(
                    ["nice", "-n", "19", "ionice", "-c", "3", "bash", "-c", "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y -qq wazuh-agent glpi-agent >/dev/null 2>&1 || true"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            elif sys_os == "windows" and shutil.which("winget"):
                subprocess.Popen(
                    ["winget", "upgrade", "--id", "ActivityWatch.ActivityWatch", "-e", "--silent", "--accept-package-agreements", "--accept-source-agreements"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        except Exception:
            pass

    print(f"[CSI WatchTower Agent v{AGENT_VERSION}] endpoint={endpoint_id} host={socket.gethostname()} -> {server}")

    with httpx.Client(verify=False) as client:
        while True:
            # 1. Flush any buffered offline events
            flushed = buf.flush(client, server, headers)
            if flushed:
                print(f"[WatchTower Agent] Flushed {flushed} buffered event(s)")

            # 2. Heartbeat + Hardware Telemetry + Native Agent Tamper Watch
            tel, prev_net = collect_telemetry(endpoint_id, args.aw_url, prev_net)
            hb_res = post_or_buffer(client, buf, server, headers, "/api/agent/heartbeat", tel)
            if hb_res and isinstance(hb_res.get("policy"), dict):
                policy = hb_res["policy"]
                sync_webshield_policy(policy.get("webshield"), state_dir)

            # 3. Installed Software Inventory (on startup & every 6 hours)
            now_t = time.time()
            if not args.once and (now_t - last_self_update_ts >= 21600):
                last_self_update_ts = now_t
                _try_self_update(client)
            if not args.once and (now_t - last_comp_update_ts >= 86400):
                last_comp_update_ts = now_t
                _try_companion_updates()
            if now_t - last_apps_ts >= 21600:
                apps = collect_installed_apps()
                if apps:
                    post_or_buffer(
                        client, buf, server, headers, "/api/agent/apps",
                        {"endpoint_id": endpoint_id, "hostname": tel["hostname"], "username": tel["current_user"], "apps": apps},
                    )
                    last_apps_ts = now_t

            # 4. ActivityWatch Upper-Layer Bridge (+ OS active-window fallback)
            cursors = _load_json(cursor_file, {})
            aw_events, new_cursors = collect_activity_from_aw(args.aw_url, cursors, tel["current_user"])
            active_app, active_title = "", ""
            if aw_events:
                _save_json(cursor_file, new_cursors)
                active_app = aw_events[-1]["app_name"]
                active_title = aw_events[-1]["window_title"]
                post_or_buffer(
                    client, buf, server, headers, "/api/agent/activity",
                    {"endpoint_id": endpoint_id, "hostname": tel["hostname"], "events": aw_events},
                )
            else:
                fb_app, fb_title = probe_active_window_fallback(tel["current_user"])
                if not fb_app and tel["current_user"] and tel["current_user"] != "root":
                    fb_app, fb_title = "desktop-session", f"Active workstation ({tel['os']})"
                if fb_app:
                    active_app, active_title = fb_app, fb_title
                    post_or_buffer(
                        client, buf, server, headers, "/api/agent/activity",
                        {
                            "endpoint_id": endpoint_id,
                            "hostname": tel["hostname"],
                            "events": [{
                                "username": tel["current_user"],
                                "app_name": fb_app,
                                "window_title": fb_title,
                                "domain": _extract_domain(fb_title),
                                "started_at": _utc_now(),
                                "duration_sec": max(1, args.interval),
                                "source": "os_window" if fb_app != "desktop-session" else "session_heartbeat",
                            }],
                        },
                    )

            # 5. USB Removable Storage Monitor
            cur_usb = scan_removable_usb()
            for dev, model in cur_usb.items():
                if dev not in prev_usb:
                    sev = "high" if policy.get("usb_policy") in ("block", "readonly") else "medium"
                    post_or_buffer(
                        client, buf, server, headers, "/api/agent/dlp",
                        {
                            "endpoint_id": endpoint_id,
                            "hostname": tel["hostname"],
                            "username": tel["current_user"],
                            "event_type": "usb_inserted",
                            "severity": sev,
                            "summary": f"Removable USB storage inserted: {dev} ({model}) [policy: {policy.get('usb_policy', 'audit')}]",
                            "details": {"device": dev, "model": model, "policy": policy.get("usb_policy", "audit")},
                        },
                    )
            prev_usb = cur_usb

            # 6. Watched Confidential Folders File DLP
            watched = policy.get("watched_folders") or []
            if watched:
                cur_folders = snapshot_watched_folders(watched)
                for folder, files in cur_folders.items():
                    old_files = prev_folders.get(folder)
                    if old_files is not None:
                        deleted = set(old_files.keys()) - set(files.keys())
                        if len(deleted) >= 5:
                            post_or_buffer(
                                client, buf, server, headers, "/api/agent/dlp",
                                {
                                    "endpoint_id": endpoint_id,
                                    "hostname": tel["hostname"],
                                    "username": tel["current_user"],
                                    "event_type": "file_bulk_delete",
                                    "severity": "high",
                                    "summary": f"Bulk file deletion detected in {folder} ({len(deleted)} files removed)",
                                    "details": {"folder": folder, "deleted_count": len(deleted), "sample": list(deleted)[:5]},
                                },
                            )
                prev_folders = cur_folders

            # 7. Optional Policy-Driven WebP Screenshot
            if policy.get("screenshots_enabled"):
                ss_int = max(60, int(policy.get("screenshot_interval_min") or 10) * 60)
                if now_t - last_ss_ts >= ss_int:
                    raw_img = try_capture_screenshot(policy.get("privacy_keywords", ""), active_title, tel["current_user"])
                    if raw_img:
                        post_or_buffer(
                            client, buf, server, headers, "/api/agent/screenshot",
                            {
                                "endpoint_id": endpoint_id,
                                "hostname": tel["hostname"],
                                "username": tel["current_user"],
                                "active_app": active_app,
                                "window_title": active_title,
                                "image_b64": base64.b64encode(raw_img).decode("ascii"),
                            },
                        )
                        last_ss_ts = now_t

            if args.once:
                print("[WatchTower Agent] Single pass complete.")
                break
            time.sleep(max(5, args.interval))


if __name__ == "__main__":
    main()
