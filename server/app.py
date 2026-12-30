"""
CSI WatchTower — Unified Staff Activity, Hardware/App RMM, Office Network,
USB/File DLP, MeshCentral Remote Control & Wazuh SIEM Command Center.
100% Free & Open-Source under the MIT License — Built by Cyber Space Infocom.
"""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import socket
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from connectors import (
    _is_office_lan_ip,
    activitywatch_status,
    adguard_add_blocklist_url,
    adguard_summary,
    adguard_toggle_policy,
    falco_status,
    glpi_status,
    kimai_status,
    meshcentral_status,
    netalertx_devices,
    ollama_explain,
    opencanary_status,
    openvas_status,
    prometheus_status,
    secscan_status,
    simple_ping_connector,
    wazuh_summary,
)
from installer_builder import (
    build_linux_deb,
    build_macos_command,
    build_windows_bat,
)
from webshield import (
    CATEGORY_PACKS as WEBSHIELD_PACKS,
    PRESET_PROFILES as WEBSHIELD_PRESETS,
    RECOMMENDED_ADGUARD_LISTS as WEBSHIELD_ADGUARD_LISTS,
    build_agent_payload as build_webshield_agent_payload,
    build_chromium_policy,
    build_firefox_policy,
    build_linux_sync_script as build_webshield_linux_script,
    build_macos_sync_script as build_webshield_macos_script,
    build_windows_sync_script as build_webshield_windows_script,
    normalize_webshield_config,
    parse_remote_list_text,
)

APP_TITLE = "CSI WatchTower"
APP_VERSION = "2.2.0"

BASE_DIR = Path(__file__).resolve().parent
TEMPLATE_PATH = BASE_DIR / "templates" / "index.html"
AGENT_SCRIPT_PATH = BASE_DIR.parent / "agent" / "watchtower_bridge.py"
DATA_DIR = Path(os.getenv("WATCHTOWER_DATA_DIR", str(BASE_DIR.parent / "data")))
DB_PATH = DATA_DIR / "watchtower.db"
SCREENSHOT_DIR = Path(os.getenv("WATCHTOWER_SCREENSHOT_DIR", str(DATA_DIR / "screenshots")))

AUTH_USER = os.getenv("WATCHTOWER_USER", "admin").strip() or "admin"
AUTH_PASSWORD = os.getenv("WATCHTOWER_PASSWORD", "").strip()
SESSION_COOKIE = "csi_watchtower_session"
SESSION_SECRET = os.getenv("WATCHTOWER_SECRET", "") or secrets.token_hex(32)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _today_str() -> str:
    return datetime.now().strftime("%Y-%m-%d")


@contextmanager
def _db() -> Iterator[sqlite3.Connection]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _get_setting(key: str, default: str = "") -> str:
    with _db() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default


def _set_setting(key: str, value: str) -> None:
    with _db() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


def _get_agent_key() -> str:
    env_key = os.getenv("WATCHTOWER_AGENT_KEY", "").strip()
    if env_key:
        return env_key
    stored = _get_setting("agent_enrollment_key", "")
    if not stored:
        stored = "wt_" + secrets.token_hex(16)
        _set_setting("agent_enrollment_key", stored)
    return stored


def _log_audit(actor: str, action: str, target: str = "", details: str = "") -> None:
    try:
        with _db() as conn:
            conn.execute(
                "INSERT INTO audit_log (ts, actor, action, target, details) VALUES (?, ?, ?, ?, ?)",
                (_utc_now(), actor, action, target, details[:400]),
            )
    except Exception:
        pass


DEFAULT_APP_RULES = [
    ("code", "app", "productive"),
    ("pycharm", "app", "productive"),
    ("intellij", "app", "productive"),
    ("terminal", "app", "productive"),
    ("powershell", "app", "productive"),
    ("excel", "app", "productive"),
    ("calc", "app", "productive"),
    ("libreoffice", "app", "productive"),
    ("word", "app", "productive"),
    ("autocad", "app", "productive"),
    ("tally", "app", "productive"),
    ("figma", "app", "productive"),
    ("slack", "app", "productive"),
    ("teams", "app", "productive"),
    ("outlook", "app", "productive"),
    ("thunderbird", "app", "productive"),
    ("erpnext", "title", "productive"),
    ("github", "domain", "productive"),
    ("gitlab", "domain", "productive"),
    ("docs.google", "domain", "productive"),
    ("youtube", "domain", "unproductive"),
    ("instagram", "domain", "unproductive"),
    ("facebook", "domain", "unproductive"),
    ("netflix", "domain", "unproductive"),
    ("tiktok", "domain", "unproductive"),
    ("reddit", "domain", "unproductive"),
    ("twitch", "domain", "unproductive"),
    ("steam", "app", "unproductive"),
    ("youtube", "title", "unproductive"),
    ("instagram", "title", "unproductive"),
    ("netflix", "title", "unproductive"),
]

DEFAULT_CONNECTORS: dict[str, dict[str, Any]] = {
    "wazuh": {
        "manager_url": os.getenv("WAZUH_MANAGER_URL", ""),
        "indexer_url": os.getenv("WAZUH_INDEXER_URL", ""),
        "dashboard_url": os.getenv("WAZUH_DASHBOARD_URL", ""),
        "api_user": os.getenv("WAZUH_API_USER", "wazuh-wui"),
        "api_password": os.getenv("WAZUH_API_PASSWORD", ""),
        "indexer_user": os.getenv("WAZUH_INDEXER_USER", "admin"),
        "indexer_password": os.getenv("WAZUH_INDEXER_PASSWORD", ""),
        "registration_password": os.getenv("WAZUH_REGISTRATION_PASSWORD", ""),
        "min_level": 3,
    },
    "meshcentral": {
        "url": os.getenv("MESHCENTRAL_URL", ""),
        "public_url": os.getenv("MESHCENTRAL_PUBLIC_URL", ""),
        "mesh_group_id": os.getenv("MESHCENTRAL_GROUP_ID", ""),
    },
    "netalertx": {
        "url": os.getenv("NETALERTX_API_URL", ""),
        "ui_url": os.getenv("NETALERTX_UI_URL", ""),
        "api_token": os.getenv("NETALERTX_API_TOKEN", ""),
    },
    "adguard": {
        "url": os.getenv("ADGUARD_URL", ""),
        "username": os.getenv("ADGUARD_USER", "admin"),
        "password": os.getenv("ADGUARD_PASSWORD", ""),
    },
    "activitywatch": {
        "url": os.getenv("ACTIVITYWATCH_URL", ""),
    },
    "glpi": {
        "url": os.getenv("GLPI_URL", ""),
        "app_token": os.getenv("GLPI_APP_TOKEN", ""),
        "user_token": os.getenv("GLPI_USER_TOKEN", ""),
    },
    "kimai": {
        "url": os.getenv("KIMAI_URL", ""),
        "api_token": os.getenv("KIMAI_API_TOKEN", ""),
    },
    "uptime_kuma": {
        "url": os.getenv("UPTIME_KUMA_URL", ""),
    },
    "ntopng": {
        "url": os.getenv("NTOPNG_URL", ""),
    },
    "velociraptor": {
        "url": os.getenv("VELOCIRAPTOR_URL", ""),
    },
    "dfir_iris": {
        "url": os.getenv("DFIR_IRIS_URL", ""),
        "api_key": os.getenv("DFIR_IRIS_API_KEY", ""),
    },
    "ollama": {
        "url": os.getenv("OLLAMA_URL", ""),
        "model": os.getenv("OLLAMA_MODEL", "qwen2.5:1.5b"),
    },
    "falco": {
        "health_url": os.getenv("FALCO_HEALTH_URL", "http://127.0.0.1:8765/healthz"),
        "log_path": os.getenv("FALCO_LOG_PATH", "/host_sec/falco/falco.json"),
    },
    "opencanary": {
        "decoy_ip": os.getenv("OPENCANARY_IP", "192.168.1.225"),
        "log_path": os.getenv("OPENCANARY_LOG_PATH", "/host_sec/opencanary/opencanary.log"),
    },
    "secscan": {
        "base_dir": os.getenv("SECSCAN_DIR", "/host_sec/secscan"),
    },
    "openvas": {
        "url": os.getenv("OPENVAS_URL", "http://192.168.1.222:9392"),
    },
    "prometheus": {
        "url": os.getenv("PROMETHEUS_URL", "http://127.0.0.1:9090"),
        "public_url": os.getenv("PROMETHEUS_PUBLIC_URL", "http://192.168.1.222:9090/alerts"),
    },
    "technitium": {
        "url": os.getenv("TECHNITIUM_URL", "http://127.0.0.1:5380"),
        "public_url": os.getenv("TECHNITIUM_PUBLIC_URL", "http://127.0.0.1:5380"),
    },
    "alerts": {
        "enabled": False,
        "telegram_bot_token": "",
        "telegram_chat_id": "",
        "webhook_url": "",
    },
}


def init_db() -> None:
    with _db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS endpoints (
                id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                os TEXT DEFAULT '',
                os_version TEXT DEFAULT '',
                ip TEXT DEFAULT '',
                mac TEXT DEFAULT '',
                cpu_model TEXT DEFAULT '',
                cpu_cores INTEGER DEFAULT 0,
                ram_gb REAL DEFAULT 0,
                disk_total_gb REAL DEFAULT 0,
                disk_free_gb REAL DEFAULT 0,
                cpu_pct REAL DEFAULT 0,
                ram_pct REAL DEFAULT 0,
                disk_pct REAL DEFAULT 0,
                temp_c REAL,
                smart_health TEXT DEFAULT 'UNKNOWN',
                current_user TEXT DEFAULT '',
                uptime_sec INTEGER DEFAULT 0,
                agent_version TEXT DEFAULT '',
                policy_group TEXT DEFAULT 'default',
                mesh_node_id TEXT DEFAULT '',
                rustdesk_id TEXT DEFAULT '',
                wazuh_agent_id TEXT DEFAULT '',
                native_agents_json TEXT DEFAULT '{}',
                hardware_json TEXT DEFAULT '{}',
                top_procs_json TEXT DEFAULT '[]',
                last_seen_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS telemetry_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                endpoint_id TEXT NOT NULL,
                ts TEXT NOT NULL,
                cpu_pct REAL DEFAULT 0,
                ram_pct REAL DEFAULT 0,
                disk_pct REAL DEFAULT 0,
                net_rx_kbps REAL DEFAULT 0,
                net_tx_kbps REAL DEFAULT 0,
                temp_c REAL
            );
            CREATE INDEX IF NOT EXISTS idx_tel_ep_ts ON telemetry_samples(endpoint_id, ts);

            CREATE TABLE IF NOT EXISTS activity_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                endpoint_id TEXT NOT NULL,
                username TEXT NOT NULL,
                day TEXT NOT NULL,
                hour INTEGER NOT NULL,
                app_name TEXT NOT NULL,
                window_title TEXT DEFAULT '',
                domain TEXT DEFAULT '',
                category TEXT DEFAULT 'neutral',
                started_at TEXT NOT NULL,
                duration_sec INTEGER DEFAULT 0,
                source TEXT DEFAULT 'agent'
            );
            CREATE INDEX IF NOT EXISTS idx_act_day ON activity_events(day, username);

            CREATE TABLE IF NOT EXISTS installed_apps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                endpoint_id TEXT NOT NULL,
                app_name TEXT NOT NULL,
                version TEXT DEFAULT '',
                publisher TEXT DEFAULT '',
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                removed_at TEXT,
                UNIQUE(endpoint_id, app_name)
            );

            CREATE TABLE IF NOT EXISTS dlp_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                endpoint_id TEXT NOT NULL,
                hostname TEXT DEFAULT '',
                username TEXT DEFAULT '',
                event_type TEXT NOT NULL,
                severity TEXT DEFAULT 'medium',
                summary TEXT NOT NULL,
                details_json TEXT DEFAULT '{}',
                acknowledged INTEGER DEFAULT 0,
                ts TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_dlp_ts ON dlp_events(ts DESC);

            CREATE TABLE IF NOT EXISTS screenshots (
                id TEXT PRIMARY KEY,
                endpoint_id TEXT NOT NULL,
                hostname TEXT DEFAULT '',
                username TEXT DEFAULT '',
                active_app TEXT DEFAULT '',
                window_title TEXT DEFAULT '',
                file_path TEXT NOT NULL,
                size_bytes INTEGER DEFAULT 0,
                ts TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_ss_ts ON screenshots(ts DESC);

            CREATE TABLE IF NOT EXISTS lan_devices (
                mac TEXT PRIMARY KEY,
                ip TEXT DEFAULT '',
                hostname TEXT DEFAULT '',
                vendor TEXT DEFAULT '',
                trusted INTEGER DEFAULT 0,
                notes TEXT DEFAULT '',
                source TEXT DEFAULT 'arp',
                online INTEGER DEFAULT 1,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS policies (
                group_name TEXT PRIMARY KEY,
                work_start TEXT DEFAULT '09:30',
                work_end TEXT DEFAULT '19:00',
                screenshots_enabled INTEGER DEFAULT 0,
                screenshot_interval_min INTEGER DEFAULT 10,
                privacy_keywords TEXT DEFAULT 'password,bank,otp,incognito,private,keepass,bitwarden',
                usb_policy TEXT DEFAULT 'audit',
                watched_folders_json TEXT DEFAULT '[]',
                retention_days INTEGER DEFAULT 14
            );

            CREATE TABLE IF NOT EXISTS app_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern TEXT NOT NULL,
                match_type TEXT DEFAULT 'app',
                category TEXT NOT NULL,
                UNIQUE(pattern, match_type)
            );

            CREATE TABLE IF NOT EXISTS connectors (
                name TEXT PRIMARY KEY,
                config_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT DEFAULT '',
                details TEXT DEFAULT ''
            );
            """
        )

        # Seed default policy
        conn.execute(
            """
            INSERT OR IGNORE INTO policies (group_name, work_start, work_end, screenshots_enabled, screenshot_interval_min, usb_policy, watched_folders_json, retention_days)
            VALUES ('default', '09:30', '19:00', 0, 10, 'audit', '[]', 14)
            """
        )
        # Seed default app rules if empty
        rc = conn.execute("SELECT COUNT(*) FROM app_rules").fetchone()[0]
        if rc == 0:
            conn.executemany(
                "INSERT OR IGNORE INTO app_rules (pattern, match_type, category) VALUES (?, ?, ?)",
                DEFAULT_APP_RULES,
            )
        # Seed default connector entries
        now = _utc_now()
        for cname, ccfg in DEFAULT_CONNECTORS.items():
            conn.execute(
                "INSERT OR IGNORE INTO connectors (name, config_json, updated_at) VALUES (?, ?, ?)",
                (cname, json.dumps(ccfg), now),
            )
    _get_agent_key()


def _get_connectors() -> dict[str, dict[str, Any]]:
    out = {k: dict(v) for k, v in DEFAULT_CONNECTORS.items()}
    with _db() as conn:
        for row in conn.execute("SELECT name, config_json FROM connectors").fetchall():
            try:
                parsed = json.loads(row["config_json"] or "{}")
                if row["name"] in out and isinstance(parsed, dict):
                    out[row["name"]].update(parsed)
                elif isinstance(parsed, dict):
                    out[row["name"]] = parsed
            except Exception:
                pass
    return out


def _save_connector(name: str, cfg: dict[str, Any]) -> None:
    with _db() as conn:
        conn.execute(
            "INSERT INTO connectors (name, config_json, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET config_json = excluded.config_json, updated_at = excluded.updated_at",
            (name, json.dumps(cfg), _utc_now()),
        )


def _classify_activity(app_name: str, window_title: str, domain: str, rules: list[dict[str, str]]) -> str:
    al = (app_name or "").lower()
    tl = (window_title or "").lower()
    dl = (domain or "").lower()
    if al in ("idle", "afk", "locked", "screensaver") or "idle" == al:
        return "idle"
    for r in rules:
        pat = r["pattern"].lower()
        mt = r["match_type"]
        if mt == "domain" and pat and (pat in dl or pat in tl):
            return r["category"]
        if mt == "title" and pat and pat in tl:
            return r["category"]
        if mt == "app" and pat and pat in al:
            return r["category"]
    return "neutral"


async def _send_alert_notification(title: str, message: str) -> None:
    conns = _get_connectors()
    al = conns.get("alerts") or {}
    if not al.get("enabled"):
        return
    tg_tok = (al.get("telegram_bot_token") or "").strip()
    tg_chat = (al.get("telegram_chat_id") or "").strip()
    webhook = (al.get("webhook_url") or "").strip()
    text = f"🛡️ CSI WatchTower Alert\n{title}\n{message}"
    async with httpx.AsyncClient(timeout=8.0) as c:
        if tg_tok and tg_chat:
            try:
                await c.post(f"https://api.telegram.org/bot{tg_tok}/sendMessage", json={"chat_id": tg_chat, "text": text})
            except Exception:
                pass
        if webhook:
            try:
                await c.post(webhook, json={"title": title, "message": message, "source": "csi-watchtower", "ts": _utc_now()})
            except Exception:
                pass


async def _prune_retention_loop() -> None:
    while True:
        try:
            cutoff_tel = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
            with _db() as conn:
                conn.execute("DELETE FROM telemetry_samples WHERE ts < ?", (cutoff_tel,))
                pol = conn.execute("SELECT retention_days FROM policies WHERE group_name = 'default'").fetchone()
                ret_days = max(1, int(pol["retention_days"]) if pol else 14)
                cutoff_ss = (datetime.now(timezone.utc) - timedelta(days=ret_days)).isoformat()
                old_ss = conn.execute("SELECT id, file_path FROM screenshots WHERE ts < ?", (cutoff_ss,)).fetchall()
                for row in old_ss:
                    try:
                        Path(row["file_path"]).unlink(missing_ok=True)
                    except Exception:
                        pass
                    conn.execute("DELETE FROM screenshots WHERE id = ?", (row["id"],))
        except Exception:
            pass
        await asyncio.sleep(3600)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    pruner = asyncio.create_task(_prune_retention_loop())
    try:
        yield
    finally:
        pruner.cancel()


app = FastAPI(title=APP_TITLE, version=APP_VERSION, lifespan=lifespan)


# ---------- Auth Helpers ----------

SESSION_TTL_SEC = 86400 * 7
_LOGIN_FAILS: dict[str, list[float]] = {}
_LOGIN_WINDOW_SEC = 300.0
_LOGIN_MAX_FAILS = 10


def _make_session_token(username: str) -> str:
    ts = str(int(time.time()))
    sig = hmac.new(SESSION_SECRET.encode(), f"{username}:{ts}:wt".encode(), hashlib.sha256).hexdigest()
    return f"{username}.{ts}.{sig}"


def _is_authenticated(request: Request) -> bool:
    if not AUTH_PASSWORD:
        return True
    tok = request.cookies.get(SESSION_COOKIE, "")
    parts = tok.split(".")
    if len(parts) != 3:
        return False
    user_p, ts_p, sig_p = parts
    if user_p != AUTH_USER or not ts_p.isdigit():
        return False
    age = int(time.time()) - int(ts_p)
    if age < -60 or age > SESSION_TTL_SEC:
        return False
    expected_sig = hmac.new(SESSION_SECRET.encode(), f"{user_p}:{ts_p}:wt".encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig_p, expected_sig)


async def require_auth(request: Request) -> None:
    if not _is_authenticated(request):
        raise HTTPException(status_code=401, detail="Authentication required")


async def require_agent_key(x_watchtower_agent_key: str | None = Header(default=None)) -> None:
    expected = _get_agent_key()
    if not x_watchtower_agent_key or not hmac.compare_digest(x_watchtower_agent_key.strip(), expected):
        raise HTTPException(status_code=401, detail="Invalid or missing X-WatchTower-Agent-Key")


# ---------- Pydantic Models ----------

class LoginRequest(BaseModel):
    username: str
    password: str


class HeartbeatRequest(BaseModel):
    endpoint_id: str = Field(..., min_length=2, max_length=80)
    hostname: str = Field(..., min_length=1, max_length=120)
    os: str = ""
    os_version: str = ""
    ip: str = ""
    mac: str = ""
    cpu_model: str = ""
    cpu_cores: int = 0
    ram_gb: float = 0.0
    disk_total_gb: float = 0.0
    disk_free_gb: float = 0.0
    cpu_pct: float = 0.0
    ram_pct: float = 0.0
    disk_pct: float = 0.0
    net_rx_kbps: float = 0.0
    net_tx_kbps: float = 0.0
    temp_c: float | None = None
    smart_health: str = "UNKNOWN"
    current_user: str = ""
    uptime_sec: int = 0
    agent_version: str = "1.0.0"
    native_agents: dict[str, str] = Field(default_factory=dict)
    hardware: dict[str, Any] = Field(default_factory=dict)
    top_processes: list[dict[str, Any]] = Field(default_factory=list)


class ActivityItem(BaseModel):
    username: str = "user"
    app_name: str
    window_title: str = ""
    domain: str = ""
    started_at: str = ""
    duration_sec: int = Field(default=30, ge=1, le=86400)
    source: str = "activitywatch"


class ActivityBatchRequest(BaseModel):
    endpoint_id: str = Field(..., min_length=2, max_length=80)
    hostname: str = ""
    events: list[ActivityItem] = Field(..., min_length=1, max_length=500)


class InstalledAppItem(BaseModel):
    app_name: str
    version: str = ""
    publisher: str = ""


class InstalledAppsRequest(BaseModel):
    endpoint_id: str = Field(..., min_length=2, max_length=80)
    hostname: str = ""
    username: str = ""
    apps: list[InstalledAppItem] = Field(default_factory=list)


class DlpEventRequest(BaseModel):
    endpoint_id: str = Field(..., min_length=2, max_length=80)
    hostname: str = ""
    username: str = ""
    event_type: str = Field(..., min_length=2, max_length=60)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    summary: str = Field(..., min_length=2, max_length=400)
    details: dict[str, Any] = Field(default_factory=dict)


class ScreenshotUploadRequest(BaseModel):
    endpoint_id: str = Field(..., min_length=2, max_length=80)
    hostname: str = ""
    username: str = ""
    active_app: str = ""
    window_title: str = ""
    image_b64: str = Field(..., min_length=20)


class EndpointMetaUpdate(BaseModel):
    policy_group: str = "default"
    mesh_node_id: str = ""
    rustdesk_id: str = ""
    wazuh_agent_id: str = ""


class PolicyUpdateRequest(BaseModel):
    group_name: str = "default"
    work_start: str = "09:30"
    work_end: str = "19:00"
    screenshots_enabled: bool = False
    screenshot_interval_min: int = Field(default=10, ge=1, le=120)
    privacy_keywords: str = "password,bank,otp,incognito,private,keepass,bitwarden"
    usb_policy: str = Field(default="audit", pattern="^(allow|audit|readonly|block)$")
    watched_folders: list[str] = Field(default_factory=list)
    retention_days: int = Field(default=14, ge=1, le=365)


class AppRuleRequest(BaseModel):
    pattern: str = Field(..., min_length=1, max_length=100)
    match_type: str = Field(default="app", pattern="^(app|domain|title)$")
    category: str = Field(..., pattern="^(productive|neutral|unproductive)$")


class ConnectorUpdateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=40)
    config: dict[str, Any]


class AdGuardPolicyRequest(BaseModel):
    action: str = Field(..., pattern="^(protection|safesearch|safebrowsing|parental|blocked_services)$")
    enabled: bool = True
    services: list[str] = Field(default_factory=list)


class LanTrustRequest(BaseModel):
    trusted: bool
    notes: str = ""


class AiExplainRequest(BaseModel):
    context_type: str = "alert"
    text: str = Field(..., min_length=3, max_length=3000)


# ---------- UI & Auth Routes ----------

@app.get("/", response_class=HTMLResponse)
async def index_page() -> HTMLResponse:
    return HTMLResponse(TEMPLATE_PATH.read_text(encoding="utf-8"))


@app.get("/api/auth/me")
async def auth_me(request: Request) -> dict[str, Any]:
    return {
        "auth_enabled": bool(AUTH_PASSWORD),
        "authenticated": _is_authenticated(request),
        "username": AUTH_USER if _is_authenticated(request) else None,
        "version": APP_VERSION,
        "hostname": socket.gethostname(),
    }


@app.post("/api/auth/login")
async def auth_login(req: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    if not AUTH_PASSWORD:
        return {"status": "ok", "username": AUTH_USER}
    client_ip = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "unknown")).split(",")[0].strip()
    now_ts = time.time()
    recent_fails = [t for t in _LOGIN_FAILS.get(client_ip, []) if now_ts - t < _LOGIN_WINDOW_SEC]
    if len(recent_fails) >= _LOGIN_MAX_FAILS:
        _LOGIN_FAILS[client_ip] = recent_fails
        raise HTTPException(status_code=429, detail="Too many failed login attempts. Try again in 5 minutes.")
    if req.username.strip() != AUTH_USER or not hmac.compare_digest(req.password, AUTH_PASSWORD):
        recent_fails.append(now_ts)
        _LOGIN_FAILS[client_ip] = recent_fails
        raise HTTPException(status_code=401, detail="Invalid username or password")
    _LOGIN_FAILS.pop(client_ip, None)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=_make_session_token(AUTH_USER),
        httponly=True,
        samesite="lax",
        max_age=SESSION_TTL_SEC,
    )
    _log_audit(AUTH_USER, "login", "web_ui", "Admin signed in")
    return {"status": "ok", "username": AUTH_USER}


@app.post("/api/auth/logout")
async def auth_logout(response: Response) -> dict[str, Any]:
    response.delete_cookie(SESSION_COOKIE)
    return {"status": "ok"}


# ---------- Agent Ingestion APIs (Upper-Layer Client Bridge) ----------

@app.post("/api/agent/heartbeat", dependencies=[Depends(require_agent_key)])
async def agent_heartbeat(req: HeartbeatRequest) -> dict[str, Any]:
    now = _utc_now()
    tamper_alerts: list[str] = []
    with _db() as conn:
        prev = conn.execute(
            "SELECT native_agents_json, policy_group FROM endpoints WHERE id = ?",
            (req.endpoint_id,),
        ).fetchone()
        policy_group = prev["policy_group"] if prev else "default"

        # Tamper detection: alert if a native agent was previously "running" and is now "stopped"
        if prev and req.native_agents:
            try:
                old_na = json.loads(prev["native_agents_json"] or "{}")
                for aname, old_st in old_na.items():
                    new_st = req.native_agents.get(aname)
                    if old_st == "running" and new_st in ("stopped", "missing"):
                        msg = f"Native agent '{aname}' stopped on {req.hostname} (user: {req.current_user or 'unknown'})"
                        tamper_alerts.append(msg)
                        conn.execute(
                            "INSERT INTO dlp_events (endpoint_id, hostname, username, event_type, severity, summary, details_json, ts) VALUES (?, ?, ?, 'agent_tamper', 'high', ?, ?, ?)",
                            (req.endpoint_id, req.hostname, req.current_user, msg, json.dumps({"agent": aname, "old": old_st, "new": new_st}), now),
                        )
            except Exception:
                pass

        conn.execute(
            """
            INSERT INTO endpoints (
                id, hostname, os, os_version, ip, mac, cpu_model, cpu_cores, ram_gb,
                disk_total_gb, disk_free_gb, cpu_pct, ram_pct, disk_pct, temp_c, smart_health,
                current_user, uptime_sec, agent_version, policy_group, native_agents_json,
                hardware_json, top_procs_json, last_seen_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                hostname=excluded.hostname, os=excluded.os, os_version=excluded.os_version,
                ip=excluded.ip, mac=excluded.mac, cpu_model=excluded.cpu_model, cpu_cores=excluded.cpu_cores,
                ram_gb=excluded.ram_gb, disk_total_gb=excluded.disk_total_gb, disk_free_gb=excluded.disk_free_gb,
                cpu_pct=excluded.cpu_pct, ram_pct=excluded.ram_pct, disk_pct=excluded.disk_pct,
                temp_c=excluded.temp_c, smart_health=excluded.smart_health, current_user=excluded.current_user,
                uptime_sec=excluded.uptime_sec, agent_version=excluded.agent_version,
                native_agents_json=excluded.native_agents_json, hardware_json=excluded.hardware_json,
                top_procs_json=excluded.top_procs_json, last_seen_at=excluded.last_seen_at
            """,
            (
                req.endpoint_id, req.hostname, req.os, req.os_version, req.ip, req.mac.lower(),
                req.cpu_model, req.cpu_cores, round(req.ram_gb, 2), round(req.disk_total_gb, 2),
                round(req.disk_free_gb, 2), round(req.cpu_pct, 1), round(req.ram_pct, 1),
                round(req.disk_pct, 1), req.temp_c, req.smart_health, req.current_user,
                req.uptime_sec, req.agent_version, policy_group,
                json.dumps(req.native_agents), json.dumps(req.hardware),
                json.dumps(req.top_processes[:12]), now, now,
            ),
        )
        conn.execute(
            "INSERT INTO telemetry_samples (endpoint_id, ts, cpu_pct, ram_pct, disk_pct, net_rx_kbps, net_tx_kbps, temp_c) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (req.endpoint_id, now, req.cpu_pct, req.ram_pct, req.disk_pct, req.net_rx_kbps, req.net_tx_kbps, req.temp_c),
        )
        # Auto-trust managed WatchTower endpoints in LAN Devices table
        if req.mac and _is_office_lan_ip(req.ip):
            conn.execute(
                """
                INSERT INTO lan_devices (mac, ip, hostname, vendor, trusted, notes, source, online, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, 'Managed Endpoint', 1, 'WatchTower Managed PC', 'watchtower_agent', 1, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    ip=excluded.ip, hostname=excluded.hostname, trusted=1,
                    notes=CASE WHEN lan_devices.notes='' THEN 'WatchTower Managed PC' ELSE lan_devices.notes END,
                    online=1, last_seen_at=excluded.last_seen_at
                """,
                (req.mac.lower(), req.ip, req.hostname, now, now),
            )
        pol_row = conn.execute("SELECT * FROM policies WHERE group_name = ?", (policy_group,)).fetchone()
        if not pol_row:
            pol_row = conn.execute("SELECT * FROM policies WHERE group_name = 'default'").fetchone()
        pol = dict(pol_row) if pol_row else {}
        pol["watched_folders"] = json.loads(pol.get("watched_folders_json") or "[]")
        pol["webshield"] = build_webshield_agent_payload(_get_webshield_config())

    for tmsg in tamper_alerts:
        asyncio.create_task(_send_alert_notification("Agent Tamper Detected", tmsg))

    return {"status": "ok", "server_time": now, "policy": pol}


@app.post("/api/agent/activity", dependencies=[Depends(require_agent_key)])
async def agent_activity(req: ActivityBatchRequest) -> dict[str, Any]:
    with _db() as conn:
        rules = [dict(r) for r in conn.execute("SELECT pattern, match_type, category FROM app_rules").fetchall()]
        inserted = 0
        for ev in req.events:
            st_iso = ev.started_at or _utc_now()
            try:
                dt = datetime.fromisoformat(st_iso.replace("Z", "+00:00")).astimezone()
            except Exception:
                dt = datetime.now()
            day = dt.strftime("%Y-%m-%d")
            hour = dt.hour
            cat = _classify_activity(ev.app_name, ev.window_title, ev.domain, rules)
            conn.execute(
                """
                INSERT INTO activity_events (endpoint_id, username, day, hour, app_name, window_title, domain, category, started_at, duration_sec, source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req.endpoint_id, ev.username or "user", day, hour,
                    ev.app_name[:120], ev.window_title[:240], ev.domain[:160],
                    cat, st_iso, int(ev.duration_sec), ev.source[:40],
                ),
            )
            inserted += 1
    return {"status": "ok", "inserted": inserted}


_NOISY_PKG_PREFIXES = (
    "lib", "gir1.2-", "fonts-", "linux-headers-", "linux-modules-",
    "linux-image-", "python3-", "perl-", "xserver-", "xfonts-",
    "gstreamer", "qt5-", "qt6-", "qml-module-", "node-", "ruby-",
)
_NOISY_PKG_SUFFIXES = (
    "-common", "-libs", "-data", "-dev", "-doc", "-docs", "-dbg",
    "-dbgsym", "-perl", "-l10n", "-i18n", "-locales", "-locale",
    "-headers", "-modules", "-core", "-base", "-utils",
)


def _is_noisy_system_pkg(name: str) -> bool:
    """Filter low-level Linux library dependencies from flooding DLP new_app_installed alerts."""
    low = (name or "").strip().lower()
    if not low:
        return True
    if low.startswith(_NOISY_PKG_PREFIXES) or low.endswith(_NOISY_PKG_SUFFIXES):
        return True
    return False


@app.post("/api/agent/apps", dependencies=[Depends(require_agent_key)])
async def agent_apps(req: InstalledAppsRequest) -> dict[str, Any]:
    now = _utc_now()
    new_apps: list[str] = []
    alertable_new_apps: list[str] = []
    with _db() as conn:
        existing_rows = conn.execute(
            "SELECT app_name, removed_at FROM installed_apps WHERE endpoint_id = ?",
            (req.endpoint_id,),
        ).fetchall()
        existing_active = {r["app_name"] for r in existing_rows if not r["removed_at"]}
        had_baseline = len(existing_rows) > 0
        incoming_names = set()
        for a in req.apps[:3000]:
            nm = a.app_name.strip()[:160]
            if not nm:
                continue
            incoming_names.add(nm)
            if had_baseline and nm not in existing_active:
                new_apps.append(nm)
                if not _is_noisy_system_pkg(nm):
                    alertable_new_apps.append(nm)
            conn.execute(
                """
                INSERT INTO installed_apps (endpoint_id, app_name, version, publisher, first_seen_at, last_seen_at, removed_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT(endpoint_id, app_name) DO UPDATE SET
                    version=excluded.version, publisher=excluded.publisher,
                    last_seen_at=excluded.last_seen_at, removed_at=NULL
                """,
                (req.endpoint_id, nm, a.version[:80], a.publisher[:120], now, now),
            )
        if had_baseline and incoming_names:
            removed = existing_active - incoming_names
            for rnm in list(removed)[:30]:
                conn.execute(
                    "UPDATE installed_apps SET removed_at = ? WHERE endpoint_id = ? AND app_name = ?",
                    (now, req.endpoint_id, rnm),
                )
        for nm in alertable_new_apps[:10]:
            conn.execute(
                "INSERT INTO dlp_events (endpoint_id, hostname, username, event_type, severity, summary, details_json, ts) VALUES (?, ?, ?, 'new_app_installed', 'medium', ?, ?, ?)",
                (req.endpoint_id, req.hostname, req.username, f"New application installed on {req.hostname}: {nm}", json.dumps({"app": nm}), now),
            )
    return {"status": "ok", "total_apps": len(incoming_names), "new_apps": alertable_new_apps[:20]}


@app.post("/api/agent/dlp", dependencies=[Depends(require_agent_key)])
async def agent_dlp_event(req: DlpEventRequest) -> dict[str, Any]:
    now = _utc_now()
    with _db() as conn:
        conn.execute(
            "INSERT INTO dlp_events (endpoint_id, hostname, username, event_type, severity, summary, details_json, ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (req.endpoint_id, req.hostname, req.username, req.event_type, req.severity, req.summary, json.dumps(req.details), now),
        )
    if req.severity in ("high", "critical"):
        asyncio.create_task(_send_alert_notification(f"{req.severity.upper()} DLP Event ({req.event_type})", f"{req.hostname} ({req.username}): {req.summary}"))
    return {"status": "ok", "ts": now}


@app.post("/api/agent/screenshot", dependencies=[Depends(require_agent_key)])
async def agent_screenshot(req: ScreenshotUploadRequest) -> dict[str, Any]:
    try:
        raw = base64.b64decode(req.image_b64)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 image")
    if len(raw) > 2 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Screenshot exceeds 2 MiB limit")
    sid = f"ss_{uuid.uuid4().hex[:12]}"
    safe_host = re.sub(r"[^a-zA-Z0-9._-]+", "_", (req.hostname or req.endpoint_id or "pc").strip())[:60]
    day_dir = SCREENSHOT_DIR / safe_host / _today_str()
    day_dir.mkdir(parents=True, exist_ok=True)
    ext = "webp" if raw[:4] == b"RIFF" else ("png" if raw[:8] == b"\x89PNG\r\n\x1a\n" else "jpg")
    ts_prefix = datetime.now().strftime("%H%M%S")
    fpath = day_dir / f"{ts_prefix}_{sid}.{ext}"
    fpath.write_bytes(raw)
    now = _utc_now()
    with _db() as conn:
        conn.execute(
            "INSERT INTO screenshots (id, endpoint_id, hostname, username, active_app, window_title, file_path, size_bytes, ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (sid, req.endpoint_id, req.hostname, req.username, req.active_app[:120], req.window_title[:240], str(fpath), len(raw), now),
        )
    return {"status": "ok", "id": sid, "size_bytes": len(raw)}


# ---------- Dashboard & Unified APIs ----------

def _endpoint_online(last_seen_iso: str) -> bool:
    try:
        dt = datetime.fromisoformat(last_seen_iso.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - dt).total_seconds() <= 180
    except Exception:
        return False


@app.get("/api/overview", dependencies=[Depends(require_auth)])
async def api_overview() -> dict[str, Any]:
    conns = _get_connectors()
    today = _today_str()
    with _db() as conn:
        eps = [dict(r) for r in conn.execute("SELECT * FROM endpoints ORDER BY last_seen_at DESC").fetchall()]
        dlp_recent = [dict(r) for r in conn.execute("SELECT * FROM dlp_events ORDER BY ts DESC LIMIT 25").fetchall()]
        unack_dlp = conn.execute("SELECT COUNT(*) FROM dlp_events WHERE acknowledged = 0").fetchone()[0]
        act_rows = conn.execute(
            "SELECT username, app_name, category, SUM(duration_sec) AS sec FROM activity_events WHERE day = ? GROUP BY username, app_name, category",
            (today,),
        ).fetchall()
        lan_total = conn.execute("SELECT COUNT(*) FROM lan_devices").fetchone()[0]
        lan_rogue = conn.execute("SELECT COUNT(*) FROM lan_devices WHERE trusted = 0 AND online = 1").fetchone()[0]

    online_eps = sum(1 for e in eps if _endpoint_online(e["last_seen_at"]))
    hw_warn = sum(1 for e in eps if e["disk_pct"] >= 85 or e["cpu_pct"] >= 90 or e["smart_health"] in ("WARN", "FAIL"))

    users_today = set()
    prod_sec = 0
    real_active_sec = 0
    fallback_active_sec = 0
    for r in act_rows:
        users_today.add(r["username"])
        sec = int(r["sec"] or 0)
        if r["category"] != "idle":
            if (r["app_name"] or "").lower() == "desktop-session":
                fallback_active_sec += sec
            else:
                real_active_sec += sec
        if r["category"] == "productive":
            prod_sec += sec
    denom = real_active_sec if real_active_sec > 0 else fallback_active_sec
    avg_prod = round((prod_sec / denom) * 100, 1) if denom > 0 else 0.0

    # Parallel lightweight connector health checks
    (
        ag_res, waz_res, mesh_res, nax_res, aw_res, glpi_res, kimai_res,
        kuma_res, ntop_res, velo_res, iris_res, oll_res,
        falco_res, canary_res, secscan_res, openvas_res, prom_res, tech_res,
    ) = await asyncio.gather(
        adguard_summary(conns["adguard"]),
        wazuh_summary(conns["wazuh"]),
        meshcentral_status(conns["meshcentral"]),
        netalertx_devices(conns["netalertx"]),
        activitywatch_status(conns["activitywatch"]),
        glpi_status(conns["glpi"]),
        kimai_status(conns["kimai"]),
        simple_ping_connector("uptime_kuma", conns["uptime_kuma"]),
        simple_ping_connector("ntopng", conns["ntopng"]),
        simple_ping_connector("velociraptor", conns["velociraptor"]),
        simple_ping_connector("dfir_iris", conns["dfir_iris"]),
        simple_ping_connector("ollama", conns["ollama"], "/api/tags"),
        falco_status(conns.get("falco") or {}),
        opencanary_status(conns.get("opencanary") or {}),
        secscan_status(conns.get("secscan") or {}),
        openvas_status(conns.get("openvas") or {}),
        prometheus_status(conns.get("prometheus") or {}),
        simple_ping_connector("technitium", conns.get("technitium") or {"url": "http://127.0.0.1:5380"}),
    )

    # Sync discovered LAN devices into DB so rogue count is always live
    now = _utc_now()
    if nax_res.get("devices"):
        with _db() as conn:
            for row in conn.execute("SELECT mac, ip FROM lan_devices").fetchall():
                if row["ip"] and not _is_office_lan_ip(row["ip"]):
                    conn.execute("DELETE FROM lan_devices WHERE mac = ?", (row["mac"],))
            for d in nax_res["devices"]:
                if not d.get("mac"):
                    continue
                auto_trust = 1 if str(d.get("name") or "").lower() in ("_gateway", "gateway") or str(d.get("ip") or "").endswith(".1") else 0
                conn.execute(
                    """
                    INSERT INTO lan_devices (mac, ip, hostname, vendor, trusted, source, online, first_seen_at, last_seen_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(mac) DO UPDATE SET
                        ip=excluded.ip,
                        hostname=CASE
                            WHEN excluded.hostname!='' AND excluded.hostname!=excluded.ip AND lower(excluded.hostname) NOT IN ('(name not found)', '(unknown)', 'unknown')
                            THEN excluded.hostname
                            WHEN lan_devices.hostname='' OR lan_devices.hostname=lan_devices.ip OR lower(lan_devices.hostname) IN ('(name not found)', '(unknown)', 'unknown')
                            THEN excluded.hostname
                            ELSE lan_devices.hostname
                        END,
                        vendor=CASE
                            WHEN excluded.vendor!='' AND excluded.vendor!='LAN Device' THEN excluded.vendor
                            WHEN lan_devices.vendor='' OR lan_devices.vendor='LAN Device' THEN excluded.vendor
                            ELSE lan_devices.vendor
                        END,
                        online=excluded.online, last_seen_at=excluded.last_seen_at
                    """,
                    (d["mac"], d["ip"], d["name"], d.get("vendor", ""), auto_trust, d.get("source", "arp"), 1 if d.get("online") else 0, now, now),
                )
            lan_total = conn.execute("SELECT COUNT(*) FROM lan_devices").fetchone()[0]
            lan_rogue = conn.execute("SELECT COUNT(*) FROM lan_devices WHERE trusted = 0 AND online = 1").fetchone()[0]

    # Build unified correlated feed (DLP + Wazuh alerts)
    feed = []
    for d in dlp_recent[:15]:
        feed.append({
            "source": "watchtower_dlp",
            "severity": d["severity"],
            "title": d["summary"],
            "target": f"{d['hostname']} ({d['username'] or 'system'})",
            "category": d["event_type"],
            "ts": d["ts"],
        })
    for a in (waz_res.get("alerts") or [])[:15]:
        lvl = int(a.get("level") or 0)
        sev = "critical" if lvl >= 12 else ("high" if lvl >= 8 else ("medium" if lvl >= 5 else "low"))
        feed.append({
            "source": "wazuh_siem",
            "severity": sev,
            "title": f"[L{lvl}] {a.get('description', '')}",
            "target": f"{a.get('agent_name', '')} ({a.get('agent_ip', '')})",
            "category": ",".join((a.get("groups") or [])[:2]) or "siem",
            "ts": a.get("timestamp", ""),
        })
    feed.sort(key=lambda x: str(x.get("ts") or ""), reverse=True)

    return {
        "status": "ok",
        "version": APP_VERSION,
        "kpis": {
            "endpoints_online": online_eps,
            "endpoints_total": len(eps),
            "staff_present_today": len(users_today),
            "avg_productivity_pct": avg_prod,
            "dlp_alerts_unack": unack_dlp,
            "wazuh_alerts_recent": len(waz_res.get("alerts") or []),
            "lan_devices_total": lan_total,
            "lan_rogue_count": lan_rogue,
            "hardware_warnings": hw_warn,
            "adguard_blocked_pct": ag_res.get("blocked_pct", 0.0) if ag_res.get("online") else None,
        },
        "connectors_health": {
            "wazuh": {"configured": waz_res["configured"], "online": waz_res["online"], "agents": waz_res.get("agent_counts") or {"active": 0, "disconnected": 0, "total": 0}, "url": conns["wazuh"].get("dashboard_url") or conns["wazuh"].get("manager_url", "")},
            "meshcentral": mesh_res,
            "netalertx": {"configured": nax_res["configured"], "online": nax_res["online"], "source": nax_res["source"], "count": lan_total, "ui_url": conns["netalertx"].get("ui_url", "")},
            "adguard": {"configured": ag_res["configured"], "online": ag_res["online"], "version": ag_res.get("version", ""), "protection": ag_res.get("protection_enabled", False), "url": conns["adguard"].get("url", "")},
            "activitywatch": aw_res,
            "glpi": glpi_res,
            "kimai": kimai_res,
            "uptime_kuma": kuma_res,
            "ntopng": ntop_res,
            "velociraptor": velo_res,
            "dfir_iris": iris_res,
            "falco": falco_res,
            "opencanary": canary_res,
            "secscan": secscan_res,
            "openvas": openvas_res,
            "prometheus": prom_res,
            "technitium": {**tech_res, "url": (conns.get("technitium") or {}).get("public_url") or "http://127.0.0.1:5380"},
            "ollama": {**oll_res, "model": conns["ollama"].get("model", "qwen2.5:1.5b")},
        },
        "unified_feed": feed[:25],
    }


@app.get("/api/endpoints", dependencies=[Depends(require_auth)])
async def api_list_endpoints() -> dict[str, Any]:
    conns = _get_connectors()
    mesh_pub = (conns.get("meshcentral") or {}).get("public_url") or (conns.get("meshcentral") or {}).get("url") or ""
    with _db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM endpoints ORDER BY last_seen_at DESC").fetchall()]
        app_counts = {
            r["endpoint_id"]: r["cnt"]
            for r in conn.execute("SELECT endpoint_id, COUNT(*) AS cnt FROM installed_apps WHERE removed_at IS NULL GROUP BY endpoint_id").fetchall()
        }
    out = []
    for r in rows:
        r["online"] = _endpoint_online(r["last_seen_at"])
        r["native_agents"] = json.loads(r.pop("native_agents_json", "{}") or "{}")
        r["hardware"] = json.loads(r.pop("hardware_json", "{}") or "{}")
        r["top_processes"] = json.loads(r.pop("top_procs_json", "[]") or "[]")
        r["installed_apps_count"] = app_counts.get(r["id"], 0)
        nid = str(r.get("mesh_node_id") or "").strip()
        if nid.startswith("node//"):
            nid = nid[len("node//"):]
        r["mesh_url"] = f"{mesh_pub.rstrip('/')}/?gotonode={nid}&viewmode=11" if (mesh_pub and nid) else mesh_pub
        out.append(r)
    return {"status": "ok", "endpoints": out}


@app.get("/api/endpoints/{eid}", dependencies=[Depends(require_auth)])
async def api_endpoint_detail(eid: str) -> dict[str, Any]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM endpoints WHERE id = ?", (eid,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Endpoint not found")
        ep = dict(row)
        ep["online"] = _endpoint_online(ep["last_seen_at"])
        ep["native_agents"] = json.loads(ep.pop("native_agents_json", "{}") or "{}")
        ep["hardware"] = json.loads(ep.pop("hardware_json", "{}") or "{}")
        ep["top_processes"] = json.loads(ep.pop("top_procs_json", "[]") or "[]")
        apps = [dict(r) for r in conn.execute("SELECT app_name, version, publisher, first_seen_at, removed_at FROM installed_apps WHERE endpoint_id = ? ORDER BY removed_at IS NOT NULL, app_name ASC LIMIT 300", (eid,)).fetchall()]
        total_apps = conn.execute("SELECT COUNT(*) FROM installed_apps WHERE endpoint_id = ?", (eid,)).fetchone()[0]
        tel = [dict(r) for r in conn.execute("SELECT ts, cpu_pct, ram_pct, disk_pct, net_rx_kbps, net_tx_kbps, temp_c FROM telemetry_samples WHERE endpoint_id = ? ORDER BY ts DESC LIMIT 40", (eid,)).fetchall()]
        dlp = [dict(r) for r in conn.execute("SELECT * FROM dlp_events WHERE endpoint_id = ? ORDER BY ts DESC LIMIT 30", (eid,)).fetchall()]
        act = [dict(r) for r in conn.execute("SELECT app_name, category, SUM(duration_sec) AS sec FROM activity_events WHERE endpoint_id = ? AND day = ? GROUP BY app_name, category ORDER BY sec DESC LIMIT 15", (eid, _today_str())).fetchall()]
    return {"status": "ok", "endpoint": ep, "installed_apps": apps, "total_apps": total_apps, "telemetry": list(reversed(tel)), "dlp_events": dlp, "today_apps": act}


@app.post("/api/endpoints/{eid}/meta", dependencies=[Depends(require_auth)])
async def api_endpoint_update_meta(eid: str, req: EndpointMetaUpdate) -> dict[str, Any]:
    with _db() as conn:
        conn.execute(
            "UPDATE endpoints SET policy_group=?, mesh_node_id=?, rustdesk_id=?, wazuh_agent_id=? WHERE id=?",
            (req.policy_group.strip() or "default", req.mesh_node_id.strip(), req.rustdesk_id.strip(), req.wazuh_agent_id.strip(), eid),
        )
    _log_audit(AUTH_USER, "update_endpoint_meta", eid, req.policy_group)
    return {"status": "ok"}


@app.get("/api/activity/summary", dependencies=[Depends(require_auth)])
async def api_activity_summary(day: str = "") -> dict[str, Any]:
    target_day = day.strip() or _today_str()
    with _db() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM activity_events WHERE day = ? ORDER BY started_at ASC",
            (target_day,),
        ).fetchall()]
        ep_map = {r["id"]: r["hostname"] for r in conn.execute("SELECT id, hostname FROM endpoints").fetchall()}

    staff: dict[str, dict[str, Any]] = {}
    app_totals: dict[str, dict[str, Any]] = {}
    domain_totals: dict[str, dict[str, Any]] = {}
    hourly = {h: {"hour": h, "productive": 0, "neutral": 0, "unproductive": 0, "idle": 0} for h in range(24)}

    for r in rows:
        u = r["username"] or "user"
        dur = int(r["duration_sec"] or 0)
        cat = r["category"] or "neutral"
        hr = int(r["hour"] or 0)
        if 0 <= hr <= 23:
            hourly[hr][cat if cat in hourly[hr] else "neutral"] += dur

        st = staff.setdefault(u, {
            "username": u,
            "hostname": ep_map.get(r["endpoint_id"], r["endpoint_id"]),
            "first_seen": r["started_at"],
            "last_seen": r["started_at"],
            "productive_sec": 0,
            "neutral_sec": 0,
            "unproductive_sec": 0,
            "idle_sec": 0,
            "fallback_sec": 0,
            "apps": {},
        })
        if r["started_at"] < st["first_seen"]:
            st["first_seen"] = r["started_at"]
        if r["started_at"] > st["last_seen"]:
            st["last_seen"] = r["started_at"]
        is_fallback_session = (r["app_name"] or "").lower() == "desktop-session"
        if is_fallback_session and cat != "idle":
            st["fallback_sec"] += dur
        else:
            st[f"{cat}_sec" if f"{cat}_sec" in st else "neutral_sec"] += dur
        if cat != "idle":
            if not is_fallback_session:
                st["apps"][r["app_name"]] = st["apps"].get(r["app_name"], 0) + dur
                at = app_totals.setdefault(r["app_name"], {"app_name": r["app_name"], "category": cat, "sec": 0})
                at["sec"] += dur
            if r["domain"]:
                dt = domain_totals.setdefault(r["domain"], {"domain": r["domain"], "category": cat, "sec": 0})
                dt["sec"] += dur

    staff_list = []
    for u, s in sorted(staff.items()):
        real_active = s["productive_sec"] + s["neutral_sec"] + s["unproductive_sec"]
        active = real_active + s["fallback_sec"]
        denom = real_active if real_active > 0 else active
        pct = round((s["productive_sec"] / denom) * 100, 1) if denom > 0 else 0.0
        top_app = max(s["apps"].items(), key=lambda x: x[1])[0] if s["apps"] else ("desktop-session" if s["fallback_sec"] > 0 else "-")
        staff_list.append({
            "username": u,
            "hostname": s["hostname"],
            "first_seen": s["first_seen"],
            "last_seen": s["last_seen"],
            "active_sec": active,
            "productive_sec": s["productive_sec"],
            "neutral_sec": s["neutral_sec"],
            "unproductive_sec": s["unproductive_sec"],
            "idle_sec": s["idle_sec"],
            "productivity_pct": pct,
            "top_app": top_app,
        })

    return {
        "status": "ok",
        "day": target_day,
        "staff": staff_list,
        "hourly": list(hourly.values()),
        "top_apps": sorted(app_totals.values(), key=lambda x: x["sec"], reverse=True)[:15],
        "top_domains": sorted(domain_totals.values(), key=lambda x: x["sec"], reverse=True)[:15],
    }


@app.get("/api/activity/export.csv", dependencies=[Depends(require_auth)])
async def api_activity_export_csv(day: str = "") -> Response:
    data = await api_activity_summary(day=day)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Date", "Staff", "PC", "First Active", "Last Active", "Active Min", "Productive Min", "Unproductive Min", "Idle Min", "Productivity %", "Top App"])
    for s in data["staff"]:
        w.writerow([
            data["day"], s["username"], s["hostname"], s["first_seen"], s["last_seen"],
            round(s["active_sec"] / 60, 1), round(s["productive_sec"] / 60, 1),
            round(s["unproductive_sec"] / 60, 1), round(s["idle_sec"] / 60, 1),
            s["productivity_pct"], s["top_app"],
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="csi-watchtower-attendance-{data["day"]}.csv"'},
    )


@app.get("/api/screenshots", dependencies=[Depends(require_auth)])
async def api_list_screenshots() -> dict[str, Any]:
    with _db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT id, endpoint_id, hostname, username, active_app, window_title, size_bytes, ts FROM screenshots ORDER BY ts DESC LIMIT 60").fetchall()]
    return {"status": "ok", "storage_dir": str(SCREENSHOT_DIR), "screenshots": rows}


@app.get("/api/screenshots/{sid}/image", dependencies=[Depends(require_auth)])
async def api_get_screenshot_image(sid: str):
    if not re.match(r"^ss_[a-f0-9]{12}$", sid):
        raise HTTPException(status_code=400, detail="Invalid screenshot ID")
    with _db() as conn:
        row = conn.execute("SELECT file_path FROM screenshots WHERE id = ?", (sid,)).fetchone()
    if not row or not Path(row["file_path"]).exists():
        raise HTTPException(status_code=404, detail="Screenshot not found")
    fp = Path(row["file_path"])
    ext = fp.suffix.lower()
    mtype = "image/webp" if ext == ".webp" else ("image/png" if ext == ".png" else "image/jpeg")
    return FileResponse(str(fp), media_type=mtype)


@app.get("/api/network/overview", dependencies=[Depends(require_auth)])
async def api_network_overview() -> dict[str, Any]:
    conns = _get_connectors()
    nax_res, ag_res = await asyncio.gather(
        netalertx_devices(conns["netalertx"]),
        adguard_summary(conns["adguard"]),
    )
    now = _utc_now()
    with _db() as conn:
        # Remove non-office Docker bridge / WAN rows from lan_devices
        for row in conn.execute("SELECT mac, ip FROM lan_devices").fetchall():
            if row["ip"] and not _is_office_lan_ip(row["ip"]):
                conn.execute("DELETE FROM lan_devices WHERE mac = ?", (row["mac"],))
        for d in nax_res.get("devices") or []:
            if not d.get("mac"):
                continue
            auto_trust = 1 if str(d.get("name") or "").lower() in ("_gateway", "gateway") or str(d.get("ip") or "").endswith(".1") else 0
            conn.execute(
                """
                INSERT INTO lan_devices (mac, ip, hostname, vendor, trusted, source, online, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    ip=excluded.ip, online=excluded.online, last_seen_at=excluded.last_seen_at,
                    hostname=CASE
                        WHEN excluded.hostname!='' AND excluded.hostname!=excluded.ip AND lower(excluded.hostname) NOT IN ('(name not found)', '(unknown)', 'unknown')
                        THEN excluded.hostname
                        WHEN lan_devices.hostname='' OR lan_devices.hostname=lan_devices.ip OR lower(lan_devices.hostname) IN ('(name not found)', '(unknown)', 'unknown')
                        THEN excluded.hostname
                        ELSE lan_devices.hostname
                    END,
                    vendor=CASE
                        WHEN excluded.vendor!='' AND excluded.vendor!='LAN Device' THEN excluded.vendor
                        WHEN lan_devices.vendor='' OR lan_devices.vendor='LAN Device' THEN excluded.vendor
                        ELSE lan_devices.vendor
                    END
                """,
                (d["mac"], d["ip"], d["name"], d.get("vendor", ""), auto_trust, d.get("source", "arp"), 1 if d.get("online") else 0, now, now),
            )
        devs = [dict(r) for r in conn.execute("SELECT * FROM lan_devices ORDER BY trusted ASC, online DESC, last_seen_at DESC").fetchall()]
    return {
        "status": "ok",
        "source": nax_res.get("source", "host_arp"),
        "netalertx_note": nax_res.get("error", ""),
        "devices": devs,
        "adguard": ag_res,
    }


@app.post("/api/network/devices/{mac}/trust", dependencies=[Depends(require_auth)])
async def api_network_trust_device(mac: str, req: LanTrustRequest) -> dict[str, Any]:
    clean = mac.strip().lower()
    with _db() as conn:
        conn.execute("UPDATE lan_devices SET trusted = ?, notes = ? WHERE mac = ?", (1 if req.trusted else 0, req.notes.strip()[:200], clean))
    _log_audit(AUTH_USER, "trust_lan_device" if req.trusted else "untrust_lan_device", clean, req.notes)
    return {"status": "ok", "mac": clean, "trusted": req.trusted}


@app.post("/api/adguard/policy", dependencies=[Depends(require_auth)])
async def api_adguard_policy(req: AdGuardPolicyRequest) -> dict[str, Any]:
    conns = _get_connectors()
    try:
        res = await adguard_toggle_policy(conns["adguard"], req.action, req.enabled, req.services)
        detail = f"services={','.join(req.services)}" if req.action == "blocked_services" else f"enabled={req.enabled}"
        _log_audit(AUTH_USER, f"adguard_{req.action}", "adguard_home", detail)
        return res
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/wazuh/overview", dependencies=[Depends(require_auth)])
async def api_wazuh_overview() -> dict[str, Any]:
    conns = _get_connectors()
    return await wazuh_summary(conns["wazuh"])


@app.get("/api/dlp/events", dependencies=[Depends(require_auth)])
async def api_dlp_events() -> dict[str, Any]:
    with _db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM dlp_events ORDER BY ts DESC LIMIT 80").fetchall()]
    for r in rows:
        r["details"] = json.loads(r.pop("details_json", "{}") or "{}")
    return {"status": "ok", "events": rows}


@app.post("/api/dlp/events/{ev_id}/ack", dependencies=[Depends(require_auth)])
async def api_dlp_ack(ev_id: int) -> dict[str, Any]:
    with _db() as conn:
        conn.execute("UPDATE dlp_events SET acknowledged = 1 WHERE id = ?", (ev_id,))
    return {"status": "ok"}


@app.post("/api/dlp/events/ack-all", dependencies=[Depends(require_auth)])
async def api_dlp_ack_all(severity: str = "all") -> dict[str, Any]:
    sev = (severity or "all").strip().lower()
    with _db() as conn:
        if sev and sev != "all":
            cur = conn.execute("UPDATE dlp_events SET acknowledged = 1 WHERE acknowledged = 0 AND severity = ?", (sev,))
        else:
            cur = conn.execute("UPDATE dlp_events SET acknowledged = 1 WHERE acknowledged = 0")
        acked = cur.rowcount or 0
    _log_audit(AUTH_USER, "dlp_ack_all", sev, f"acked={acked}")
    return {"status": "ok", "acked": acked}


@app.post("/api/ai/explain", dependencies=[Depends(require_auth)])
async def api_ai_explain(req: AiExplainRequest) -> dict[str, Any]:
    conns = _get_connectors()
    prompt = (
        f"You are CSI WatchTower Security & IT Operations Copilot. "
        f"Explain the following {req.context_type} concisely in 4 short bullet points "
        f"(1. What happened, 2. Risk level, 3. Likely cause, 4. Recommended immediate action):\n\n{req.text}"
    )
    try:
        return await ollama_explain(conns["ollama"], prompt)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/policies", dependencies=[Depends(require_auth)])
async def api_get_policies() -> dict[str, Any]:
    with _db() as conn:
        pols = [dict(r) for r in conn.execute("SELECT * FROM policies ORDER BY group_name").fetchall()]
        rules = [dict(r) for r in conn.execute("SELECT * FROM app_rules ORDER BY category, pattern").fetchall()]
    for p in pols:
        p["watched_folders"] = json.loads(p.pop("watched_folders_json", "[]") or "[]")
    return {"status": "ok", "policies": pols, "app_rules": rules, "agent_key": _get_agent_key()}


@app.post("/api/policies", dependencies=[Depends(require_auth)])
async def api_save_policy(req: PolicyUpdateRequest) -> dict[str, Any]:
    with _db() as conn:
        conn.execute(
            """
            INSERT INTO policies (group_name, work_start, work_end, screenshots_enabled, screenshot_interval_min, privacy_keywords, usb_policy, watched_folders_json, retention_days)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(group_name) DO UPDATE SET
                work_start=excluded.work_start, work_end=excluded.work_end,
                screenshots_enabled=excluded.screenshots_enabled, screenshot_interval_min=excluded.screenshot_interval_min,
                privacy_keywords=excluded.privacy_keywords, usb_policy=excluded.usb_policy,
                watched_folders_json=excluded.watched_folders_json, retention_days=excluded.retention_days
            """,
            (
                req.group_name.strip() or "default", req.work_start, req.work_end,
                1 if req.screenshots_enabled else 0, req.screenshot_interval_min,
                req.privacy_keywords.strip(), req.usb_policy,
                json.dumps([x.strip() for x in req.watched_folders if x.strip()]),
                req.retention_days,
            ),
        )
    _log_audit(AUTH_USER, "save_policy", req.group_name, f"usb={req.usb_policy}, ss={req.screenshots_enabled}")
    return {"status": "ok"}


@app.post("/api/app-rules", dependencies=[Depends(require_auth)])
async def api_add_app_rule(req: AppRuleRequest) -> dict[str, Any]:
    with _db() as conn:
        conn.execute(
            "INSERT INTO app_rules (pattern, match_type, category) VALUES (?, ?, ?) "
            "ON CONFLICT(pattern, match_type) DO UPDATE SET category = excluded.category",
            (req.pattern.strip().lower(), req.match_type, req.category),
        )
    return {"status": "ok"}


@app.delete("/api/app-rules/{rid}", dependencies=[Depends(require_auth)])
async def api_delete_app_rule(rid: int) -> dict[str, Any]:
    with _db() as conn:
        conn.execute("DELETE FROM app_rules WHERE id = ?", (rid,))
    return {"status": "ok"}


SECRET_CFG_KEYS = {"password", "api_password", "indexer_password", "registration_password", "api_token", "app_token", "user_token", "telegram_bot_token"}
MASK_SENTINEL = "••••••••"


@app.get("/api/connectors", dependencies=[Depends(require_auth)])
async def api_get_connectors() -> dict[str, Any]:
    raw = _get_connectors()
    masked: dict[str, dict[str, Any]] = {}
    for name, cfg in raw.items():
        c = dict(cfg)
        for k in SECRET_CFG_KEYS:
            if k in c and str(c[k] or "").strip():
                c[k] = MASK_SENTINEL
        masked[name] = c
    return {"status": "ok", "connectors": masked}


@app.post("/api/connectors", dependencies=[Depends(require_auth)])
async def api_save_connector(req: ConnectorUpdateRequest) -> dict[str, Any]:
    if req.name not in DEFAULT_CONNECTORS:
        raise HTTPException(status_code=400, detail=f"Unknown connector: {req.name}")
    merged = dict(_get_connectors().get(req.name, {}))
    for k, v in req.config.items():
        if k in SECRET_CFG_KEYS and (v == MASK_SENTINEL or (v == "" and merged.get(k))):
            continue
        merged[k] = v
    _save_connector(req.name, merged)
    safe_keys = [f"{k}={v}" for k, v in req.config.items() if k not in SECRET_CFG_KEYS and str(v or "").strip()]
    _log_audit(AUTH_USER, "save_connector", req.name, ", ".join(safe_keys)[:240] or "Updated connector settings")
    return {"status": "ok", "name": req.name}


@app.get("/api/audit", dependencies=[Depends(require_auth)])
async def api_get_audit() -> dict[str, Any]:
    with _db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50").fetchall()]
    return {"status": "ok", "audit": rows}


@app.get("/api/backup/db", dependencies=[Depends(require_auth)])
async def api_backup_db() -> Response:
    """Create a safe online SQLite backup snapshot of watchtower.db and return as download."""
    import tempfile
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
        tmp_path = Path(tf.name)
    try:
        src = sqlite3.connect(str(DB_PATH))
        dst = sqlite3.connect(str(tmp_path))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        raw = tmp_path.read_bytes()
    finally:
        tmp_path.unlink(missing_ok=True)
    _log_audit(AUTH_USER, "backup_db", "watchtower.db", f"size={len(raw)}")
    return Response(
        content=raw,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="csi-watchtower-backup-{ts}.db"'},
    )


@app.get("/api/agent/download/watchtower_bridge.py")
async def api_download_agent_script(request: Request, key: str = "") -> Response:
    if AUTH_PASSWORD and not _is_authenticated(request):
        expected = _get_agent_key()
        if not key or not hmac.compare_digest(key.strip(), expected):
            raise HTTPException(status_code=401, detail="Valid key or admin login required")
    if not AGENT_SCRIPT_PATH.exists():
        raise HTTPException(status_code=404, detail="Agent script not found on server")
    return Response(
        content=AGENT_SCRIPT_PATH.read_text(encoding="utf-8"),
        media_type="text/x-python",
        headers={"Content-Disposition": 'attachment; filename="watchtower_bridge.py"'},
    )


def _build_bootstrap_manifest(request: Request, full_bundle: bool = True, include_aw: bool = False) -> dict[str, Any]:
    server_url = str(request.base_url).rstrip("/")
    host = request.url.hostname or "127.0.0.1"
    conns = _get_connectors()

    def _publicize(u: str) -> str:
        raw = (u or "").strip().rstrip("/")
        if not raw:
            return ""
        return raw.replace("127.0.0.1", host).replace("localhost", host)

    waz_cfg = conns.get("wazuh") or {}
    mesh_cfg = conns.get("meshcentral") or {}
    glpi_cfg = conns.get("glpi") or {}
    ag_cfg = conns.get("adguard") or {}

    return {
        "status": "ok",
        "version": APP_VERSION,
        "server_url": server_url,
        "server_host": host,
        "full_bundle": full_bundle,
        "wazuh": {
            "enabled": bool(full_bundle and (waz_cfg.get("manager_url") or waz_cfg.get("indexer_url"))),
            "manager_host": host,
            "port": 1514,
            "reg_port": 1515,
            "registration_password": str(waz_cfg.get("registration_password") or "").strip(),
        },
        "meshcentral": {
            "enabled": bool(full_bundle and (mesh_cfg.get("public_url") or mesh_cfg.get("url")) and mesh_cfg.get("mesh_group_id")),
            "public_url": _publicize(mesh_cfg.get("public_url") or mesh_cfg.get("url") or ""),
            "mesh_group_id": str(mesh_cfg.get("mesh_group_id") or "").strip(),
        },
        "glpi": {
            "enabled": bool(full_bundle and glpi_cfg.get("url")),
            "server_url": _publicize(glpi_cfg.get("url") or ""),
        },
        "activitywatch": {
            "enabled": bool(full_bundle or include_aw),
        },
        "adguard": {
            "enabled": bool(ag_cfg.get("url")),
            "dns_ip": host,
        },
    }


@app.get("/api/agent/bootstrap")
async def api_agent_bootstrap(
    request: Request,
    key: str = "",
    full_bundle: bool = True,
    x_watchtower_agent_key: str | None = Header(default=None),
) -> dict[str, Any]:
    expected = _get_agent_key()
    provided = (x_watchtower_agent_key or key or "").strip()
    if not _is_authenticated(request):
        if not provided or not hmac.compare_digest(provided, expected):
            raise HTTPException(status_code=401, detail="Valid X-WatchTower-Agent-Key or key query param required")
    return _build_bootstrap_manifest(request, full_bundle=full_bundle, include_aw=full_bundle)


@app.get("/api/agent/installer/{platform_id}")
async def api_download_one_click_installer(
    platform_id: str,
    request: Request,
    include_aw: bool = False,
    full_bundle: bool = True,
    key: str = "",
) -> Response:
    expected = _get_agent_key()
    if AUTH_PASSWORD and not _is_authenticated(request):
        if not key or not hmac.compare_digest(key.strip(), expected):
            raise HTTPException(status_code=401, detail="Valid key or admin login required")
    server_url = str(request.base_url).rstrip("/")
    pid = platform_id.strip().lower()
    bundle = _build_bootstrap_manifest(request, full_bundle=full_bundle, include_aw=include_aw) if (full_bundle or include_aw) else {}

    if pid == "linux-deb":
        if not AGENT_SCRIPT_PATH.exists():
            raise HTTPException(status_code=404, detail="Agent script missing on server")
        deb_bytes = build_linux_deb(
            server_url=server_url,
            agent_key=expected,
            agent_py_bytes=AGENT_SCRIPT_PATH.read_bytes(),
            version=APP_VERSION,
            include_aw=include_aw,
            bundle=bundle,
        )
        return Response(
            content=deb_bytes,
            media_type="application/vnd.debian.binary-package",
            headers={"Content-Disposition": f'attachment; filename="csi-watchtower-agent_{APP_VERSION}_all.deb"'},
        )
    if pid == "windows":
        bat = build_windows_bat(server_url=server_url, agent_key=expected, include_aw=include_aw, bundle=bundle)
        return Response(
            content=bat.encode("utf-8"),
            media_type="application/octet-stream",
            headers={"Content-Disposition": 'attachment; filename="CSI-WatchTower-Agent-Setup.bat"'},
        )
    if pid == "macos":
        cmd = build_macos_command(server_url=server_url, agent_key=expected, include_aw=include_aw or full_bundle)
        return Response(
            content=cmd.encode("utf-8"),
            media_type="application/octet-stream",
            headers={"Content-Disposition": 'attachment; filename="CSI-WatchTower-Agent-Setup.command"'},
        )
    raise HTTPException(status_code=400, detail="Supported installers: linux-deb, windows, macos")


@app.get("/api/agent/harden/linux")
async def api_harden_linux_script(request: Request, key: str = "") -> PlainTextResponse:
    expected = _get_agent_key()
    if AUTH_PASSWORD and not _is_authenticated(request):
        if not key or not hmac.compare_digest(key.strip(), expected):
            raise HTTPException(status_code=401, detail="Valid key or admin login required")
    lan_host = request.url.hostname or "192.168.1.1"
    lan_prefix = ".".join(lan_host.split(".")[:3]) + ".0/24" if re.match(r"^\d+\.\d+\.\d+\.\d+$", lan_host) else "192.168.1.0/24"
    script = f"""#!/usr/bin/env bash
# CSI WatchTower — 1-Click Linux Endpoint CIS Security Hardening Script (Desktop-Safe)
# Brings Ubuntu / Debian / Linux Mint endpoints to the CSI CIS Security Baseline:
#   UFW Firewall + Fail2Ban + ClamAV + Auditd (CIS rules) + Unattended Security Updates
#   + Kernel/Sysctl Network Hardening + Modprobe + Journald + Cron + Login Policy
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: Please run as root (curl -fsSL ... | sudo bash)"
  exit 1
fi

echo "======================================================================"
echo "  CSI WatchTower — Endpoint CIS Security Hardening (Desktop-Safe)"
echo "======================================================================"

echo "[1/8] Installing security packages (ufw, fail2ban, clamav, auditd, unattended-upgrades)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ufw fail2ban clamav clamav-freshclam auditd audispd-plugins unattended-upgrades rsyslog systemd-timesyncd >/dev/null
apt-get purge -y -qq telnet inetutils-telnet 2>/dev/null || true

echo "[2/8] Configuring UFW Firewall (Deny Incoming, Allow Outgoing, LAN SSH/KVM/RustDesk)..."
ufw --force default deny incoming >/dev/null
ufw --force default allow outgoing >/dev/null
ufw allow from {lan_prefix} to any port 22 proto tcp comment 'Office LAN SSH' >/dev/null
ufw allow from {lan_prefix} to any port 24800 proto tcp comment 'Barrier KVM LAN TCP' >/dev/null
ufw allow from {lan_prefix} to any port 24800 proto udp comment 'Barrier KVM LAN UDP' >/dev/null
ufw allow from {lan_prefix} to any port 21115:21119 proto tcp comment 'RustDesk LAN TCP' >/dev/null
ufw allow from {lan_prefix} to any port 21116 proto udp comment 'RustDesk LAN UDP' >/dev/null
ufw --force enable >/dev/null

echo "[3/8] Enabling Fail2Ban, ClamAV Freshclam, AppArmor & Unattended Security Updates..."
systemctl enable --now fail2ban 2>/dev/null || true
systemctl enable --now clamav-freshclam 2>/dev/null || true
systemctl enable --now apparmor 2>/dev/null || true
systemctl enable --now unattended-upgrades 2>/dev/null || true
systemctl enable --now systemd-timesyncd 2>/dev/null || true

echo "[4/8] Applying CIS Kernel & Network Sysctl Hardening..."
cat > /etc/sysctl.d/99-csi-cis-hardening.conf <<'SYSCTL'
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv4.tcp_syncookies = 1
SYSCTL
sysctl --system >/dev/null 2>&1 || true

echo "[5/8] Disabling unused legacy filesystems & network protocols..."
cat > /etc/modprobe.d/csi-cis-hardening.conf <<'MODPROBE'
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install udf /bin/true
install dccp /bin/true
install sctp /bin/true
install rds /bin/true
install tipc /bin/true
MODPROBE

echo "[6/8] Configuring Auditd CIS Rules & Persistent Compressed Journald..."
mkdir -p /etc/audit/rules.d
if [ -f /etc/audit/auditd.conf ]; then
  sed -i 's/^max_log_file_action.*/max_log_file_action = keep_logs/' /etc/audit/auditd.conf || true
fi
cat > /etc/audit/rules.d/99-csi-cis.rules <<'AUDIT'
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex -S settimeofday -S stime -k time-change
-a always,exit -F arch=b64 -S clock_settime -k time-change
-a always,exit -F arch=b32 -S clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-w /etc/apparmor/ -p wa -k MAC-policy
-w /etc/apparmor.d/ -p wa -k MAC-policy
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/log/tallylog -p wa -k logins
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k logins
-w /var/log/btmp -p wa -k logins
-a always,exit -F arch=b64 -S chmod -S fchmod -S fchmodat -F auid>=1000 -F auid!=4294967295 -k perm_mod
-a always,exit -F arch=b64 -S chown -S fchown -S fchownat -S lchown -F auid>=1000 -F auid!=4294967295 -k perm_mod
-a always,exit -F arch=b64 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -F arch=b64 -S creat -S open -S openat -S truncate -S ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=4294967295 -k access
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=4294967295 -k mounts
-a always,exit -F arch=b64 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=4294967295 -k delete
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b64 -S init_module -S delete_module -k modules
AUDIT
systemctl enable --now auditd 2>/dev/null || true
augenrules --load >/dev/null 2>&1 || true

mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/99-csi-cis.conf <<'JRNL'
[Journal]
ForwardToSyslog=yes
Compress=yes
Storage=persistent
JRNL
systemctl restart systemd-journald rsyslog 2>/dev/null || true

echo "[7/8] Hardening Cron, Bootloader, /dev/shm & Password Aging Policies..."
for p in /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
  [ -e "$p" ] && chown root:root "$p" && chmod og-rwx "$p"
done
rm -f /etc/cron.deny /etc/at.deny
touch /etc/cron.allow /etc/at.allow && chmod og-rwx /etc/cron.allow /etc/at.allow && chown root:root /etc/cron.allow /etc/at.allow
[ -f /boot/grub/grub.cfg ] && chmod og-rwx /boot/grub/grub.cfg || true

sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t365/' /etc/login.defs || true
sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS\t7/' /etc/login.defs || true
useradd -D -f 30 2>/dev/null || true

if ! grep -q '/dev/shm' /etc/fstab; then
  echo 'tmpfs /dev/shm tmpfs defaults,noexec,nodev,nosuid 0 0' >> /etc/fstab
fi
mount -o remount,noexec,nodev,nosuid /dev/shm 2>/dev/null || true

echo "[8/8] Triggering fresh Wazuh SIEM SCA compliance scan..."
if systemctl list-unit-files | grep -q wazuh-agent; then
  systemctl restart wazuh-agent 2>/dev/null || true
fi

echo ""
echo "======================================================================"
echo "  CSI Endpoint Security Hardening COMPLETE!"
echo "  UFW      : $(ufw status | head -n 1)"
echo "  Fail2Ban : $(systemctl is-active fail2ban 2>/dev/null || true)"
echo "  ClamAV   : $(systemctl is-active clamav-freshclam 2>/dev/null || true)"
echo "  Auditd   : $(systemctl is-active auditd 2>/dev/null || true)"
echo "  Wazuh    : $(systemctl is-active wazuh-agent 2>/dev/null || true)"
echo "  Wait ~60s then check Wazuh SCA score (expected jump: 45% -> ~75%+)!"
echo "======================================================================"
"""
    return PlainTextResponse(script)


@app.get("/api/agent/version")
async def api_agent_version(
    request: Request,
    key: str = "",
    x_watchtower_agent_key: str = Header(default=""),
) -> dict[str, Any]:
    expected = _get_agent_key()
    supplied = (x_watchtower_agent_key or key).strip()
    if AUTH_PASSWORD and not _is_authenticated(request):
        if not supplied or not hmac.compare_digest(supplied, expected):
            raise HTTPException(status_code=401, detail="Valid agent key required")
    agent_file = BASE_DIR.parent / "agent" / "watchtower_bridge.py"
    if not agent_file.is_file():
        raise HTTPException(status_code=404, detail="Agent script not found")
    raw = agent_file.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    m = re.search(r'^AGENT_VERSION\s*=\s*"([^"]+)"', raw.decode("utf-8", errors="ignore"), re.M)
    ver = m.group(1) if m else APP_VERSION
    return {"status": "ok", "version": ver, "sha256": sha}


@app.get("/api/agent/download/velociraptor_client.yaml")
async def api_download_velociraptor_cfg(
    request: Request,
    key: str = "",
    x_watchtower_agent_key: str = Header(default=""),
) -> PlainTextResponse:
    expected = _get_agent_key()
    supplied = (x_watchtower_agent_key or key).strip()
    if AUTH_PASSWORD and not _is_authenticated(request):
        if not supplied or not hmac.compare_digest(supplied, expected):
            raise HTTPException(status_code=401, detail="Valid agent key required")
    cfg_path = Path(os.getenv("VELOCIRAPTOR_CLIENT_CONFIG", "/host_sec/velociraptor/client.config.yaml"))
    if not cfg_path.is_file():
        raise HTTPException(status_code=404, detail="Velociraptor client.config.yaml not mounted")
    return PlainTextResponse(cfg_path.read_text(encoding="utf-8"))


@app.get("/api/onboarding/script")
async def api_onboarding_script(
    request: Request,
    os_type: str = "linux",
    key: str = "",
    include_aw: bool = False,
    full_bundle: bool = True,
) -> PlainTextResponse:
    expected = _get_agent_key()
    if AUTH_PASSWORD and not _is_authenticated(request):
        if not key or not hmac.compare_digest(key.strip(), expected):
            raise HTTPException(status_code=401, detail="Valid key or admin login required")
    server_url = str(request.base_url).rstrip("/")
    os_norm = os_type.strip().lower()
    dl_url = f"{server_url}/api/agent/download/watchtower_bridge.py?key={expected}"
    bundle = _build_bootstrap_manifest(request, full_bundle=full_bundle, include_aw=include_aw) if (full_bundle or include_aw) else {}
    waz = bundle.get("wazuh") or {}
    mesh = bundle.get("meshcentral") or {}
    glpi = bundle.get("glpi") or {}

    if os_norm == "windows":
        win_extra = []
        if waz.get("enabled") and waz.get("manager_host"):
            wh = waz["manager_host"]
            wpass = waz.get("registration_password", "")
            wpass_arg = f' WAZUH_REGISTRATION_PASSWORD=`"{wpass}`"' if wpass else ""
            win_extra.append(f"""
Write-Host "[CSI WatchTower] Installing & enrolling Wazuh SIEM Agent -> {wh} ..." -ForegroundColor Cyan
try {{
    if (-not (Get-Service WazuhSvc -ErrorAction SilentlyContinue)) {{
        $WazMsi = "$env:TEMP\\wazuh-agent.msi"
        Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi" -OutFile $WazMsi -UseBasicParsing
        Start-Process msiexec.exe -Wait -ArgumentList "/i `"$WazMsi`" /q WAZUH_MANAGER=`"{wh}`"{wpass_arg}"
        Start-Service WazuhSvc -ErrorAction SilentlyContinue
        Remove-Item $WazMsi -Force -ErrorAction SilentlyContinue
    }}
}} catch {{ Write-Host "  (Wazuh skipped: $_)" -ForegroundColor Yellow }}""")
        if mesh.get("enabled") and mesh.get("public_url") and mesh.get("mesh_group_id"):
            mu, mg = mesh["public_url"].rstrip("/"), mesh["mesh_group_id"]
            win_extra.append(f"""
Write-Host "[CSI WatchTower] Installing MeshCentral Agent -> {mu} ..." -ForegroundColor Cyan
try {{
    if (-not (Get-Service "Mesh Agent" -ErrorAction SilentlyContinue)) {{
        $MeshExe = "$env:TEMP\\meshagent64.exe"
        $MeshUrl = '{mu}/meshagents?id=4&meshid={mg}&installflags=0'
        Invoke-WebRequest -Uri $MeshUrl -OutFile $MeshExe -UseBasicParsing
        Start-Process -FilePath $MeshExe -Wait -ArgumentList "-fullinstall"
        Remove-Item $MeshExe -Force -ErrorAction SilentlyContinue
    }}
}} catch {{ Write-Host "  (MeshAgent skipped: $_)" -ForegroundColor Yellow }}""")
        if glpi.get("enabled") and glpi.get("server_url"):
            gu = glpi["server_url"].rstrip("/")
            win_extra.append(f"""
Write-Host "[CSI WatchTower] Installing GLPI Agent -> {gu} ..." -ForegroundColor Cyan
try {{
    if (-not (Get-Service glpi-agent -ErrorAction SilentlyContinue)) {{
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/glpi-project/glpi-agent/releases/latest"
        $msiUrl = ($rel.assets | Where-Object {{ $_.name -match "x64\\.msi$" }} | Select-Object -First 1).browser_download_url
        if ($msiUrl) {{
            $GlpiMsi = "$env:TEMP\\glpi-agent.msi"
            Invoke-WebRequest -Uri $msiUrl -OutFile $GlpiMsi -UseBasicParsing
            Start-Process msiexec.exe -Wait -ArgumentList "/i `"$GlpiMsi`" /quiet RUNNOW=1 SERVER=`"{gu}/`""
            Remove-Item $GlpiMsi -Force -ErrorAction SilentlyContinue
        }}
    }}
}} catch {{ Write-Host "  (GLPI skipped: $_)" -ForegroundColor Yellow }}""")
        if include_aw or (bundle.get("activitywatch") or {}).get("enabled"):
            win_extra.append("""
Write-Host "[CSI WatchTower] Installing ActivityWatch companion..." -ForegroundColor Cyan
try { winget install --id ActivityWatch.ActivityWatch -e --silent --accept-package-agreements --accept-source-agreements | Out-Null } catch {}""")
        win_extra_str = "\n".join(win_extra)

        script = f"""# CSI WatchTower v{APP_VERSION} Unified Client Installer (Windows PowerShell — Run as Administrator)
$ErrorActionPreference = "Stop"
$InstallDir = "C:\\ProgramData\\CSI-WatchTower-Agent"
$ServerUrl  = "{server_url}"
$AgentKey   = "{expected}"
$DownloadUrl = "{dl_url}"

Write-Host "[CSI WatchTower] Installing Upper-Layer Client Bridge Agent into $InstallDir ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Invoke-WebRequest -Uri $DownloadUrl -OutFile "$InstallDir\\watchtower_bridge.py" -UseBasicParsing

$Py = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
if (-not $Py) {{ $Py = (Get-Command py -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source) }}
if (-not $Py) {{
    Write-Host "Installing Python 3.12 via winget..." -ForegroundColor Yellow
    winget install --id Python.Python.3.12 -e --silent --accept-package-agreements --accept-source-agreements
    $env:Path = [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
    $Py = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
}}
if (-not $Py) {{
    Write-Host "ERROR: Python 3.10+ not found. Install Python from https://www.python.org/downloads/ (check 'Add to PATH') and re-run." -ForegroundColor Red
    exit 1
}}

Write-Host "[CSI WatchTower] Installing Python dependencies (psutil, httpx)..." -ForegroundColor Cyan
& $Py -m pip install --quiet --upgrade psutil httpx
{win_extra_str}

$Runner = @"
`$env:WATCHTOWER_SERVER = "$ServerUrl"
`$env:WATCHTOWER_AGENT_KEY = "$AgentKey"
& "$Py" "$InstallDir\\watchtower_bridge.py" --interval 30
"@
Set-Content -Path "$InstallDir\\run_agent.ps1" -Value $Runner -Encoding UTF8

$TaskName = "CSI-WatchTower-Agent"
$Action   = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$InstallDir\\run_agent.ps1`""
$Trigger1 = New-ScheduledTaskTrigger -AtStartup
$Trigger2 = New-ScheduledTaskTrigger -AtLogOn
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger @($Trigger1, $Trigger2) -Settings $Settings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "[CSI WatchTower] Installed & started Scheduled Task '$TaskName'!" -ForegroundColor Green
Write-Host "  Verify in WatchTower UI: $ServerUrl (Tab 3: Endpoints)" -ForegroundColor Green
Write-Host "  Uninstall: Unregister-ScheduledTask -TaskName '$TaskName' -Confirm:`$false; Remove-Item -Recurse -Force '$InstallDir'" -ForegroundColor Gray
"""
    elif os_norm == "macos":
        script = f"""#!/usr/bin/env bash
# CSI WatchTower Upper-Layer Client Agent Installer (macOS LaunchAgent)
set -euo pipefail

INSTALL_DIR="$HOME/.csi-watchtower-agent"
PLIST="$HOME/Library/LaunchAgents/com.cyberspaceinfocom.watchtower.plist"
SERVER_URL="{server_url}"
AGENT_KEY="{expected}"
DOWNLOAD_URL="{dl_url}"

echo "[CSI WatchTower] Installing agent into $INSTALL_DIR ..."
mkdir -p "$INSTALL_DIR" "$HOME/Library/LaunchAgents"
curl -fsSL "$DOWNLOAD_URL" -o "$INSTALL_DIR/watchtower_bridge.py"
chmod +x "$INSTALL_DIR/watchtower_bridge.py"

python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade psutil httpx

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
echo "[CSI WatchTower] Installed & running via LaunchAgent!"
echo "  Verify in WatchTower UI: $SERVER_URL (Tab 3: Endpoints)"
echo "  Uninstall: launchctl unload '$PLIST' && rm -rf '$PLIST' '$INSTALL_DIR'"
"""
    else:
        lin_extra = []
        if waz.get("enabled") and waz.get("manager_host"):
            wh = waz["manager_host"]
            wpass = waz.get("registration_password", "")
            wpass_cmd = (
                f"\n  printf '%s' '{wpass}' > /var/ossec/etc/authd.pass && chmod 640 /var/ossec/etc/authd.pass && chown root:wazuh /var/ossec/etc/authd.pass 2>/dev/null || true"
                if wpass else ""
            )
            lin_extra.append(f"""
if command -v apt-get >/dev/null 2>&1; then
  if ! [ -f /var/ossec/bin/wazuh-control ]; then
    echo '[CSI WatchTower] Installing & enrolling Wazuh SIEM Agent -> {wh} ...'
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import 2>/dev/null || true
    chmod 644 /usr/share/keyrings/wazuh.gpg 2>/dev/null || true
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
    apt-get update -qq >/dev/null 2>&1 || true
    WAZUH_MANAGER='{wh}' DEBIAN_FRONTEND=noninteractive apt-get install -y -qq wazuh-agent >/dev/null 2>&1 || true
  fi
  if [ -d /var/ossec/etc ]; then{wpass_cmd}
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable wazuh-agent 2>/dev/null || true
    systemctl restart wazuh-agent 2>/dev/null || true
  fi
fi""")
        if mesh.get("enabled") and mesh.get("public_url") and mesh.get("mesh_group_id"):
            mu, mg = mesh["public_url"].rstrip("/"), mesh["mesh_group_id"]
            lin_extra.append(f"""
if ! [ -f /usr/local/mesh_services/meshagent/meshagent ]; then
  echo '[CSI WatchTower] Installing MeshCentral Agent -> {mu} ...'
  mkdir -p /tmp/csi-mesh && cd /tmp/csi-mesh
  curl -fsSLk '{mu}/meshagents?script=1' -o meshinstall.sh 2>/dev/null && chmod +x meshinstall.sh && ./meshinstall.sh '{mu}' '{mg}' >/dev/null 2>&1 || true
  cd / && rm -rf /tmp/csi-mesh
fi""")
        if glpi.get("enabled") and glpi.get("server_url"):
            gu = glpi["server_url"].rstrip("/")
            lin_extra.append(f"""
if ! command -v glpi-agent >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  echo "[CSI WatchTower] Installing GLPI Agent -> {gu} ..."
  GLPI_DEB="$(curl -fsSL https://api.github.com/repos/glpi-project/glpi-agent/releases/latest 2>/dev/null | grep -oE 'https://[^\"]+glpi-agent_[^\"]+_all\\.deb' | head -n 1 || true)"
  if [ -n "$GLPI_DEB" ]; then
    curl -fsSL "$GLPI_DEB" -o /tmp/glpi-agent.deb && (dpkg -i /tmp/glpi-agent.deb || DEBIAN_FRONTEND=noninteractive apt-get install -y -f -qq) >/dev/null 2>&1 || true
    rm -f /tmp/glpi-agent.deb
    mkdir -p /etc/glpi-agent/conf.d
    echo "server = {gu}/" > /etc/glpi-agent/conf.d/csi-watchtower.cfg
    systemctl enable --now glpi-agent 2>/dev/null || true
  fi
fi""")
        if include_aw or (bundle.get("activitywatch") or {}).get("enabled"):
            lin_extra.append("""
if ! command -v aw-tauri >/dev/null 2>&1 && ! command -v aw-qt >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  echo "[CSI WatchTower] Installing ActivityWatch (.deb)..."
  AW_DEB="$(curl -fsSL https://api.github.com/repos/ActivityWatch/activitywatch/releases/latest 2>/dev/null | grep -oE 'https://[^\"]+linux-x86_64\\.deb' | head -n 1 || true)"
  if [ -n "$AW_DEB" ]; then
    curl -fsSL "$AW_DEB" -o /tmp/activitywatch.deb && (dpkg -i /tmp/activitywatch.deb || DEBIAN_FRONTEND=noninteractive apt-get install -y -f -qq) >/dev/null 2>&1 || true
    rm -f /tmp/activitywatch.deb
    [ -f /usr/share/applications/aw-tauri.desktop ] && cp /usr/share/applications/aw-tauri.desktop /etc/xdg/autostart/ 2>/dev/null || true
  fi
fi""")
        lin_extra_str = "\n".join(lin_extra)

        script = f"""#!/usr/bin/env bash
# CSI WatchTower v{APP_VERSION} Unified Client Installer (Linux systemd — Run with sudo)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (e.g. curl -fsSL ... | sudo bash)"
  exit 1
fi

INSTALL_DIR="/opt/csi-watchtower-agent"
SERVER_URL="{server_url}"
AGENT_KEY="{expected}"
DOWNLOAD_URL="{dl_url}"
HOST_USER="${{SUDO_USER:-$(who 2>/dev/null | awk '$1 != "root" {{print $1; exit}}' || echo root)}}"

echo "[CSI WatchTower] Installing Upper-Layer Client Bridge Agent into $INSTALL_DIR ..."
mkdir -p "$INSTALL_DIR"
curl -fsSL "$DOWNLOAD_URL" -o "$INSTALL_DIR/watchtower_bridge.py"
chmod 755 "$INSTALL_DIR/watchtower_bridge.py"

if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq python3-venv python3-pip smartmontools scrot >/dev/null 2>&1 || true
fi

python3 -m venv --system-site-packages "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade psutil httpx pillow

cat > "$INSTALL_DIR/agent.env" <<ENVEOF
WATCHTOWER_SERVER=$SERVER_URL
WATCHTOWER_AGENT_KEY=$AGENT_KEY
WATCHTOWER_HOST_USER=$HOST_USER
WATCHTOWER_STATE_DIR=$INSTALL_DIR/state
ENVEOF
chmod 600 "$INSTALL_DIR/agent.env"

cat > /etc/systemd/system/csi-watchtower-agent.service <<SVCEOF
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
SVCEOF

systemctl daemon-reload
systemctl enable csi-watchtower-agent
systemctl restart csi-watchtower-agent
{lin_extra_str}
systemctl --no-pager status csi-watchtower-agent | head -n 10
echo ""
echo "[CSI WatchTower] Unified Agent Stack installed & active! Verify at: $SERVER_URL (Tab 3: Endpoints)"
echo "  Logs:      journalctl -u csi-watchtower-agent -f"
echo "  Uninstall: sudo systemctl disable --now csi-watchtower-agent && sudo rm -rf /etc/systemd/system/csi-watchtower-agent.service $INSTALL_DIR"
"""
    return PlainTextResponse(script)


# ---------------------------------------------------------------------------
# CSI WebShield — Centralized Browser Word/URL Filter & Parental Control
# ---------------------------------------------------------------------------


def _get_webshield_config() -> dict[str, Any]:
    raw = _get_setting("webshield_config", "")
    if raw:
        try:
            return normalize_webshield_config(json.loads(raw))
        except Exception:
            pass
    cfg = normalize_webshield_config(None)
    _set_setting("webshield_config", json.dumps(cfg))
    return cfg


def _save_webshield_config(raw: dict[str, Any]) -> dict[str, Any]:
    cfg = normalize_webshield_config(raw)
    _set_setting("webshield_config", json.dumps(cfg))
    return cfg


class WebShieldUpdateRequest(BaseModel):
    enabled: bool = True
    lock_doh: bool = True
    force_safesearch: bool = True
    youtube_restrict: int = Field(default=1, ge=0, le=2)
    blocked_words: list[str] = Field(default_factory=list)
    blocked_urls: list[str] = Field(default_factory=list)
    allow_urls: list[str] = Field(default_factory=list)


class WebShieldPresetRequest(BaseModel):
    preset: str = Field(..., pattern="^(standard_parental|strict_office)$")


@app.get("/api/webshield", dependencies=[Depends(require_auth)])
async def api_get_webshield() -> dict[str, Any]:
    cfg = _get_webshield_config()
    conns = _get_connectors()
    ag_res = await adguard_summary(conns["adguard"])
    with _db() as conn:
        ep_rows = [dict(r) for r in conn.execute("SELECT id, hostname, ip, os, last_seen_at FROM endpoints ORDER BY hostname").fetchall()]
    endpoints = [
        {
            "id": r["id"],
            "hostname": r["hostname"],
            "ip": r["ip"],
            "os": r["os"],
            "online": _endpoint_online(r["last_seen_at"]),
        }
        for r in ep_rows
    ]
    return {
        "status": "ok",
        "config": cfg,
        "adguard": ag_res,
        "endpoints": endpoints,
        "firefox_rule_count": len((build_firefox_policy(cfg).get("policies") or {}).get("WebsiteFilter", {}).get("Block", [])),
        "chromium_rule_count": len(build_chromium_policy(cfg).get("URLBlocklist", [])),
        "category_packs": [
            {"id": pid, "title": p["title"], "words_count": len(p.get("words") or []), "urls_count": len(p.get("urls") or [])}
            for pid, p in WEBSHIELD_PACKS.items()
        ],
        "recommended_adguard_lists": WEBSHIELD_ADGUARD_LISTS,
    }


@app.put("/api/webshield", dependencies=[Depends(require_auth)])
async def api_update_webshield(req: WebShieldUpdateRequest) -> dict[str, Any]:
    cfg = _save_webshield_config(req.model_dump())
    _log_audit(
        AUTH_USER,
        "webshield_update",
        "webshield",
        f"enabled={cfg['enabled']} words={len(cfg['blocked_words'])} urls={len(cfg['blocked_urls'])} rev={cfg['revision']}",
    )
    return {"status": "ok", "config": cfg}


@app.post("/api/webshield/preset", dependencies=[Depends(require_auth)])
async def api_webshield_preset(req: WebShieldPresetRequest) -> dict[str, Any]:
    preset_cfg = WEBSHIELD_PRESETS.get(req.preset)
    if not preset_cfg:
        raise HTTPException(status_code=400, detail="Unknown preset")
    cfg = _save_webshield_config(preset_cfg)
    _log_audit(AUTH_USER, "webshield_preset", req.preset, f"rev={cfg['revision']}")
    return {"status": "ok", "config": cfg}


@app.get("/api/webshield/script/linux", dependencies=[Depends(require_auth)])
async def api_webshield_linux_script() -> PlainTextResponse:
    cfg = _get_webshield_config()
    return PlainTextResponse(
        build_webshield_linux_script(cfg),
        headers={"Content-Disposition": 'inline; filename="csi-webshield-linux.sh"'},
    )


@app.get("/api/webshield/script/windows", dependencies=[Depends(require_auth)])
async def api_webshield_windows_script() -> PlainTextResponse:
    cfg = _get_webshield_config()
    return PlainTextResponse(
        build_webshield_windows_script(cfg),
        headers={"Content-Disposition": 'inline; filename="csi-webshield-windows.ps1"'},
    )


@app.get("/api/webshield/script/macos", dependencies=[Depends(require_auth)])
async def api_webshield_macos_script() -> PlainTextResponse:
    cfg = _get_webshield_config()
    return PlainTextResponse(
        build_webshield_macos_script(cfg),
        headers={"Content-Disposition": 'inline; filename="csi-webshield-macos.sh"'},
    )


class WebShieldPackRequest(BaseModel):
    pack_id: str = Field(..., min_length=1, max_length=64)


class WebShieldImportUrlRequest(BaseModel):
    url: str = Field(..., min_length=8, max_length=500)
    name: str = Field(default="CSI Custom List", max_length=120)
    target: str = Field(default="adguard", pattern="^(adguard|browser_words|browser_urls)$")


@app.post("/api/webshield/pack", dependencies=[Depends(require_auth)])
async def api_webshield_apply_pack(req: WebShieldPackRequest) -> dict[str, Any]:
    pack = WEBSHIELD_PACKS.get(req.pack_id)
    if not pack:
        raise HTTPException(status_code=404, detail="Unknown category pack")
    cfg = _get_webshield_config()
    cfg["blocked_words"] = list(cfg.get("blocked_words") or []) + list(pack.get("words") or [])
    cfg["blocked_urls"] = list(cfg.get("blocked_urls") or []) + list(pack.get("urls") or [])
    saved = _save_webshield_config(cfg)
    _log_audit(AUTH_USER, "webshield_pack", req.pack_id, f"words={len(saved['blocked_words'])} urls={len(saved['blocked_urls'])} rev={saved['revision']}")
    return {"status": "ok", "config": saved, "pack": pack["title"]}


@app.post("/api/webshield/import-url", dependencies=[Depends(require_auth)])
async def api_webshield_import_url(req: WebShieldImportUrlRequest) -> dict[str, Any]:
    url = req.url.strip()
    if not (url.startswith("https://") or url.startswith("http://")):
        raise HTTPException(status_code=400, detail="URL must start with http:// or https://")

    if req.target == "adguard":
        conns = _get_connectors()
        try:
            res = await adguard_add_blocklist_url(conns["adguard"], req.name, url)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc))
        _log_audit(AUTH_USER, "webshield_adguard_list", req.name, url)
        return {"status": "ok", "target": "adguard", "message": res.get("message") or "Added to AdGuard Home"}

    # Fetch remote text list and merge into browser policy (capped to protect Firefox 1000-rule limit)
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True) as client:
            r = await client.get(url)
            if r.status_code >= 400:
                raise HTTPException(status_code=502, detail=f"Failed to fetch list (HTTP {r.status_code})")
            body = r.text
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to download list: {exc}")

    mode = "words" if req.target == "browser_words" else "urls"
    entries = parse_remote_list_text(body, mode=mode, limit=250)
    if not entries:
        raise HTTPException(status_code=400, detail="No valid entries found in the provided list URL")

    cfg = _get_webshield_config()
    if mode == "words":
        cfg["blocked_words"] = list(cfg.get("blocked_words") or []) + entries
    else:
        cfg["blocked_urls"] = list(cfg.get("blocked_urls") or []) + entries
    saved = _save_webshield_config(cfg)
    _log_audit(AUTH_USER, "webshield_import_url", req.target, f"added={len(entries)} rev={saved['revision']} url={url}")
    return {"status": "ok", "target": req.target, "imported_count": len(entries), "config": saved}

