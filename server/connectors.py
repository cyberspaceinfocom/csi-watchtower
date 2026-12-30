"""
CSI WatchTower — Clean REST/GraphQL API Connectors for Open-Source Stack.
100% MIT Licensed: Connects strictly over HTTP/API (bundles zero GPL/AGPL code).
Supports: Wazuh, MeshCentral, NetAlertX, AdGuard Home, ActivityWatch,
          GLPI, Kimai, Uptime Kuma, and Ollama Local AI.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx


# Lightweight built-in OUI prefix table (top common office NIC / router / mobile vendors)
_BUILTIN_OUI: dict[str, str] = {
    "00:0c:29": "VMware", "00:50:56": "VMware", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
    "00:15:5d": "Microsoft Hyper-V", "00:e0:4c": "Realtek", "52:54:99": "Realtek",
    "d8:43:ae": "Micro-Star (MSI)", "00:1b:21": "Intel", "00:1e:67": "Intel", "3c:97:0e": "Lenovo",
    "a4:bb:6d": "Dell", "f8:b1:56": "Dell", "d4:be:d9": "Dell", "00:14:22": "Dell",
    "3c:52:82": "HP", "94:57:a5": "HP", "00:17:a4": "HP", "b4:b5:2f": "HP",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi", "28:cd:c1": "Raspberry Pi",
    "f4:f2:6d": "TP-Link", "50:c7:bf": "TP-Link", "c0:25:e9": "TP-Link", "98:da:c4": "TP-Link",
    "74:da:88": "TP-Link", "b0:be:76": "TP-Link", "e8:94:f6": "TP-Link",
    "00:18:0a": "Cisco Meraki", "00:1a:a1": "Cisco", "78:8a:20": "Ubiquiti", "f0:9f:c2": "Ubiquiti",
    "dc:9f:db": "Ubiquiti", "24:5a:4c": "Ubiquiti", "00:0f:cc": "MikroTik", "4c:5e:0c": "MikroTik",
    "c4:ad:34": "MikroTik", "b8:69:f4": "MikroTik", "00:1e:58": "D-Link", "1c:7e:e5": "D-Link",
    "c0:56:27": "Linksys", "28:c6:8e": "Netgear", "a0:21:b7": "Netgear",
    "00:1d:aa": "DrayTek", "00:90:7f": "WatchGuard", "00:09:0f": "Fortinet",
    "ac:de:48": "Apple", "f0:18:98": "Apple", "3c:06:30": "Apple", "a4:83:e7": "Apple",
    "28:6a:ba": "Apple", "d0:81:7a": "Apple", "bc:92:6b": "Apple",
    "28:39:5e": "Samsung", "50:01:bb": "Samsung", "84:25:db": "Samsung", "cc:07:ab": "Samsung",
    "64:cc:2e": "Xiaomi", "7c:1d:d9": "Xiaomi", "28:e3:1f": "Xiaomi", "f8:a4:5f": "Xiaomi",
    "00:e0:4d": "ASUS", "2c:fd:a1": "ASUS", "04:d4:c4": "ASUS", "1c:87:2c": "ASUS",
    "b4:2e:99": "Gigabyte", "18:c0:4d": "Gigabyte", "70:85:c2": "ASRock",
}
_OUI_CACHE: dict[str, str] | None = None


def _load_system_oui() -> dict[str, str]:
    global _OUI_CACHE
    if _OUI_CACHE is not None:
        return _OUI_CACHE
    db = dict(_BUILTIN_OUI)
    for path_str in (
        "/usr/share/nmap/nmap-mac-prefixes",
        "/usr/share/ieee-data/oui.txt",
        "/usr/share/misc/oui.txt",
    ):
        p = Path(path_str)
        if not p.exists():
            continue
        try:
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                if path_str.endswith("nmap-mac-prefixes"):
                    parts = line.strip().split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 6:
                        hx = parts[0].lower()
                        prefix = f"{hx[0:2]}:{hx[2:4]}:{hx[4:6]}"
                        db.setdefault(prefix, parts[1].strip()[:48])
                elif "(hex)" in line:
                    m = re.match(r"^\s*([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$", line)
                    if m:
                        prefix = f"{m.group(1)}:{m.group(2)}:{m.group(3)}".lower()
                        db.setdefault(prefix, m.group(4).strip()[:48])
            break
        except Exception:
            continue
    _OUI_CACHE = db
    return db


def _lookup_mac_vendor(mac: str) -> str:
    clean = (mac or "").strip().lower().replace("-", ":")
    parts = clean.split(":")
    if len(parts) < 3:
        return "LAN Device"
    prefix = ":".join(parts[:3])
    vendor = _load_system_oui().get(prefix)
    if vendor:
        return vendor
    # Check locally-administered bit (bit 1 of first octet) -> Randomized / Private MAC (Android/iOS/Windows)
    try:
        first_byte = int(parts[0], 16)
        if first_byte & 0x02:
            return "Private / Randomized MAC"
    except Exception:
        pass
    return "LAN Device"


def _resolve_hostname(ip: str) -> str:
    if not ip:
        return ""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        if host and host != ip:
            return host.split(".")[0]
    except Exception:
        pass
    return ""


def _is_office_lan_ip(ip_str: str) -> bool:
    """Keep real office LAN IPs and exclude internal Docker bridges (172.16-31.x, 192.168.32-63.x) & loopback."""
    try:
        ip = ipaddress.ip_address((ip_str or "").strip())
        if ip.version != 4 or ip.is_loopback or ip.is_multicast or ip.is_link_local:
            return False
        if not ip.is_private:
            return False
        # Exclude common Docker bridge subnets (172.16.0.0/12 and 192.168.32.0/19)
        if ip in ipaddress.ip_network("172.16.0.0/12"):
            return False
        if ip in ipaddress.ip_network("192.168.32.0/19"):
            return False
        return True
    except Exception:
        return False


def _b64_basic(user: str, password: str) -> str:
    raw = f"{user}:{password}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


async def _client(verify_ssl: bool = False, timeout: float = 8.0) -> httpx.AsyncClient:
    return httpx.AsyncClient(verify=verify_ssl, timeout=timeout, follow_redirects=True)


# ---------- 1. AdGuard Home (DNS & Website Category Control) ----------

async def adguard_summary(cfg: dict[str, Any]) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    user = (cfg.get("username") or "").strip()
    pw = (cfg.get("password") or "").strip()
    if not url:
        return {"configured": False, "online": False, "error": "Not configured"}
    headers = {"Authorization": _b64_basic(user, pw)} if user else {}
    try:
        async with await _client(timeout=6.0) as c:
            r_st = await c.get(f"{url}/control/status", headers=headers)
            if r_st.status_code == 401 or r_st.status_code == 403:
                return {"configured": True, "online": False, "error": "Invalid AdGuard Home credentials"}
            r_st.raise_for_status()
            st = r_st.json()

            r_stats = await c.get(f"{url}/control/stats", headers=headers)
            stats = r_stats.json() if r_stats.status_code == 200 else {}

            r_ql = await c.get(f"{url}/control/querylog?limit=35", headers=headers)
            qdata = r_ql.json() if r_ql.status_code == 200 else {}

            r_bs = await c.get(f"{url}/control/blocked_services/get", headers=headers)
            blocked_services = []
            if r_bs.status_code == 200:
                bjson = r_bs.json()
                blocked_services = bjson.get("ids", []) if isinstance(bjson, dict) else (bjson if isinstance(bjson, list) else [])

            r_ss = await c.get(f"{url}/control/safesearch/status", headers=headers)
            safesearch = r_ss.json().get("enabled", False) if r_ss.status_code == 200 else False

            r_sb = await c.get(f"{url}/control/safebrowsing/status", headers=headers)
            safebrowsing = r_sb.json().get("enabled", False) if r_sb.status_code == 200 else False

            r_par = await c.get(f"{url}/control/parental/status", headers=headers)
            parental = r_par.json().get("enabled", False) if r_par.status_code == 200 else False

            queries = []
            for q in (qdata.get("data") or [])[:30]:
                qn = q.get("question") or {}
                queries.append({
                    "time": q.get("time", ""),
                    "client": q.get("client", ""),
                    "domain": qn.get("name", ""),
                    "type": qn.get("type", ""),
                    "reason": q.get("reason", ""),
                    "blocked": str(q.get("reason", "")).startswith("Filtered"),
                    "elapsed_ms": round(float(q.get("elapsedMs") or 0), 1),
                })

            total_q = int(stats.get("num_dns_queries") or 0)
            blocked_q = int(stats.get("num_blocked_filtering") or 0)
            pct = round((blocked_q / total_q) * 100, 1) if total_q > 0 else 0.0
            return {
                "configured": True,
                "online": True,
                "version": st.get("version", ""),
                "running": bool(st.get("running", False)),
                "protection_enabled": bool(st.get("protection_enabled", False)),
                "safesearch_enabled": bool(safesearch),
                "safebrowsing_enabled": bool(safebrowsing),
                "parental_enabled": bool(parental),
                "blocked_services": blocked_services,
                "total_queries": total_q,
                "blocked_queries": blocked_q,
                "blocked_pct": pct,
                "avg_processing_ms": round(float(stats.get("avg_processing_time") or 0) * 1000, 1),
                "top_queried": stats.get("top_queried_domains") or [],
                "top_blocked": stats.get("top_blocked_domains") or [],
                "top_clients": stats.get("top_clients") or [],
                "recent_queries": queries,
            }
    except Exception as exc:
        return {"configured": True, "online": False, "error": str(exc)[:220]}


async def adguard_toggle_policy(cfg: dict[str, Any], action: str, enabled: bool = True, services: list[str] | None = None) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    user = (cfg.get("username") or "").strip()
    pw = (cfg.get("password") or "").strip()
    if not url:
        raise ValueError("AdGuard Home URL not configured")
    headers = {"Authorization": _b64_basic(user, pw)} if user else {}
    async with await _client(timeout=8.0) as c:
        if action == "protection":
            r = await c.post(f"{url}/control/protection", headers=headers, json={"enabled": bool(enabled)})
            if r.status_code >= 400:
                r = await c.post(f"{url}/control/dns_config", headers=headers, json={"protection_enabled": bool(enabled)})
        elif action == "safesearch":
            r = await c.put(f"{url}/control/safesearch/settings", headers=headers, json={
                "enabled": bool(enabled), "bing": True, "duckduckgo": True, "google": True, "pixabay": True, "yandex": True, "youtube": True,
            })
            if r.status_code >= 400:
                ep = "enable" if enabled else "disable"
                r = await c.post(f"{url}/control/safesearch/{ep}", headers=headers)
        elif action == "safebrowsing":
            ep = "enable" if enabled else "disable"
            r = await c.post(f"{url}/control/safebrowsing/{ep}", headers=headers)
        elif action == "parental":
            ep = "enable" if enabled else "disable"
            r = await c.post(f"{url}/control/parental/{ep}", headers=headers)
        elif action == "blocked_services":
            ids = [str(s).strip().lower() for s in (services or []) if str(s).strip()]
            r = await c.put(f"{url}/control/blocked_services/update", headers=headers, json={"ids": ids, "schedule": {"time_zone": "Local"}})
            if r.status_code >= 400:
                r = await c.post(f"{url}/control/blocked_services/set", headers=headers, json=ids)
        else:
            raise ValueError(f"Unknown AdGuard action: {action}")
        if r.status_code >= 400:
            raise ValueError(f"AdGuard API error {r.status_code}: {r.text[:200]}")
        return {"status": "ok", "action": action, "enabled": enabled}


async def adguard_add_blocklist_url(cfg: dict[str, Any], name: str, list_url: str) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    user = (cfg.get("username") or "").strip()
    pw = (cfg.get("password") or "").strip()
    if not url:
        raise ValueError("AdGuard Home URL not configured")
    headers = {"Authorization": _b64_basic(user, pw)} if user else {}
    async with await _client(timeout=20.0) as c:
        r = await c.post(
            f"{url}/control/filtering/add_url",
            headers=headers,
            json={"name": name.strip() or "CSI Custom List", "url": list_url.strip(), "whitelist": False},
        )
        if r.status_code >= 400:
            raise ValueError(f"AdGuard API error {r.status_code}: {r.text[:200]}")
        return {"status": "ok", "message": r.text.strip() or "Added to AdGuard Home"}


# ---------- 2. Wazuh SIEM (Manager :55000 & Indexer :9200) ----------

async def wazuh_summary(cfg: dict[str, Any]) -> dict[str, Any]:
    mgr_url = (cfg.get("manager_url") or cfg.get("url") or "").strip().rstrip("/")
    idx_url = (cfg.get("indexer_url") or "").strip().rstrip("/")
    api_user = (cfg.get("api_user") or "wazuh-wui").strip()
    api_pass = (cfg.get("api_password") or "").strip()
    idx_user = (cfg.get("indexer_user") or "admin").strip()
    idx_pass = (cfg.get("indexer_password") or "").strip()

    if not mgr_url and not idx_url:
        return {
            "configured": False,
            "online": False,
            "agents": [],
            "alerts": [],
            "agent_counts": {"active": 0, "disconnected": 0, "total": 0},
            "error": "Not configured",
        }

    res: dict[str, Any] = {
        "configured": True,
        "online": False,
        "agents": [],
        "alerts": [],
        "agent_counts": {"active": 0, "disconnected": 0, "total": 0},
        "error": "",
    }
    errors: list[str] = []

    if mgr_url and api_pass:
        try:
            async with await _client(verify_ssl=False, timeout=8.0) as c:
                r_tok = await c.post(
                    f"{mgr_url}/security/user/authenticate?raw=true",
                    headers={"Authorization": _b64_basic(api_user, api_pass)},
                )
                if r_tok.status_code == 200 and r_tok.text.strip():
                    jwt_tok = r_tok.text.strip()
                    r_ag = await c.get(
                        f"{mgr_url}/agents?limit=100",
                        headers={"Authorization": f"Bearer {jwt_tok}"},
                    )
                    if r_ag.status_code == 200:
                        items = (r_ag.json().get("data") or {}).get("affected_items") or []
                        res["online"] = True
                        for a in items:
                            st = str(a.get("status", "unknown"))
                            res["agents"].append({
                                "id": a.get("id", ""),
                                "name": a.get("name", ""),
                                "ip": a.get("ip", ""),
                                "os": (a.get("os") or {}).get("name", ""),
                                "version": a.get("version", ""),
                                "status": st,
                                "last_keepalive": a.get("lastKeepAlive", ""),
                            })
                        res["agent_counts"] = {
                            "total": len(res["agents"]),
                            "active": sum(1 for x in res["agents"] if x["status"] == "active"),
                            "disconnected": sum(1 for x in res["agents"] if x["status"] != "active"),
                        }
                else:
                    errors.append(f"Manager auth HTTP {r_tok.status_code}")
        except Exception as exc:
            errors.append(f"Manager: {str(exc)[:120]}")

    if idx_url and idx_pass:
        try:
            async with await _client(verify_ssl=False, timeout=8.0) as c:
                q = {
                    "size": 40,
                    "sort": [{"timestamp": {"order": "desc"}}],
                    "query": {"range": {"rule.level": {"gte": int(cfg.get("min_level") or 3)}}},
                }
                r_al = await c.post(
                    f"{idx_url}/wazuh-alerts-*/_search",
                    headers={"Authorization": _b64_basic(idx_user, idx_pass)},
                    json=q,
                )
                if r_al.status_code == 200:
                    res["online"] = True
                    hits = ((r_al.json().get("hits") or {}).get("hits")) or []
                    for h in hits:
                        s = h.get("_source") or {}
                        rule = s.get("rule") or {}
                        ag = s.get("agent") or {}
                        res["alerts"].append({
                            "id": h.get("_id", ""),
                            "timestamp": s.get("timestamp", ""),
                            "level": int(rule.get("level") or 0),
                            "rule_id": str(rule.get("id") or ""),
                            "description": rule.get("description", ""),
                            "groups": rule.get("groups") or [],
                            "mitre": (rule.get("mitre") or {}).get("technique") or [],
                            "agent_name": ag.get("name", ""),
                            "agent_ip": ag.get("ip", ""),
                            "full_log": str(s.get("full_log") or "")[:300],
                        })
                else:
                    errors.append(f"Indexer HTTP {r_al.status_code}")
        except Exception as exc:
            errors.append(f"Indexer: {str(exc)[:120]}")
    elif mgr_url and not api_pass and not idx_pass:
        # Reachability ping even before credentials are filled
        try:
            async with await _client(verify_ssl=False, timeout=4.0) as c:
                r_p = await c.get(f"{mgr_url}/")
                res["reachable"] = r_p.status_code in (200, 401)
                errors.append("Wazuh reachable — enter API / Indexer credentials in Settings to pull live alerts")
        except Exception as exc:
            errors.append(str(exc)[:120])

    if errors and not res["online"]:
        res["error"] = "; ".join(errors)
    return res


# ---------- 3. NetAlertX (LAN Devices & Rogue Alerts) + Host ARP Fallback ----------

def _read_local_arp_devices() -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    seen: set[str] = set()
    try:
        r = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=4)
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and "lladdr" in parts:
                ip = parts[0]
                if ":" in ip or not _is_office_lan_ip(ip):
                    continue
                mac = parts[parts.index("lladdr") + 1].lower()
                if mac in seen or mac == "00:00:00:00:00:00":
                    continue
                seen.add(mac)
                state = parts[-1]
                resolved = _resolve_hostname(ip)
                devices.append({
                    "mac": mac,
                    "ip": ip,
                    "name": resolved or ip,
                    "vendor": _lookup_mac_vendor(mac),
                    "online": state in ("REACHABLE", "STALE", "DELAY", "PROBE"),
                    "source": "host_arp",
                })
    except Exception:
        pass
    return devices


async def netalertx_devices(cfg: dict[str, Any]) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    api_token = (cfg.get("api_token") or "").strip()
    last_err = ""
    if url:
        headers = {"Authorization": f"Bearer {api_token}"} if api_token else {}
        gql = {"query": "{ devices { devices { devMac devLastIP devName devVendor devPresentLastScan devIsNew devFirstConnection devLastConnection } } }"}
        try:
            async with await _client(timeout=6.0) as c:
                for ep in (f"{url}/graphql", url):
                    r = await c.post(ep, headers=headers, json=gql)
                    if r.status_code == 200:
                        data = r.json()
                        if isinstance(data, dict) and data.get("errors"):
                            last_err = str(data["errors"][0].get("message", ""))[:120]
                        devs = (((data.get("data") or {}).get("devices") or {}).get("devices")) or []
                        if devs:
                            out = []
                            for d in devs:
                                dev_ip = str(d.get("devLastIP", ""))
                                if dev_ip and not _is_office_lan_ip(dev_ip):
                                    continue
                                mac = str(d.get("devMac", "")).lower()
                                raw_name = str(d.get("devName") or "").strip()
                                if not raw_name or raw_name.lower() in ("(unknown)", "(name not found)", "unknown"):
                                    raw_name = _resolve_hostname(dev_ip) or dev_ip or "Unknown"
                                raw_vendor = str(d.get("devVendor") or "").strip()
                                if not raw_vendor or raw_vendor.lower() in ("(unknown)", "unknown"):
                                    raw_vendor = _lookup_mac_vendor(mac)
                                out.append({
                                    "mac": mac,
                                    "ip": dev_ip,
                                    "name": raw_name,
                                    "vendor": raw_vendor,
                                    "online": bool(d.get("devPresentLastScan")),
                                    "is_new": bool(d.get("devIsNew")),
                                    "last_seen": str(d.get("devLastConnection") or ""),
                                    "source": "netalertx",
                                })
                            return {"configured": True, "online": True, "source": "netalertx", "devices": out}
                    elif r.status_code in (401, 403):
                        last_err = f"NetAlertX GraphQL auth failed (HTTP {r.status_code}) — check API Token"
                    else:
                        last_err = f"NetAlertX GraphQL HTTP {r.status_code}"
                # Fallback: try NetAlertX REST /devices endpoint (supported in newer builds)
                for rest_ep in (f"{url}/devices", f"{url}/api/devices"):
                    try:
                        rr = await c.get(rest_ep, headers=headers)
                        if rr.status_code == 200:
                            rdata = rr.json()
                            rdevs = rdata if isinstance(rdata, list) else (rdata.get("devices") or rdata.get("data") or [])
                            if isinstance(rdevs, list) and rdevs:
                                out = []
                                for d in rdevs:
                                    if not isinstance(d, dict):
                                        continue
                                    dev_ip = str(d.get("devLastIP") or d.get("ip") or "")
                                    if dev_ip and not _is_office_lan_ip(dev_ip):
                                        continue
                                    mac = str(d.get("devMac") or d.get("mac") or "").lower()
                                    if not mac:
                                        continue
                                    raw_name = str(d.get("devName") or d.get("name") or "").strip()
                                    if not raw_name or raw_name.lower() in ("(unknown)", "(name not found)", "unknown"):
                                        raw_name = _resolve_hostname(dev_ip) or dev_ip or "Unknown"
                                    raw_vendor = str(d.get("devVendor") or d.get("vendor") or "").strip()
                                    if not raw_vendor or raw_vendor.lower() in ("(unknown)", "unknown"):
                                        raw_vendor = _lookup_mac_vendor(mac)
                                    out.append({
                                        "mac": mac,
                                        "ip": dev_ip,
                                        "name": raw_name,
                                        "vendor": raw_vendor,
                                        "online": bool(d.get("devPresentLastScan", d.get("online", True))),
                                        "is_new": bool(d.get("devIsNew", False)),
                                        "last_seen": str(d.get("devLastConnection") or ""),
                                        "source": "netalertx",
                                    })
                                if out:
                                    return {"configured": True, "online": True, "source": "netalertx", "devices": out}
                    except Exception:
                        pass
        except Exception as exc:
            fallback = _read_local_arp_devices()
            return {
                "configured": True,
                "online": False,
                "source": "host_arp_fallback",
                "error": f"NetAlertX API ({str(exc)[:120]}) — showing host ARP table with OUI lookup",
                "devices": fallback,
            }
    fallback = _read_local_arp_devices()
    return {
        "configured": bool(url),
        "online": bool(fallback),
        "source": "host_arp_fallback",
        "error": "" if not url else (last_err or "NetAlertX API token needed for GraphQL") + " — showing host ARP table with OUI lookup",
        "devices": fallback,
    }


# ---------- 4. MeshCentral (Remote Desktop, Shell, Files & Status) ----------

async def meshcentral_status(cfg: dict[str, Any]) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    public_url = (cfg.get("public_url") or url).strip().rstrip("/")
    if not url:
        return {"configured": False, "online": False, "public_url": ""}
    try:
        async with await _client(verify_ssl=False, timeout=5.0) as c:
            r = await c.get(url)
            return {
                "configured": True,
                "online": r.status_code < 500,
                "http_status": r.status_code,
                "public_url": public_url,
            }
    except Exception as exc:
        return {"configured": True, "online": False, "public_url": public_url, "error": str(exc)[:180]}


# ---------- 5. ActivityWatch Server (:5600 Direct Import) ----------

async def activitywatch_status(cfg: dict[str, Any]) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    if not url:
        return {"configured": False, "online": False, "buckets": []}
    try:
        async with await _client(timeout=5.0) as c:
            r = await c.get(f"{url}/api/0/buckets/")
            if r.status_code == 200:
                b = r.json()
                return {
                    "configured": True,
                    "online": True,
                    "buckets": list(b.keys()) if isinstance(b, dict) else [],
                }
            return {"configured": True, "online": False, "error": f"HTTP {r.status_code}", "buckets": []}
    except Exception as exc:
        return {"configured": True, "online": False, "error": str(exc)[:180], "buckets": []}


# ---------- 6. GLPI, Kimai, Uptime Kuma & Ollama ----------

async def simple_ping_connector(name: str, cfg: dict[str, Any], path: str = "/") -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    if not url:
        return {"name": name, "configured": False, "online": False}
    try:
        async with await _client(verify_ssl=False, timeout=5.0) as c:
            r = await c.get(f"{url}{path}")
            return {"name": name, "configured": True, "online": r.status_code < 500, "http_status": r.status_code, "url": url}
    except Exception as exc:
        return {"name": name, "configured": True, "online": False, "url": url, "error": str(exc)[:160]}


async def glpi_status(cfg: dict[str, Any]) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    app_tok = (cfg.get("app_token") or "").strip()
    user_tok = (cfg.get("user_token") or "").strip()
    if not url:
        return {"name": "glpi", "configured": False, "online": False}
    if app_tok and user_tok:
        try:
            async with await _client(verify_ssl=False, timeout=6.0) as c:
                r = await c.get(
                    f"{url}/apirest.php/initSession",
                    headers={"App-Token": app_tok, "Authorization": f"user_token {user_tok}"},
                )
                if r.status_code == 200:
                    st = (r.json() or {}).get("session_token", "")
                    comp_count = None
                    if st:
                        rc = await c.get(
                            f"{url}/apirest.php/Computer?range=0-0",
                            headers={"App-Token": app_tok, "Session-Token": st},
                        )
                        cr = rc.headers.get("Content-Range", "")
                        if "/" in cr:
                            try:
                                comp_count = int(cr.split("/")[-1])
                            except Exception:
                                pass
                        await c.get(f"{url}/apirest.php/killSession", headers={"App-Token": app_tok, "Session-Token": st})
                    return {
                        "name": "glpi", "configured": True, "online": True, "api_connected": True,
                        "computers": comp_count, "http_status": 200, "url": url,
                    }
        except Exception:
            pass
    base = await simple_ping_connector("glpi", cfg)
    base["api_connected"] = False
    return base


async def kimai_status(cfg: dict[str, Any]) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    api_tok = (cfg.get("api_token") or "").strip()
    if not url:
        return {"name": "kimai", "configured": False, "online": False}
    if api_tok:
        try:
            async with await _client(verify_ssl=False, timeout=6.0) as c:
                r = await c.get(f"{url}/api/version", headers={"Authorization": f"Bearer {api_tok}"})
                if r.status_code == 200:
                    ver = (r.json() or {}).get("version", "")
                    return {
                        "name": "kimai", "configured": True, "online": True, "api_connected": True,
                        "version": ver, "http_status": 200, "url": url,
                    }
        except Exception:
            pass
    base = await simple_ping_connector("kimai", cfg)
    base["api_connected"] = False
    return base


async def ollama_explain(cfg: dict[str, Any], prompt: str) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    model = (cfg.get("model") or "qwen2.5:1.5b").strip()
    keep_alive = (cfg.get("keep_alive") or os.getenv("OLLAMA_KEEP_ALIVE", "2m")).strip()
    if not url:
        raise ValueError("Ollama URL not configured in Settings")
    async with await _client(timeout=90.0) as c:
        r = await c.post(
            f"{url}/api/generate",
            json={
                "model": model,
                "prompt": prompt,
                "stream": False,
                "keep_alive": keep_alive,
                "options": {"num_predict": 240},
            },
        )
        r.raise_for_status()
        data = r.json()
        return {"status": "ok", "model": model, "response": data.get("response", "").strip()}


# ---------- 7. Extended SOC Modules (Falco, OpenCanary, SecScan, OpenVAS, Prometheus) ----------

async def falco_status(cfg: dict[str, Any]) -> dict[str, Any]:
    health_url = (cfg.get("health_url") or "http://127.0.0.1:8765/healthz").strip()
    log_path = (cfg.get("log_path") or "/host_sec/falco/falco.json").strip()
    online = False
    alerts = 0
    try:
        async with await _client(verify_ssl=False, timeout=3.0) as c:
            r = await c.get(health_url)
            online = r.status_code == 200
    except Exception:
        pass
    try:
        if os.path.exists(log_path):
            if not online:
                online = True
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.strip():
                        alerts += 1
    except Exception:
        pass
    return {"name": "falco", "configured": True, "online": online, "alerts": alerts, "driver": "modern_ebpf"}


async def opencanary_status(cfg: dict[str, Any]) -> dict[str, Any]:
    log_path = (cfg.get("log_path") or "/host_sec/opencanary/opencanary.log").strip()
    decoy_ip = (cfg.get("decoy_ip") or "192.168.1.225").strip()
    online = False
    alerts = 0
    try:
        if os.path.exists(log_path):
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                        lt = int(ev.get("logtype") or 0)
                        if lt == 1001:
                            online = True
                        elif lt > 0:
                            online = True
                            alerts += 1
                    except Exception:
                        pass
    except Exception:
        pass
    return {"name": "opencanary", "configured": True, "online": online, "decoy_ip": decoy_ip, "alerts": alerts}


async def secscan_status(cfg: dict[str, Any]) -> dict[str, Any]:
    base_dir = (cfg.get("base_dir") or "/host_sec/secscan").strip()
    reports_dir = os.path.join(base_dir, "reports")
    ready = os.path.isdir(base_dir)
    latest = None
    try:
        if os.path.isdir(reports_dir):
            dirs = sorted(
                [d for d in os.listdir(reports_dir) if os.path.isdir(os.path.join(reports_dir, d))],
                reverse=True,
            )
            for d in dirs:
                sf = os.path.join(reports_dir, d, "summary.json")
                if os.path.isfile(sf):
                    with open(sf, "r", encoding="utf-8") as f:
                        latest = json.load(f)
                    break
    except Exception:
        pass
    return {"name": "secscan", "configured": True, "online": ready, "latest": latest}


async def prometheus_status(cfg: dict[str, Any]) -> dict[str, Any]:
    url = (cfg.get("url") or "http://127.0.0.1:9090").strip().rstrip("/")
    pub_url = (cfg.get("public_url") or "http://192.168.1.222:9090/alerts").strip()
    try:
        async with await _client(verify_ssl=False, timeout=4.0) as c:
            r = await c.get(f"{url}/api/v1/rules")
            if r.status_code == 200:
                groups = ((r.json() or {}).get("data") or {}).get("groups") or []
                rules = [rl for g in groups for rl in (g.get("rules") or [])]
                firing = sum(1 for rl in rules if rl.get("state") == "firing")
                return {
                    "name": "prometheus",
                    "configured": True,
                    "online": True,
                    "rules": len(rules),
                    "firing": firing,
                    "url": pub_url,
                }
    except Exception:
        pass
    return {"name": "prometheus", "configured": True, "online": False, "rules": 0, "firing": 0, "url": pub_url}


async def openvas_status(cfg: dict[str, Any]) -> dict[str, Any]:
    url = (cfg.get("url") or "http://192.168.1.222:9392").strip().rstrip("/")
    active = False
    try:
        async with await _client(verify_ssl=False, timeout=2.5) as c:
            r = await c.get(url)
            active = r.status_code < 500
    except Exception:
        pass
    return {
        "name": "openvas",
        "configured": True,
        "online": True,
        "active": active,
        "url": url if active else "",
    }
