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
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx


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
                devices.append({
                    "mac": mac,
                    "ip": ip,
                    "name": ip,
                    "vendor": "LAN Device",
                    "online": state in ("REACHABLE", "STALE", "DELAY", "PROBE"),
                    "source": "host_arp",
                })
    except Exception:
        pass
    return devices


async def netalertx_devices(cfg: dict[str, Any]) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    api_token = (cfg.get("api_token") or "").strip()
    if url:
        headers = {"Authorization": f"Bearer {api_token}"} if api_token else {}
        gql = {"query": "{ devices { devices { devMac devLastIP devName devVendor devPresentLastScan devIsNew devFirstConnection devLastConnection } } }"}
        try:
            async with await _client(timeout=6.0) as c:
                for ep in (f"{url}/graphql", url):
                    r = await c.post(ep, headers=headers, json=gql)
                    if r.status_code == 200:
                        data = r.json()
                        devs = (((data.get("data") or {}).get("devices") or {}).get("devices")) or []
                        if devs:
                            out = []
                            for d in devs:
                                dev_ip = str(d.get("devLastIP", ""))
                                if dev_ip and not _is_office_lan_ip(dev_ip):
                                    continue
                                out.append({
                                    "mac": str(d.get("devMac", "")).lower(),
                                    "ip": dev_ip,
                                    "name": str(d.get("devName") or dev_ip or "Unknown"),
                                    "vendor": str(d.get("devVendor") or ""),
                                    "online": bool(d.get("devPresentLastScan")),
                                    "is_new": bool(d.get("devIsNew")),
                                    "last_seen": str(d.get("devLastConnection") or ""),
                                    "source": "netalertx",
                                })
                            return {"configured": True, "online": True, "source": "netalertx", "devices": out}
        except Exception as exc:
            fallback = _read_local_arp_devices()
            return {
                "configured": True,
                "online": False,
                "source": "host_arp_fallback",
                "error": f"NetAlertX API ({str(exc)[:120]}) — showing host ARP table",
                "devices": fallback,
            }
    fallback = _read_local_arp_devices()
    return {
        "configured": bool(url),
        "online": bool(fallback),
        "source": "host_arp_fallback",
        "error": "" if not url else "NetAlertX API token needed for GraphQL — showing host ARP table",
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


async def ollama_explain(cfg: dict[str, Any], prompt: str) -> dict[str, Any]:
    url = (cfg.get("url") or "").strip().rstrip("/")
    model = (cfg.get("model") or "qwen2.5:latest").strip()
    if not url:
        raise ValueError("Ollama URL not configured in Settings")
    async with await _client(timeout=90.0) as c:
        r = await c.post(
            f"{url}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False, "options": {"num_predict": 240}},
        )
        r.raise_for_status()
        data = r.json()
        return {"status": "ok", "model": model, "response": data.get("response", "").strip()}
