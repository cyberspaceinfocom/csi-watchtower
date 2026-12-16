#!/usr/bin/env python3
"""
CSI WatchTower v2.0.0 — Automated Linux Stack Bootstrapper (MIT License)
Automatically detects running companion open-source containers on this Linux server,
initializes AdGuard Home / MeshCentral Device Group / GLPI Native Inventory,
extracts NetAlertX API_TOKEN & Wazuh credentials, wires all 9 connectors into
CSI WatchTower via API, and prints the single Master API Key + 1-Line Client Rollout box!
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.request


def _http_json(url: str, payload: dict | None = None, timeout: int = 10) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _docker_running() -> set[str]:
    try:
        out = subprocess.check_output(["docker", "ps", "--format", "{{.Names}}"], text=True, stderr=subprocess.DEVNULL)
        return {ln.strip() for ln in out.splitlines() if ln.strip()}
    except Exception:
        return set()


def _detect_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def main() -> None:
    wt_port = os.getenv("WATCHTOWER_PORT", "8092")
    wt_url = f"http://127.0.0.1:{wt_port}"
    lan_ip = os.getenv("WATCHTOWER_LAN_IP") or _detect_lan_ip()

    # Wait for CSI WatchTower server to be ready
    for _ in range(30):
        try:
            me = _http_json(f"{wt_url}/api/auth/me", timeout=3)
            if me.get("version"):
                break
        except Exception:
            time.sleep(1)
    else:
        print("[!] CSI WatchTower did not respond on", wt_url, file=sys.stderr)
        sys.exit(1)

    containers = _docker_running()
    wired: list[str] = []

    def _wire(name: str, cfg: dict) -> None:
        try:
            _http_json(f"{wt_url}/api/connectors", {"name": name, "config": cfg})
            wired.append(name)
        except Exception as e:
            print(f"  [warn] Could not wire {name}: {e}", file=sys.stderr)

    # 1. AdGuard Home (auto-configure if setup port 3003 is listening)
    if "csi-adguardhome" in containers:
        ag_pass = os.getenv("ADGUARD_PASSWORD") or ("WT_" + secrets.token_hex(6))
        try:
            _http_json("http://127.0.0.1:3003/control/install/configure", {
                "web": {"ip": "0.0.0.0", "port": 80, "status": "", "can_autofix": False},
                "dns": {"ip": "0.0.0.0", "port": 53, "status": "", "can_autofix": False},
                "username": "admin",
                "password": ag_pass,
            }, timeout=5)
            print(f"[+] Initialized AdGuard Home (user=admin, password={ag_pass})")
        except Exception:
            pass
        _wire("adguard", {"url": f"http://{lan_ip}:8093", "username": "admin", "password": ag_pass})

    # 2. MeshCentral (create default device group if missing & wire mesh_group_id)
    if "csi-meshcentral" in containers:
        mesh_gid = ""
        try:
            node_js = (
                'const fs=require("fs"),c=require("crypto"),p="/opt/meshcentral/meshcentral-data/meshcentral.db";'
                'if(!fs.existsSync(p))process.exit(0);'
                'const lines=fs.readFileSync(p,"utf8").split("\\n").filter(Boolean);'
                'let m=null,u=null;'
                'for(const l of lines){try{const o=JSON.parse(l);if(o.type==="mesh"&&o.mtype===2)m=o;if(o._id==="user//administrator")u=o;}catch{}}'
                'if(!m&&u){const id="mesh//"+c.randomBytes(48).toString("base64").replace(/\\+/g,"@").replace(/\\//g,"$");'
                'm={type:"mesh",_id:id,name:"CSI Office Endpoints",mtype:2,desc:"WatchTower Managed Endpoints",domain:"",links:{"user//administrator":{name:"administrator",rights:4294967295}},creation:Date.now(),creatorid:"user//administrator",creatorname:"administrator"};'
                'u.links=u.links||{};u.links[id]={rights:4294967295};'
                'fs.appendFileSync(p,"\\n"+JSON.stringify(m)+"\\n"+JSON.stringify(u)+"\\n");}'
                'if(m)console.log(m._id.split("/")[2]);'
            )
            out = subprocess.check_output(["docker", "exec", "csi-meshcentral", "node", "-e", node_js], text=True, stderr=subprocess.DEVNULL).strip()
            if out:
                mesh_gid = out.splitlines()[-1].strip()
        except Exception:
            pass
        pub_mesh = os.getenv("MESHCENTRAL_PUBLIC_URL") or f"http://{lan_ip}:8086"
        _wire("meshcentral", {"url": "http://127.0.0.1:8086", "public_url": pub_mesh, "mesh_group_id": mesh_gid})

    # 3. NetAlertX (auto-extract API_TOKEN from SQLite Settings)
    if "csi-netalertx" in containers:
        nax_tok = ""
        try:
            nax_tok = subprocess.check_output([
                "docker", "exec", "csi-netalertx", "python3", "-c",
                "import sqlite3; c=sqlite3.connect('/data/db/app.db'); r=c.execute(\"SELECT setValue FROM Settings WHERE setKey='API_TOKEN'\").fetchone(); print(r[0] if r else '')"
            ], text=True, stderr=subprocess.DEVNULL).strip()
        except Exception:
            pass
        _wire("netalertx", {"url": "http://127.0.0.1:20212", "ui_url": f"http://{lan_ip}:20211", "api_token": nax_tok})

    # 4. ActivityWatch, GLPI, Kimai, Uptime Kuma, Ollama
    if "csi-activitywatch" in containers:
        _wire("activitywatch", {"url": f"http://{lan_ip}:5600"})
    if "csi-glpi" in containers:
        subprocess.run(["docker", "exec", "csi-glpi", "php", "/var/www/glpi/bin/console", "config:set", "enabled_inventory", "1", "-c", "inventory", "--no-interaction"], capture_output=True)
        subprocess.run(["docker", "exec", "csi-glpi", "php", "/var/www/glpi/bin/console", "config:set", "auth_required", "none", "-c", "inventory", "--no-interaction"], capture_output=True)
        _wire("glpi", {"url": f"http://{lan_ip}:8087"})
    if "csi-kimai" in containers:
        _wire("kimai", {"url": f"http://{lan_ip}:8089"})
    if "uptime-kuma" in containers or "csi-uptime-kuma" in containers:
        _wire("uptime_kuma", {"url": f"http://{lan_ip}:3001"})
    if "ollama" in containers or "csi-ollama" in containers:
        _wire("ollama", {"url": f"http://{lan_ip}:11434", "model": os.getenv("OLLAMA_MODEL", "qwen2.5:latest")})

    # 5. Wazuh SIEM (auto-extract env creds if csi-wazuh-dashboard is running)
    if "csi-wazuh-dashboard" in containers or "csi-wazuh-manager" in containers:
        env_map: dict[str, str] = {}
        try:
            cname = "csi-wazuh-dashboard" if "csi-wazuh-dashboard" in containers else "csi-wazuh-manager"
            raw = subprocess.check_output(["docker", "inspect", cname, "--format", "{{json .Config.Env}}"], text=True, stderr=subprocess.DEVNULL)
            for item in json.loads(raw):
                if "=" in item:
                    k, v = item.split("=", 1)
                    env_map[k] = v
        except Exception:
            pass
        reg_pass = ""
        try:
            reg_pass = subprocess.check_output(
                ["docker", "exec", "csi-wazuh-manager", "cat", "/var/ossec/etc/authd.pass"],
                text=True, stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            pass
        _wire("wazuh", {
            "manager_url": "https://127.0.0.1:55000",
            "indexer_url": "https://127.0.0.1:9200",
            "dashboard_url": f"https://{lan_ip}:8443",
            "api_user": env_map.get("API_USERNAME", "wazuh-wui"),
            "api_password": env_map.get("API_PASSWORD", ""),
            "indexer_user": env_map.get("INDEXER_USERNAME", "admin"),
            "indexer_password": env_map.get("INDEXER_PASSWORD", ""),
            "registration_password": reg_pass,
            "min_level": 3,
        })

    # Fetch Master Agent API Key from live server
    pol = _http_json(f"{wt_url}/api/policies")
    agent_key = pol.get("agent_key", "")

    print("")
    print("=========================================================================")
    print("  CSI WatchTower v2.0.0 — Linux Server & Open-Source Stack READY!")
    print("=========================================================================")
    print(f"  Dashboard URL  : http://{lan_ip}:{wt_port}")
    print(f"  Master API Key : {agent_key}")
    print(f"  Auto-Wired ({len(wired)}) : {', '.join(wired) if wired else 'standalone'}")
    print("")
    print("  1-KEY FULL-BUNDLE CLIENT ROLLOUT (Paste on ANY Staff PC):")
    print(f"    Linux   : curl -fsSL \"http://{lan_ip}:{wt_port}/api/onboarding/script?os_type=linux&full_bundle=true&key={agent_key}\" | sudo bash")
    print(f"    Windows : irm \"http://{lan_ip}:{wt_port}/api/onboarding/script?os_type=windows&full_bundle=true&key={agent_key}\" | iex")
    print(f"    macOS   : curl -fsSL \"http://{lan_ip}:{wt_port}/api/onboarding/script?os_type=macos&full_bundle=true&key={agent_key}\" | bash")
    print("")
    print(f"  Or open http://{lan_ip}:{wt_port} -> Tab 6 for 1-Click .deb / .bat / .command!")
    print("=========================================================================")


if __name__ == "__main__":
    main()
