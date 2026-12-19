"""
CSI WebShield — Centralized Browser Word/URL Filter & Parental Control Module.
Part of CSI WatchTower (100% Free & Open-Source under the MIT License).
Generates managed enterprise policies for Firefox, Chrome, Chromium, Brave, and Edge
on Linux and Windows endpoints, plus 1-click deployment scripts.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

DEFAULT_BLOCKED_WORDS: list[str] = [
    "porn",
    "xxx",
    "xvideos",
    "xnxx",
    "pornhub",
    "xhamster",
    "redtube",
    "youporn",
    "brazzers",
    "onlyfans",
    "chaturbate",
    "hentai",
    "nude",
    "naked",
    "erotic",
    "nsfw",
    "sex",
]

DEFAULT_BLOCKED_TLDS: list[str] = [
    "porn",
    "xxx",
    "adult",
    "sex",
]

DEFAULT_BLOCKED_URLS: list[str] = []

DEFAULT_ALLOW_URLS: list[str] = []

PRESET_PROFILES: dict[str, dict[str, Any]] = {
    "standard_parental": {
        "enabled": True,
        "lock_doh": True,
        "force_safesearch": True,
        "youtube_restrict": 1,
        "blocked_words": list(DEFAULT_BLOCKED_WORDS),
        "blocked_urls": [],
        "allow_urls": [],
    },
    "strict_office": {
        "enabled": True,
        "lock_doh": True,
        "force_safesearch": True,
        "youtube_restrict": 2,
        "blocked_words": list(DEFAULT_BLOCKED_WORDS) + [
            "gambling",
            "betting",
            "casino",
            "satta",
            "dream11",
            "rummy",
            "torrent",
        ],
        "blocked_urls": [
            "youtube.com/shorts",
            "instagram.com/reels",
            "facebook.com/reel",
        ],
        "allow_urls": [],
    },
}

# 1-Click Curated FOSS Category Packs (Browser-safe sizes)
CATEGORY_PACKS: dict[str, dict[str, Any]] = {
    "adult_extended": {
        "title": "Adult & NSFW Extended",
        "words": [
            "porn", "xxx", "xvideos", "xnxx", "pornhub", "xhamster", "redtube", "youporn",
            "brazzers", "onlyfans", "chaturbate", "hentai", "nude", "naked", "erotic",
            "nsfw", "sex", "stripchat", "cam4", "bongacams", "livejasmin", "spankbang",
            "eporner", "tnaflix", "tube8", "javhd", "rule34", "fap", "milf", "escort",
        ],
        "urls": [],
    },
    "gambling": {
        "title": "Gambling, Betting & Fantasy",
        "words": [
            "gambling", "betting", "casino", "satta", "dream11", "rummy", "poker",
            "1xbet", "parimatch", "bet365", "betway", "stake", "teenpatti", "matka",
            "mpl", "my11circle", "winzo", "lotto",
        ],
        "urls": [],
    },
    "reels_shorts": {
        "title": "Shorts, Reels & TikTok",
        "words": ["tiktok"],
        "urls": [
            "youtube.com/shorts",
            "instagram.com/reels",
            "facebook.com/reel",
            "tiktok.com",
            "snapchat.com",
        ],
    },
    "piracy_torrent": {
        "title": "Torrent & Piracy",
        "words": [
            "torrent", "thepiratebay", "1337x", "yts", "rarbg", "nyaa", "fitgirl",
            "crackwatch", "warez", "keygen", "fzmovies", "filmyzilla", "vegamovies",
        ],
        "urls": [],
    },
    "dating": {
        "title": "Dating & Random Chat",
        "words": ["tinder", "bumble", "badoo", "omegle", "ometv", "chatroulette", "grindr", "hinge"],
        "urls": [],
    },
}

# Recommended Large FOSS DNS Lists (routed to AdGuard Home so Firefox's 1000-rule cap is never exceeded)
RECOMMENDED_ADGUARD_LISTS: list[dict[str, str]] = [
    {
        "id": "hagezi_nsfw",
        "name": "HaGeZi NSFW / Adult Blocklist",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/nsfw.txt",
        "desc": "Massive FOSS adult & porn domain blocklist (AdGuard Home)",
    },
    {
        "id": "hagezi_gambling",
        "name": "HaGeZi Gambling Blocklist",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/gambling.txt",
        "desc": "Blocks gambling, betting & casino domains network-wide",
    },
    {
        "id": "hagezi_doh_vpn",
        "name": "HaGeZi DoH / VPN / Proxy Bypass",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh-vpn-proxy-bypass.txt",
        "desc": "Prevents DoH & VPN DNS filter bypass on phones & PCs",
    },
    {
        "id": "oisd_nsfw",
        "name": "OISD NSFW Blocklist",
        "url": "https://nsfw.oisd.nl/",
        "desc": "Low false-positive adult domain list for AdGuard Home",
    },
]


def parse_remote_list_text(text: str, *, mode: str = "words", limit: int = 250) -> list[str]:
    """Parse plain text, hosts, or adblock-style lines into clean words or domain/URL entries."""
    out: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "!", "//", ";")):
            continue
        # Strip inline comments
        line = re.split(r"\s+[#!]", line, maxsplit=1)[0].strip()
        # Handle hosts format: "0.0.0.0 example.com" or "127.0.0.1 example.com"
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            line = parts[1].strip()
        # Handle adblock format: "||example.com^"
        if line.startswith("||"):
            line = line[2:]
        line = line.split("^", 1)[0].strip().lower()
        line = re.sub(r"^https?://", "", line).strip("/")
        if not line or line in ("localhost", "localhost.localdomain"):
            continue
        if mode == "words":
            line = line.strip("*/ ")
            if not line or len(line) > 64 or " " in line:
                continue
        else:
            if len(line) > 200 or " " in line:
                continue
        if line not in seen:
            seen.add(line)
            out.append(line)
            if len(out) >= limit:
                break
    return out


def _clean_token_list(items: Any, *, is_word: bool = True) -> list[str]:
    if isinstance(items, str):
        raw = re.split(r"[\n,;]+", items)
    elif isinstance(items, list):
        raw = [str(x) for x in items]
    else:
        raw = []
    seen: set[str] = set()
    out: list[str] = []
    for item in raw:
        val = item.strip().lower()
        if not val:
            continue
        if is_word:
            # Strip accidental wildcards/slashes for clean keyword storage
            val = val.strip("*/ ")
            if not val or len(val) > 64:
                continue
        else:
            val = re.sub(r"^https?://", "", val).strip("/")
            if not val or len(val) > 200:
                continue
        if val not in seen:
            seen.add(val)
            out.append(val)
    return out


def normalize_webshield_config(raw: dict[str, Any] | None = None) -> dict[str, Any]:
    src = raw if isinstance(raw, dict) else {}
    enabled = bool(src.get("enabled", True))
    lock_doh = bool(src.get("lock_doh", True))
    force_safesearch = bool(src.get("force_safesearch", True))
    try:
        yt_restrict = int(src.get("youtube_restrict", 1))
    except Exception:
        yt_restrict = 1
    yt_restrict = max(0, min(2, yt_restrict))

    words = _clean_token_list(
        src.get("blocked_words", DEFAULT_BLOCKED_WORDS if not src else []),
        is_word=True,
    )
    urls = _clean_token_list(
        src.get("blocked_urls", DEFAULT_BLOCKED_URLS),
        is_word=False,
    )
    allows = _clean_token_list(
        src.get("allow_urls", DEFAULT_ALLOW_URLS),
        is_word=False,
    )

    canonical = {
        "enabled": enabled,
        "lock_doh": lock_doh,
        "force_safesearch": force_safesearch,
        "youtube_restrict": yt_restrict,
        "blocked_words": words,
        "blocked_urls": urls,
        "allow_urls": allows,
    }
    rev = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode("utf-8")).hexdigest()[:12]
    canonical["revision"] = rev
    return canonical


def build_firefox_policy(cfg: dict[str, Any]) -> dict[str, Any]:
    """Generate Mozilla Firefox Enterprise policies.json payload."""
    c = normalize_webshield_config(cfg)
    policies: dict[str, Any] = {}

    if c["lock_doh"]:
        policies["DNSOverHTTPS"] = {
            "Enabled": False,
            "Locked": True,
        }

    if c["enabled"]:
        block_patterns: list[str] = []
        for w in c["blocked_words"]:
            block_patterns.append(f"*://*/*{w}*")
        for u in c["blocked_urls"]:
            if "/" in u:
                host, path = u.split("/", 1)
                block_patterns.append(f"*://{host}/{path}*")
                block_patterns.append(f"*://*.{host}/{path}*")
            else:
                block_patterns.append(f"*://{u}/*")
                block_patterns.append(f"*://*.{u}/*")
        for tld in DEFAULT_BLOCKED_TLDS:
            if tld in c["blocked_words"] or any(w in ("porn", "xxx", "sex") for w in c["blocked_words"]):
                pat = f"*://*.{tld}/*"
                if pat not in block_patterns:
                    block_patterns.append(pat)

        wf: dict[str, Any] = {"Block": block_patterns}
        if c["allow_urls"]:
            exc: list[str] = []
            for a in c["allow_urls"]:
                if "/" in a:
                    host, path = a.split("/", 1)
                    exc.append(f"*://{host}/{path}*")
                else:
                    exc.append(f"*://{a}/*")
                    exc.append(f"*://*.{a}/*")
            wf["Exceptions"] = exc
        if block_patterns:
            policies["WebsiteFilter"] = wf

    return {"policies": policies}


def build_chromium_policy(cfg: dict[str, Any]) -> dict[str, Any]:
    """Generate Chrome / Chromium / Brave / Edge managed policy JSON payload."""
    c = normalize_webshield_config(cfg)
    policy: dict[str, Any] = {}

    if c["lock_doh"]:
        policy["DnsOverHttpsMode"] = "off"
    if c["force_safesearch"]:
        policy["ForceGoogleSafeSearch"] = True
    if c["youtube_restrict"] > 0:
        policy["ForceYouTubeRestrict"] = c["youtube_restrict"]

    if c["enabled"]:
        blocklist: list[str] = [f"*{w}*" for w in c["blocked_words"]]
        blocklist.extend(c["blocked_urls"])
        if blocklist:
            policy["URLBlocklist"] = blocklist
        if c["allow_urls"]:
            policy["URLAllowlist"] = list(c["allow_urls"])

    return policy


def build_agent_payload(cfg: dict[str, Any]) -> dict[str, Any]:
    """Compact payload sent to WatchTower endpoints in heartbeat responses."""
    c = normalize_webshield_config(cfg)
    return {
        "enabled": c["enabled"],
        "revision": c["revision"],
        "firefox_policy": build_firefox_policy(c),
        "chromium_policy": build_chromium_policy(c),
    }


def build_linux_sync_script(cfg: dict[str, Any]) -> str:
    """Generate a self-contained root bash script to apply WebShield on any Linux PC."""
    c = normalize_webshield_config(cfg)
    ff_json = json.dumps(build_firefox_policy(c), indent=2)
    ch_json = json.dumps(build_chromium_policy(c), indent=2)
    return f"""#!/usr/bin/env bash
# CSI WebShield — Linux Browser Policy Installer (rev: {c['revision']})
set -euo pipefail

if [[ "${{EUID:-$(id -u)}}" -ne 0 ]]; then
  echo "Please run as root: sudo bash $0"
  exit 1
fi

mkdir -p /etc/firefox/policies
cat <<'CSI_FF_EOF' > /etc/firefox/policies/policies.json
{ff_json}
CSI_FF_EOF
chmod 644 /etc/firefox/policies/policies.json
if [[ -d /usr/lib/firefox/distribution ]]; then
  cp /etc/firefox/policies/policies.json /usr/lib/firefox/distribution/policies.json
  chmod 644 /usr/lib/firefox/distribution/policies.json
fi

for dir in \\
  /etc/opt/chrome/policies/managed \\
  /etc/chromium/policies/managed \\
  /etc/brave/policies/managed \\
  /etc/opt/edge/policies/managed; do
  mkdir -p "$dir"
  cat <<'CSI_CH_EOF' > "$dir/csi_webshield.json"
{ch_json}
CSI_CH_EOF
  chmod 644 "$dir/csi_webshield.json"
done

echo "CSI WebShield (rev {c['revision']}) applied! Restart Firefox/Chrome to activate."
"""


def build_windows_sync_script(cfg: dict[str, Any]) -> str:
    """Generate a self-contained Administrator PowerShell script for Windows 10/11 PCs."""
    c = normalize_webshield_config(cfg)
    ff_json = json.dumps(build_firefox_policy(c), indent=2).replace("'", "''")
    ch = build_chromium_policy(c)
    block_items = ch.get("URLBlocklist", [])
    allow_items = ch.get("URLAllowlist", [])

    def _ps_array(vals: list[str]) -> str:
        if not vals:
            return "@()"
        escaped = [f"'{v.replace(chr(39), chr(39)*2)}'" for v in vals]
        return "@(" + ", ".join(escaped) + ")"

    return f"""# CSI WebShield — Windows 10/11 Browser Policy Installer (rev: {c['revision']})
# Run in PowerShell as Administrator
$ErrorActionPreference = 'Stop'

# 1. Firefox Enterprise Policy
$ffDirs = @(
  "$env:ProgramFiles\\Mozilla Firefox\\distribution",
  "${{env:ProgramFiles(x86)}}\\Mozilla Firefox\\distribution"
)
$ffJson = @'
{ff_json}
'@
foreach ($d in $ffDirs) {{
  $parent = Split-Path $d -Parent
  if (Test-Path $parent) {{
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    Set-Content -Path (Join-Path $d "policies.json") -Value $ffJson -Encoding UTF8
  }}
}}

# 2. Chrome, Edge & Brave Managed Registry Policies
$regRoots = @(
  "HKLM:\\SOFTWARE\\Policies\\Google\\Chrome",
  "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge",
  "HKLM:\\SOFTWARE\\Policies\\BraveSoftware\\Brave"
)
$blockList = {_ps_array(block_items)}
$allowList = {_ps_array(allow_items)}

foreach ($root in $regRoots) {{
  New-Item -Path $root -Force | Out-Null
  {f'Set-ItemProperty -Path $root -Name "DnsOverHttpsMode" -Value "off" -Type String' if c['lock_doh'] else '# DoH lock disabled'}
  {f'Set-ItemProperty -Path $root -Name "ForceGoogleSafeSearch" -Value 1 -Type DWord' if c['force_safesearch'] else '# SafeSearch not forced'}
  {f'Set-ItemProperty -Path $root -Name "ForceYouTubeRestrict" -Value {c["youtube_restrict"]} -Type DWord' if c['youtube_restrict'] > 0 else '# YouTube restrict disabled'}

  $blPath = "$root\\URLBlocklist"
  if (Test-Path $blPath) {{ Remove-Item -Path $blPath -Recurse -Force }}
  if ($blockList.Count -gt 0) {{
    New-Item -Path $blPath -Force | Out-Null
    for ($i = 0; $i -lt $blockList.Count; $i++) {{
      Set-ItemProperty -Path $blPath -Name "$($i + 1)" -Value $blockList[$i] -Type String
    }}
  }}

  $alPath = "$root\\URLAllowlist"
  if (Test-Path $alPath) {{ Remove-Item -Path $alPath -Recurse -Force }}
  if ($allowList.Count -gt 0) {{
    New-Item -Path $alPath -Force | Out-Null
    for ($i = 0; $i -lt $allowList.Count; $i++) {{
      Set-ItemProperty -Path $alPath -Name "$($i + 1)" -Value $allowList[$i] -Type String
    }}
  }}
}}

Write-Host "CSI WebShield (rev {c['revision']}) applied to Firefox, Chrome, Edge & Brave! Restart browsers to activate." -ForegroundColor Green
"""


def build_macos_sync_script(cfg: dict[str, Any]) -> str:
    """Generate a self-contained root bash script for macOS (Firefox + Chrome/Brave/Edge managed plist)."""
    c = normalize_webshield_config(cfg)
    ff_json = json.dumps(build_firefox_policy(c), indent=2)
    ch_json = json.dumps(build_chromium_policy(c), indent=2)
    return f"""#!/usr/bin/env bash
# CSI WebShield — macOS Browser Policy Installer (rev: {c['revision']})
set -euo pipefail

if [[ "${{EUID:-$(id -u)}}" -ne 0 ]]; then
  echo "Please run with sudo: sudo bash $0"
  exit 1
fi

# 1. Firefox Enterprise Policy
if [[ -d "/Applications/Firefox.app/Contents/Resources" ]]; then
  mkdir -p "/Applications/Firefox.app/Contents/Resources/distribution"
  cat <<'CSI_FF_EOF' > "/Applications/Firefox.app/Contents/Resources/distribution/policies.json"
{ff_json}
CSI_FF_EOF
  chmod 644 "/Applications/Firefox.app/Contents/Resources/distribution/policies.json"
fi

# 2. Chrome, Brave & Edge Managed Preferences (.plist)
mkdir -p "/Library/Managed Preferences"
python3 - <<'CSI_PY_EOF'
import json, plistlib
from pathlib import Path

ch_policy = json.loads('''{ch_json}''')
targets = [
    "com.google.Chrome.plist",
    "com.brave.Browser.plist",
    "com.microsoft.Edge.plist",
]
for name in targets:
    p = Path("/Library/Managed Preferences") / name
    with p.open("wb") as f:
        plistlib.dump(ch_policy, f)
    p.chmod(0o644)
CSI_PY_EOF

echo "CSI WebShield (rev {c['revision']}) applied on macOS! Quit (Cmd+Q) and reopen Firefox/Chrome/Brave/Edge."
"""

