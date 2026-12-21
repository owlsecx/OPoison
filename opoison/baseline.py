from __future__ import annotations

import hashlib
import json
from typing import List

from . import constants as const_state
from .colours import stamp
from .ui import err, ok

def load_baseline() -> dict:
    try:
        if const_state.BASELINE_FILE.exists():
            return json.loads(const_state.BASELINE_FILE.read_text())
    except: pass
    return {}

def save_baseline(ip_mac_map: dict):
    try:
        bl = {
            "timestamp": stamp(),
            "devices"  : ip_mac_map,
            "hash"     : hashlib.sha256(
                json.dumps(ip_mac_map, sort_keys=True).encode()
            ).hexdigest()[:12],
        }
        const_state.BASELINE_FILE.write_text(json.dumps(bl, indent=2))
        ok(f"Baseline saved: {len(ip_mac_map)} devices  [{bl['hash']}]")
    except Exception as e:
        err(f"Baseline save failed: {e}")

def compare_with_baseline(ip_mac_map: dict) -> List[dict]:
    """Return list of anomalies vs stored baseline."""
    bl   = load_baseline()
    devs = bl.get("devices", {})
    if not devs:
        return []
    issues = []
    for ip, mac in ip_mac_map.items():
        if ip in devs and devs[ip].lower() != mac.lower():
            issues.append({"ip": ip, "baseline_mac": devs[ip], "current_mac": mac})
    for ip in devs:
        if ip not in ip_mac_map:
            issues.append({"ip": ip, "baseline_mac": devs[ip], "current_mac": "ABSENT"})
    return issues
