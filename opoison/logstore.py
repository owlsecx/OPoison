from __future__ import annotations

import json

from .colours import stamp
from .constants import ALERTS_FILE, HISTORY_FILE, MAX_ALERTS, MAX_HISTORY

def log_alert(atype: str, detail: str, src_ip: str = "", src_mac: str = "",
              score: int = 0, extra: dict = None):
    try:
        alerts = []
        if ALERTS_FILE.exists():
            try: alerts = json.loads(ALERTS_FILE.read_text())
            except: alerts = []
        entry = {
            "timestamp" : stamp(),
            "type"      : atype,
            "detail"    : detail,
            "src_ip"    : src_ip,
            "src_mac"   : src_mac,
            "risk_score": score,
        }
        if extra: entry.update(extra)
        alerts.append(entry)
        ALERTS_FILE.write_text(json.dumps(alerts[-MAX_ALERTS:], indent=2))
    except: pass

def log_session(mode: str, iface: str, duration: float,
                packets: int, alerts_found: int, extra: dict = None):
    try:
        history = []
        if HISTORY_FILE.exists():
            try: history = json.loads(HISTORY_FILE.read_text())
            except: history = []
        entry = {
            "timestamp" : stamp(),
            "mode"      : mode,
            "interface" : iface,
            "duration"  : round(duration, 1),
            "packets"   : packets,
            "alerts"    : alerts_found,
        }
        if extra: entry.update(extra)
        history.append(entry)
        HISTORY_FILE.write_text(json.dumps(history[-MAX_HISTORY:], indent=2))
    except: pass
