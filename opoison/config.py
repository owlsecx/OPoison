from __future__ import annotations

import json

from .constants import CONFIG_FILE, LOG_DIR

_DEFAULT_CONFIG = {
    "default_interface"   : "",
    "default_gateway"     : "",
    "default_timeout"     : 2.0,
    "default_interval"    : 5.0,
    "alert_sound"         : False,
    "auto_export"         : False,
    "export_format"       : "json",   # json | csv | both
    "export_path"         : str(LOG_DIR),
    "risk_threshold_alert": 30,
    "risk_threshold_crit" : 60,
    "color_scheme"        : "default",
    "show_vendor"         : True,
    "resolve_hostnames"   : False,
    "max_scan_hosts"      : 1024,
}

def _load_config() -> dict:
    try:
        if CONFIG_FILE.exists():
            stored = json.loads(CONFIG_FILE.read_text())
            cfg = dict(_DEFAULT_CONFIG)
            cfg.update(stored)
            return cfg
    except: pass
    return dict(_DEFAULT_CONFIG)

def _save_config(cfg: dict):
    try:
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2))
    except: pass

CFG = _load_config()
