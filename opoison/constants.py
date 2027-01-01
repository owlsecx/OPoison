from __future__ import annotations

import os
from pathlib import Path

VERSION       = "2.0.0"
TOOL_NAME     = "OPoison"
AUTHOR        = "khaled.s.haddad"
WEBSITE       = "owlsec.org"

# Storage paths (XDG-aware)
_BASE_DIR     = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "opoison"
try:
    _BASE_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    pass

HISTORY_FILE  = _BASE_DIR / "history.json"
ALERTS_FILE   = _BASE_DIR / "alerts.json"
CONFIG_FILE   = _BASE_DIR / "config.json"
BASELINE_FILE = _BASE_DIR / "baseline.json"
LOG_DIR       = _BASE_DIR / "logs"
try:
    LOG_DIR.mkdir(exist_ok=True)
except OSError:
    pass

MAX_ALERTS    = 1000
MAX_HISTORY   = 200
MAX_LOG_ROWS  = 50000
