from __future__ import annotations

from . import config as cfg_state
from .colours import C, color
from .config import _DEFAULT_CONFIG, _save_config
from .ui import err, ok, print_header

def module_settings():
    print_header("Settings & Configuration")

    while True:
        print()
        print(color(f"    {'Key':<28} {'Value'}", C.DIM))
        print(color("  " + "─" * 55, C.DIM))
        keys = list(_DEFAULT_CONFIG.keys())
        for i, k in enumerate(keys):
            val = cfg_state.CFG.get(k, _DEFAULT_CONFIG[k])
            print(f"  {color('['+str(i+1)+']', C.GREEN)}  "
                  f"{color(f'{k:<28}', C.WHITE)}"
                  f"{color(str(val), C.CYAN)}")
        print(f"\n  {color('[S]', C.YELLOW)}  Save   "
              f"{color('[R]', C.ORANGE)}  Reset to defaults   "
              f"{color('[B]', C.RED)}  Back")
        print()
        raw = input(color("  [»] Edit setting # (or S/R/B): ", C.CYAN)).strip().upper()

        if raw == "B":
            return
        elif raw == "S":
            _save_config(cfg_state.CFG)
            ok("Configuration saved.")
        elif raw == "R":
            cfg_state.CFG = dict(_DEFAULT_CONFIG)
            _save_config(cfg_state.CFG)
            ok("Reset to defaults.")
        else:
            try:
                idx = int(raw) - 1
                if 0 <= idx < len(keys):
                    key = keys[idx]
                    cur = cfg_state.CFG.get(key)
                    new_raw = input(color(
                        f"  [»] New value for {key} [{cur}]: ", C.CYAN)).strip()
                    if new_raw:
                        # Type coercion
                        if isinstance(cur, bool):
                            cfg_state.CFG[key] = new_raw.lower() in ("true", "1", "yes")
                        elif isinstance(cur, int):
                            try: cfg_state.CFG[key] = int(new_raw)
                            except: err("Expected integer.")
                        elif isinstance(cur, float):
                            try: cfg_state.CFG[key] = float(new_raw)
                            except: err("Expected float.")
                        else:
                            cfg_state.CFG[key] = new_raw
                        ok(f"{key} = {cfg_state.CFG[key]}")
            except: pass
