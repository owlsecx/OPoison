from __future__ import annotations

import json

from .colours import C, color
from .constants import ALERTS_FILE, HISTORY_FILE
from .ui import err, print_header, risk_bar, section

def _show_alerts():
    print_header("Alert History")
    if not ALERTS_FILE.exists():
        err("No alerts recorded."); return
    try:
        alerts = json.loads(ALERTS_FILE.read_text())
    except:
        err("Could not read alerts."); return

    section(f"Alerts — {len(alerts)} total  (showing last 50)")
    print(color(f"    {'Timestamp':<21} {'Type':<32} {'IP':<18} Risk", C.DIM))
    print(color("  " + "─" * 72, C.DIM))
    for e in alerts[-50:]:
        t_clr  = C.RED + C.BOLD if "CRITICAL" in e.get("type", "") else C.ORANGE
        ts     = e.get("timestamp","")[:19]
        typ    = e.get("type","")[:30]
        ip_s   = e.get("src_ip","")[:16]
        score  = e.get("risk_score", 0)
        bar    = risk_bar(score)
        print(f"    {color(ts, C.WHITE)}  {color(f'{typ:<32}', t_clr)}"
              f"{color(f'{ip_s:<18}', C.DIM)}[{bar}]")
    print()

def _show_history():
    print_header("Session History")
    if not HISTORY_FILE.exists():
        err("No history found."); return
    try:
        history = json.loads(HISTORY_FILE.read_text())
    except:
        err("Could not read history."); return

    section(f"Sessions — {len(history)} total  (showing last 25)")
    print(color(f"    {'Timestamp':<21} {'Mode':<16} {'Iface':<10} "
                f"{'Pkts':<8} Alerts", C.DIM))
    print(color("  " + "─" * 64, C.DIM))
    for e in history[-25:]:
        a_clr = C.RED + C.BOLD if e.get("alerts", 0) > 0 else C.DIM
        ts    = e.get("timestamp","")[:19]
        mode  = e.get("mode","")[:14]
        iface = e.get("interface","")[:8]
        pkts  = str(e.get("packets", 0))
        alts  = str(e.get("alerts", 0))
        print(f"    {color(ts, C.WHITE)}  {color(f'{mode:<16}', C.CYAN)}"
              f"{color(f'{iface:<10}', C.DIM)}"
              f"{color(f'{pkts:<8}', C.DIM)}"
              f"{color(alts, a_clr)}")
    print()
