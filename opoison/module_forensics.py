from __future__ import annotations

import json

from .baseline import compare_with_baseline, load_baseline, save_baseline
from .colours import C, color, datestamp
from .constants import ALERTS_FILE, HISTORY_FILE
from .export import do_export
from .netiface import seed_arp_table
from .oui import lookup_oui
from .ui import err, ok, print_header, section, warn
from .views import _show_alerts, _show_history

def module_forensics():
    print_header("Forensics & Baseline Manager")

    while True:
        print()
        print(f"  {color('[1]', C.GREEN)}  View saved baseline")
        print(f"  {color('[2]', C.GREEN)}  Build baseline from current ARP table")
        print(f"  {color('[3]', C.GREEN)}  Compare ARP table with baseline")
        print(f"  {color('[4]', C.GREEN)}  View full alert log  ({ALERTS_FILE})")
        print(f"  {color('[5]', C.GREEN)}  View session history ({HISTORY_FILE})")
        print(f"  {color('[6]', C.GREEN)}  Export all alerts to file")
        print(f"  {color('[7]', C.GREEN)}  Clear alert log")
        print(f"  {color('[8]', C.GREEN)}  Clear session history")
        print(f"  {color('[B]', C.YELLOW)} Back to main menu")
        print()
        choice = input(color("  [»] Option: ", C.CYAN)).strip().upper()

        if choice == "B":
            return

        elif choice == "1":
            bl = load_baseline()
            if not bl:
                err("No baseline saved."); continue
            section(f"Baseline — saved {bl.get('timestamp','?')}  "
                    f"[hash: {bl.get('hash','?')}]")
            devs = bl.get("devices", {})
            print(color(f"    {'IP Address':<20} {'MAC Address':<20} Vendor", C.DIM))
            print(color("  " + "─" * 55, C.DIM))
            for ip, mac in sorted(devs.items()):
                vendor = lookup_oui(mac)
                print(f"    {color(f'{ip:<20}', C.CYAN)}"
                      f"{color(f'{mac:<20}', C.WHITE)}"
                      f"{color(vendor, C.DIM)}")
            print(f"\n  {color(str(len(devs)), C.WHITE)} devices in baseline.")

        elif choice == "2":
            current: dict = {}
            seed_arp_table(current)
            if not current:
                err("ARP table empty — run a scan first."); continue
            save_baseline(current)

        elif choice == "3":
            current: dict = {}
            seed_arp_table(current)
            issues = compare_with_baseline(current)
            if not issues:
                ok("No differences from baseline.")
            else:
                section("Anomalies vs Baseline")
                for iss in issues:
                    warn(f"{iss['ip']}  baseline={iss['baseline_mac']}"
                         f"  current={iss['current_mac']}")

        elif choice == "4":
            _show_alerts()

        elif choice == "5":
            _show_history()

        elif choice == "6":
            if not ALERTS_FILE.exists():
                err("No alerts file."); continue
            try:
                alerts = json.loads(ALERTS_FILE.read_text())
            except: err("Could not read alerts."); continue
            stem   = f"alerts_export_{datestamp()}"
            rows   = alerts
            fields = ["timestamp","type","detail","src_ip","src_mac","risk_score"]
            do_export({"alerts": alerts}, rows, stem, fields)

        elif choice == "7":
            if input(color("  [»] Confirm clear alert log? [yes/N]: ",
                           C.RED)).strip().lower() == "yes":
                try: ALERTS_FILE.unlink()
                except: pass
                ok("Alert log cleared.")

        elif choice == "8":
            if input(color("  [»] Confirm clear history? [yes/N]: ",
                           C.RED)).strip().lower() == "yes":
                try: HISTORY_FILE.unlink()
                except: pass
                ok("Session history cleared.")
