from __future__ import annotations

import sys
import time

from .colours import C, clear, color, pause
from .constants import WEBSITE
from .help import show_help
from .module_arp_scan import module_arp_scan
from .module_arp_table import module_arp_table
from .module_forensics import module_forensics
from .module_gateway import module_gateway_guardian
from .module_monitor import module_monitor
from .module_sniffer import module_sniffer
from .settings import module_settings
from .ui import _line, banner, err

def main_menu():
    while True:
        clear()
        banner()
        print(color("  [1]", C.GREEN)  + color("  Live Monitor       ", C.WHITE) +
              color("─ Real-time ARP spoof & MITM detection",         C.DIM))
        print(color("  [2]", C.GREEN)  + color("  ARP Network Scan   ", C.WHITE) +
              color("─ Discover hosts, detect duplicate MACs",         C.DIM))
        print(color("  [3]", C.GREEN)  + color("  ARP Table          ", C.WHITE) +
              color("─ Inspect & cross-check system ARP cache",        C.DIM))
        print(color("  [4]", C.GREEN)  + color("  Traffic Sniffer    ", C.WHITE) +
              color("─ Passive multi-protocol packet capture",         C.DIM))
        print(color("  [5]", C.GREEN)  + color("  Gateway Guardian   ", C.WHITE) +
              color("─ Continuous watch on gateway & host MACs",       C.DIM))
        print(color("  [6]", C.CYAN)   + color("  Forensics          ", C.WHITE) +
              color("─ Baseline · Alerts · History · Export",          C.DIM))
        print(color("  [7]", C.CYAN)   + color("  Settings           ", C.WHITE) +
              color("─ Configure defaults and preferences",            C.DIM))
        print()
        print(color("  [H]", C.YELLOW) + color("  Help               ", C.WHITE) +
              color("─ Full usage guide with all features",            C.DIM))
        print(color("  [X]", C.RED)    + color("  Exit", C.WHITE))
        print()
        _line()
        print()
        try:
            choice = input(color("  [»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {WEBSITE}\n", C.GREEN))
            sys.exit(0)

        dispatch = {
            "1": module_monitor,
            "2": module_arp_scan,
            "3": module_arp_table,
            "4": module_sniffer,
            "5": module_gateway_guardian,
            "6": module_forensics,
            "7": module_settings,
        }

        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {WEBSITE}\n", C.GREEN))
            sys.exit(0)
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        elif choice in dispatch:
            clear()
            fn = dispatch[choice]
            # Forensics & Settings have their own sub-loops
            if choice in ("6", "7"):
                fn()
            else:
                fn(); pause()
        else:
            err("Invalid option. Type H for help.")
            time.sleep(1)
