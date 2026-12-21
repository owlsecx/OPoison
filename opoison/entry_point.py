from __future__ import annotations

import sys

from .cli import _parse_args
from .colours import C, clear, color
from .constants import VERSION, WEBSITE
from .help import show_help
from .menu import main_menu
from .module_arp_scan import module_arp_scan
from .module_gateway import module_gateway_guardian
from .module_monitor import module_monitor
from .module_sniffer import module_sniffer
from .selftest import run_self_test
from .ui import banner

def main():
    global _NO_COLOR, C

    args = _parse_args()

    if args.no_color:
        # Re-blank all color codes
        for attr in vars(C):
            if not attr.startswith("_"):
                setattr(C, attr, "")

    if args.version:
        print(f"OPoison v{VERSION}  —  {WEBSITE}")
        sys.exit(0)

    if args.help:
        banner()
        show_help()
        sys.exit(0)

    if args.self_test:
        sys.exit(run_self_test())

    # Direct module launch
    if args.monitor:
        clear(); banner(); module_monitor()
        sys.exit(0)
    if args.scan:
        clear(); banner(); module_arp_scan()
        sys.exit(0)
    if args.sniffer:
        clear(); banner(); module_sniffer()
        sys.exit(0)
    if args.guardian:
        clear(); banner(); module_gateway_guardian()
        sys.exit(0)

    # Interactive menu
    try:
        main_menu()
    except EOFError:
        print(color(f"\n\n  [✔] Goodbye! — {WEBSITE}\n", C.GREEN))
        sys.exit(0)
