from __future__ import annotations

import argparse

from .constants import AUTHOR, VERSION, WEBSITE

def _parse_args():
    ap = argparse.ArgumentParser(
        prog="OPoison",
        description=f"OPoison v{VERSION} — ARP Spoof & MITM Detection Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"  Website : {WEBSITE}\n  Author  : {AUTHOR}",
        add_help=False,
    )
    ap.add_argument("--help",     "-h",  action="store_true",
                    help="Show help and exit")
    ap.add_argument("--version",  "-v",  action="store_true",
                    help="Print version and exit")
    ap.add_argument("--no-color",        action="store_true",
                    help="Disable colour output")
    ap.add_argument("--monitor",         action="store_true",
                    help="Launch Live Monitor directly")
    ap.add_argument("--scan",            action="store_true",
                    help="Launch ARP Scan directly")
    ap.add_argument("--sniffer",         action="store_true",
                    help="Launch Traffic Sniffer directly")
    ap.add_argument("--guardian",        action="store_true",
                    help="Launch Gateway Guardian directly")
    ap.add_argument("--self-test", dest="self_test", action="store_true",
                    help="Run offline sandboxed self-test and exit")
    return ap.parse_args()
