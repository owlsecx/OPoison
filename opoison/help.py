from __future__ import annotations

from . import constants as const_state
from .colours import C, color
from .constants import AUTHOR, CONFIG_FILE, LOG_DIR, TOOL_NAME, VERSION, WEBSITE
from .ui import _TW

def show_help():
    W = min(_TW, 76)
    B = "║"

    def hline(char="═"):
        print(color("╠" + char * (W-2) + "╣", C.CYAN))

    def row(text="", clr=C.WHITE, indent=2):
        inner  = " " * indent + text
        pad    = max(0, W - 2 - len(inner))
        print(color(B, C.CYAN) + color(inner, clr) + " " * pad + color(B, C.CYAN))

    def section_hdr(title):
        hline("─")
        row(f"  ◈  {title}", C.YELLOW + C.BOLD)
        hline("─")

    print()
    print(color("╔" + "═" * (W-2) + "╗", C.CYAN))
    title_text = f" {TOOL_NAME}  v{VERSION}  —  Help & Usage Guide "
    pad = max(0, W - 2 - len(title_text))
    print(color(B, C.CYAN) +
          color(title_text, C.BOLD + C.WHITE) +
          " " * pad +
          color(B, C.CYAN))
    sub_text  = f"   {WEBSITE}   |   Author: {AUTHOR} "
    pad2 = max(0, W - 2 - len(sub_text))
    print(color(B, C.CYAN) + color(sub_text, C.DIM) + " " * pad2 + color(B, C.CYAN))
    hline()

    section_hdr("DESCRIPTION")
    row("OPoison is a professional ARP spoof & MITM detection toolkit", C.WHITE)
    row("designed for Debian-based systems and OwlOS. It monitors,", C.WHITE)
    row("scans, and forensically analyses Layer 2 network threats.", C.WHITE)
    row()
    row("Requires: root / sudo  +  pip install scapy", C.DIM)

    section_hdr("MODULES")
    modules = [
        ("[1]", "Live Monitor",     "Real-time ARP spoof & MITM detection"),
        ("[2]", "ARP Network Scan", "Discover live hosts, find duplicate MACs"),
        ("[3]", "ARP Table",        "Inspect cache, cross-check, compare baseline"),
        ("[4]", "Traffic Sniffer",  "Passive multi-protocol packet capture"),
        ("[5]", "Gateway Guardian", "Continuous gateway (& host) MAC watch"),
        ("[6]", "Forensics",        "Baseline management, alerts, history"),
        ("[7]", "Settings",         "Tune defaults, paths, intervals, formats"),
    ]
    for num, name, desc in modules:
        row(f"  {num:<5} {name:<22} {desc}", C.WHITE)

    section_hdr("DETECTION ENGINES")
    detections = [
        ("IP-MAC Mismatch",       "Same IP replied by different MAC → ARP spoof"),
        ("Duplicate MAC",         "One MAC claiming multiple IPs → MITM pivot"),
        ("Gateway MAC Change",    "Gateway IP served by rogue MAC → poisoning"),
        ("VM / Tool MAC Prefix",  "Attacker using virtualised or tooled NIC"),
        ("Gratuitous ARP",        "Unsolicited ARP reply → spoof indicator"),
        ("Multi-IP MAC",          "MAC appears for 3+ IPs → proxy / redirector"),
        ("Baseline Deviation",    "Device fingerprint changed vs known-good state"),
    ]
    for name, desc in detections:
        row(f"  • {name:<26} {desc}", C.WHITE)

    section_hdr("RISK SCORE SCALE")
    bands = [
        ("0  – 29",  "LOW",      "Normal traffic — informational only"),
        ("30 – 59",  "MEDIUM",   "Suspicious — investigate immediately"),
        ("60 – 89",  "HIGH",     "Likely attack — isolate host"),
        ("90 – 100", "CRITICAL", "Active attack — act now"),
    ]
    for rng, label, desc in bands:
        lclr = C.GREEN if "LOW" in label else C.YELLOW if "MED" in label \
               else C.ORANGE if "HIGH" in label else C.RED + C.BOLD
        row(f"  {rng:<10}  {label:<10}  {desc}", lclr)

    section_hdr("EXPORT FORMATS")
    formats = [
        ("JSON",          "Structured, human-readable, machine-parseable"),
        ("CSV",           "Spreadsheet-compatible flat table"),
        ("Both",          "JSON + CSV in one operation"),
        ("Gzipped JSON",  "Compressed archive for long-term storage"),
    ]
    for fmt, desc in formats:
        row(f"  {fmt:<16} {desc}", C.WHITE)
    row()
    row(f"  Logs stored in: {str(LOG_DIR)}", C.DIM)
    row(f"  Config file   : {str(CONFIG_FILE)}", C.DIM)
    row(f"  Baseline file : {str(const_state.BASELINE_FILE)}", C.DIM)

    section_hdr("COMMAND-LINE FLAGS")
    flags = [
        ("--help",       "Show this help message and exit"),
        ("--version",    "Print version and exit"),
        ("--no-color",   "Disable ANSI colour output"),
        ("--monitor",    "Jump directly to Live Monitor"),
        ("--scan",       "Jump directly to ARP Scan"),
        ("--guardian",   "Jump directly to Gateway Guardian"),
        ("--sniffer",    "Jump directly to Traffic Sniffer"),
    ]
    for flag, desc in flags:
        row(f"  {flag:<18} {desc}", C.WHITE)

    section_hdr("USAGE EXAMPLES")
    examples = [
        ("sudo ./OPoison",           "Launch interactive menu"),
        ("sudo ./OPoison --monitor", "Start monitor directly"),
        ("sudo ./OPoison --scan",    "Start ARP scan directly"),
        ("sudo ./OPoison --no-color","Pipe-friendly mode"),
    ]
    for cmd, desc in examples:
        row(f"  {cmd:<38} {desc}", C.CYAN)

    hline()
    row(f"  OPoison {VERSION}  •  {WEBSITE}  •  GPL-2.0 License", C.DIM)
    print(color("╚" + "═" * (W-2) + "╝", C.CYAN))
    print()
