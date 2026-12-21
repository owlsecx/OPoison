from __future__ import annotations

import os
import shutil

from . import config as cfg_state
from .colours import C, color, tstamp
from .constants import AUTHOR, VERSION, WEBSITE
from .deps import HAVE_SCAPY, _beep

_TW = shutil.get_terminal_size((80, 24)).columns

def _line(char="─", clr=C.CYAN, width=None):
    w = width or min(_TW - 2, 72)
    print(color(char * w, clr))

def banner():
    w = min(_TW, 74)
    print()
    print(color(r"""
  ██████╗ ██████╗  ██████╗ ██╗███████╗ ██████╗ ███╗   ██╗
 ██╔═══██╗██╔══██╗██╔═══██╗██║██╔════╝██╔═══██╗████╗  ██║
 ██║   ██║██████╔╝██║   ██║██║███████╗██║   ██║██╔██╗ ██║
 ██║   ██║██╔═══╝ ██║   ██║██║╚════██║██║   ██║██║╚██╗██║
 ╚██████╔╝██║     ╚██████╔╝██║███████║╚██████╔╝██║ ╚████║
  ╚═════╝ ╚═╝      ╚═════╝ ╚═╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝""", C.CYAN))
    print()
    print(color(f"  {'ARP Spoof & MITM Detection Engine':^56}  v{VERSION}", C.MAGENTA + C.BOLD))
    print(color(f"  {'Monitor · Detect · Scan · Alert · Forensics':^56}", C.WHITE))
    print()
    scapy_s = color("Scapy ✔", C.GREEN) if HAVE_SCAPY else color("Scapy ✘  (pip install scapy)", C.RED)
    root_s  = color("root ✔", C.GREEN) if os.geteuid() == 0 else color("root ✘  (limited)", C.YELLOW)
    print(color("  Author  : ", C.DIM) + color(AUTHOR, C.CYAN) +
          color("   |   Website : ", C.DIM) + color(WEBSITE, C.CYAN))
    print(color("  Engine  : ", C.DIM) + scapy_s + color("   |   ", C.DIM) + root_s)
    _line()
    print()

def print_header(title: str):
    print()
    _line()
    pad = max(0, (min(_TW-2, 72) - len(title) - 2) // 2)
    print(color(" " * pad + "◈  " + title + "  ◈", C.BOLD + C.CYAN))
    _line()

def section(title: str):
    print()
    print(color(f"  ┌─ {title}", C.YELLOW + C.BOLD))

def ok(msg):     print(f"  {color('[✔]', C.GREEN)} {color(msg, C.WHITE)}")
def err(msg):    print(f"  {color('[✘]', C.RED)} {color(msg, C.WHITE)}")
def info(msg):   print(f"  {color('[*]', C.CYAN)} {color(msg, C.DIM)}")
def warn(msg):   print(f"  {color('[!]', C.ORANGE)} {color(msg, C.WHITE)}")

def alert(msg, sub=""):
    ts = tstamp()
    print(f"\r  {color('['+ts+']', C.DIM)} {color('[ ALERT ]', C.ORANGE + C.BOLD)} "
          f"{color(msg, C.ORANGE + C.BOLD)}")
    if sub: print(f"           {color(sub, C.DIM)}")

def critical(msg, sub=""):
    ts = tstamp()
    print(f"\r  {color('['+ts+']', C.DIM)} {color('[CRITICAL]', C.RED + C.BOLD)} "
          f"{color(msg, C.RED + C.BOLD)}")
    if sub: print(f"           {color(sub, C.DIM)}")
    if cfg_state.CFG.get("alert_sound"):
        _beep()

def _print_alert(level: str, msg: str, sub: str = ""):
    if level == "CRITICAL":
        critical(msg, sub)
    elif level == "ALERT":
        alert(msg, sub)
    else:
        ts = tstamp()
        print(f"\r  {color('['+ts+']', C.DIM)} {color('[  INFO  ]', C.DIM)} {color(msg, C.DIM)}")
        if sub: print(f"           {color(sub, C.DIM)}")

def progress_bar(current: int, total: int, width: int = 30, label: str = "") -> str:
    pct    = current / max(total, 1)
    filled = int(pct * width)
    bar    = color("█" * filled, C.CYAN) + color("░" * (width - filled), C.DIM)
    pct_s  = color(f" {pct*100:>5.1f}%", C.WHITE)
    lbl    = color(f" {label}", C.DIM) if label else ""
    return f"  [{bar}]{pct_s}{lbl}"

def risk_bar(score: int) -> str:
    filled = int(score / 100 * 20)
    clr = C.GREEN if score < 30 else C.ORANGE if score < 60 else C.RED
    return color("█" * filled, clr) + color("░" * (20 - filled), C.DIM)

def risk_label(score: int) -> str:
    if score < 30:  return color("LOW",      C.GREEN)
    if score < 60:  return color("MEDIUM",   C.YELLOW)
    if score < 90:  return color("HIGH",     C.ORANGE)
    return color("CRITICAL", C.RED + C.BOLD)
