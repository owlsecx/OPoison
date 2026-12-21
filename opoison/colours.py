from __future__ import annotations

import os
import sys
from datetime import datetime

_NO_COLOR = os.environ.get("NO_COLOR") or not sys.stdout.isatty()

class C:
    RED     = "" if _NO_COLOR else "\033[91m"
    GREEN   = "" if _NO_COLOR else "\033[92m"
    YELLOW  = "" if _NO_COLOR else "\033[93m"
    CYAN    = "" if _NO_COLOR else "\033[96m"
    WHITE   = "" if _NO_COLOR else "\033[97m"
    BOLD    = "" if _NO_COLOR else "\033[1m"
    RESET   = "" if _NO_COLOR else "\033[0m"
    MAGENTA = "" if _NO_COLOR else "\033[95m"
    BLUE    = "" if _NO_COLOR else "\033[94m"
    DIM     = "" if _NO_COLOR else "\033[2m"
    ORANGE  = "" if _NO_COLOR else "\033[38;5;214m"
    BGRED   = "" if _NO_COLOR else "\033[41m"
    BGYELLOW= "" if _NO_COLOR else "\033[43m"
    UNDER   = "" if _NO_COLOR else "\033[4m"

def color(text, clr):
    return f"{clr}{text}{C.RESET}" if not _NO_COLOR else str(text)

def clear():
    os.system("cls" if os.name == "nt" else "clear")

def pause():
    input(color("\n  [↩] Press Enter to return to main menu...", C.YELLOW))

def stamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def tstamp():
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]

def datestamp():
    return datetime.now().strftime("%Y%m%d_%H%M%S")
