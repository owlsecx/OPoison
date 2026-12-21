from __future__ import annotations

import re
import socket
import subprocess
from pathlib import Path
from typing import List, Optional

from . import config as cfg_state
from .colours import C, color
from .deps import HAVE_SCAPY, get_if_addr, get_if_hwaddr, get_if_list
from .ui import err, info, section, warn

def list_interfaces() -> List[str]:
    if HAVE_SCAPY:
        return [i for i in get_if_list()
                if "lo" not in i.lower() and i != "any"]
    try:
        out   = subprocess.check_output(["ip", "-o", "link"], text=True)
        ifaces = re.findall(r"\d+: (\S+?)[@:]", out)
        return [i for i in ifaces if i != "lo"]
    except: return []

def get_iface_info(iface: str) -> dict:
    """Return IP, MAC, speed for an interface."""
    result = {"ip": "", "mac": "", "speed": "", "state": ""}
    try:
        if HAVE_SCAPY:
            result["mac"] = get_if_hwaddr(iface)
            result["ip"]  = get_if_addr(iface)
        # State & speed via sysfs
        sp_f = Path(f"/sys/class/net/{iface}/speed")
        st_f = Path(f"/sys/class/net/{iface}/operstate")
        if sp_f.exists():
            try: result["speed"] = sp_f.read_text().strip() + " Mbps"
            except: pass
        if st_f.exists():
            result["state"] = st_f.read_text().strip()
    except: pass
    return result

def pick_interface(prompt: str = "Choose interface") -> Optional[str]:
    ifaces = list_interfaces()
    if not ifaces:
        err("No network interfaces found."); return None
    if len(ifaces) == 1:
        info(f"Auto-selected interface: {color(ifaces[0], C.WHITE)}")
        return ifaces[0]

    section("Available Interfaces")
    print(color(f"    {'#':<4} {'Interface':<14} {'IP':<18} {'MAC':<20} State", C.DIM))
    print(color("  " + "─" * 60, C.DIM))
    for i, iface in enumerate(ifaces):
        nfo    = get_iface_info(iface)
        state  = nfo.get("state", "")
        st_clr = C.GREEN if state == "up" else C.DIM
        nfo_ip  = nfo["ip"]
        nfo_mac = nfo["mac"]
        print(f"  {color('['+str(i+1)+']', C.GREEN)}  "
              f"{color(f'{iface:<14}', C.WHITE)}"
              f"{color(f'{nfo_ip:<18}', C.CYAN)}"
              f"{color(f'{nfo_mac:<20}', C.DIM)}"
              f"{color(state, st_clr)}")
    print()

    default = cfg_state.CFG.get("default_interface") or ifaces[0]
    raw = input(color(f"  [»] {prompt} [default: {default}]: ", C.CYAN)).strip()
    if not raw:
        return default
    try:
        idx = int(raw) - 1
        if 0 <= idx < len(ifaces):
            return ifaces[idx]
    except: pass
    if raw in ifaces:
        return raw
    warn(f"Unknown interface '{raw}', using {ifaces[0]}")
    return ifaces[0]

def get_local_ip(iface: str = None) -> str:
    if HAVE_SCAPY and iface:
        try:
            ip = get_if_addr(iface)
            if ip and ip != "0.0.0.0":
                return ip
        except: pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except: return "0.0.0.0"

def detect_gateway(local_ip: str = None) -> str:
    """Try to detect the default gateway."""
    if cfg_state.CFG.get("default_gateway"):
        return cfg_state.CFG["default_gateway"]
    # Try ip route
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"],
                                      text=True, stderr=subprocess.DEVNULL)
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        if m: return m.group(1)
    except: pass
    # Fallback: assume .1
    if local_ip:
        parts = local_ip.split(".")
        if len(parts) == 4:
            return ".".join(parts[:3]) + ".1"
    return ""

def seed_arp_table(ip_mac_map: dict):
    """Pre-populate from system ARP cache."""
    try:
        out = subprocess.check_output(["ip", "neigh"], text=True,
                                      stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            # Format: IP dev IFACE lladdr MAC state STATE
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                ip  = parts[0]
                mac = parts[idx + 1]
                if re.match(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
                    ip_mac_map[ip] = mac
    except:
        # Fallback: arp -n
        try:
            out = subprocess.check_output(["arp", "-n"], text=True,
                                          stderr=subprocess.DEVNULL)
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 3:
                    ip, mac = parts[0], parts[2]
                    if re.match(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
                        ip_mac_map[ip] = mac
        except: pass
