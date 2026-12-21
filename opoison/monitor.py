from __future__ import annotations

import sys
import threading
import time
from typing import Dict, List

from .colours import C, color, stamp, tstamp
from .constants import MAX_LOG_ROWS
from .deps import ARP, Ether, HAVE_SCAPY
from .logstore import log_alert
from .oui import lookup_oui
from .risk import arp_risk_score
from .ui import _print_alert

class MonitorState:
    def __init__(self):
        self.ip_mac_map   : Dict[str, str] = {}
        self.lock         = threading.Lock()
        self.alerts       : List[dict]     = []
        self.packet_count : int            = 0
        self.arp_count    : int            = 0
        self.start_time   : float          = time.time()
        self.running      : bool           = True
        self.gateway_ip   : str            = ""
        self.log_rows     : List[dict]     = []
        self.dns_map      : Dict[str, str] = {}   # ip → hostname
        self.rate_window  : List[float]    = []   # timestamps for rate calc

def _process_pkt(pkt, state: MonitorState):
    with state.lock:
        state.packet_count += 1
        now = time.time()
        state.rate_window.append(now)
        # Keep only last 5 seconds for rate
        state.rate_window = [t for t in state.rate_window if now - t <= 5]

    if not (HAVE_SCAPY and pkt.haslayer(ARP)):
        return

    arp_l   = pkt[ARP]
    src_ip  = arp_l.psrc
    src_mac = pkt[Ether].src if pkt.haslayer(Ether) else ""
    dst_ip  = arp_l.pdst
    op      = arp_l.op  # 1=request 2=reply

    if not src_ip or not src_mac:
        return

    # Skip self/link-local
    if src_ip.startswith("169.254") or src_ip == "0.0.0.0":
        return

    with state.lock:
        state.arp_count += 1
        known_mac = state.ip_mac_map.get(src_ip)

        row = {
            "time"   : tstamp(),
            "src_ip" : src_ip,
            "src_mac": src_mac,
            "dst_ip" : dst_ip,
            "op"     : "reply" if op == 2 else "request",
            "alert"  : "",
            "score"  : 0,
        }

        if known_mac is None:
            state.ip_mac_map[src_ip] = src_mac
            vendor = lookup_oui(src_mac)
            vendor_s = f" ({vendor})" if vendor else ""
            _print_alert("INFO",
                f"New device: {src_ip} → {src_mac}{vendor_s}")

        elif known_mac.lower() != src_mac.lower():
            score, reasons = arp_risk_score(
                state.ip_mac_map, src_ip, src_mac, state.gateway_ip)

            if src_ip == state.gateway_ip:
                level = "CRITICAL"
                msg   = f"GATEWAY ARP SPOOFING — {src_ip}"
                sub   = (f"Was: {known_mac}  →  Now: {src_mac}  "
                         f"| Risk: {score}/100")
                log_alert("CRITICAL/Gateway-Spoof", sub, src_ip, src_mac, score)
            else:
                level = "ALERT"
                msg   = f"ARP Spoof detected: {src_ip}"
                sub   = (f"Was: {known_mac}  →  Now: {src_mac}  "
                         f"| Risk: {score}/100")
                log_alert("ALERT/IP-MAC-Mismatch", sub, src_ip, src_mac, score)

            _print_alert(level, msg, sub)
            state.alerts.append({
                "time"    : stamp(), "level": level,
                "ip"      : src_ip, "old_mac": known_mac,
                "new_mac" : src_mac, "score": score, "reasons": reasons,
            })
            row["alert"] = level
            row["score"] = score

        if len(state.log_rows) < MAX_LOG_ROWS:
            state.log_rows.append(row)

def _status_thread(state: MonitorState):
    while state.running:
        elapsed  = time.time() - state.start_time
        n_pkts   = state.packet_count
        n_arp    = state.arp_count
        n_devs   = len(state.ip_mac_map)
        n_alts   = len(state.alerts)
        rate     = len(state.rate_window) / 5.0  # pkts/sec over last 5s
        a_clr    = C.RED + C.BOLD if n_alts > 0 else C.DIM
        sys.stdout.write(
            f"\r  {color('[»]', C.CYAN)} "
            f"Pkts:{color(str(n_pkts), C.WHITE)}  "
            f"ARP:{color(str(n_arp), C.YELLOW)}  "
            f"Hosts:{color(str(n_devs), C.CYAN)}  "
            f"Alerts:{color(str(n_alts), a_clr)}  "
            f"Rate:{color(f'{rate:.1f}/s', C.DIM)}  "
            f"Up:{color(f'{elapsed:.0f}s', C.DIM)}  "
            f"{color('Ctrl+C stop', C.DIM)}   "
        )
        sys.stdout.flush()
        time.sleep(0.5)
