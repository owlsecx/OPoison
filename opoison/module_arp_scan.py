from __future__ import annotations

import ipaddress
import os
import socket
import time
from collections import defaultdict
from typing import Dict, List

from . import config as cfg_state
from .colours import C, color, datestamp, stamp
from .deps import ARP, Ether, HAVE_SCAPY, srp
from .export import do_export
from .logstore import log_alert, log_session
from .netiface import get_local_ip, pick_interface
from .oui import is_vm_mac, lookup_oui, resolve_hostname
from .ui import err, info, ok, print_header, section, warn

def module_arp_scan():
    print_header("ARP Network Scan — Discover Live Hosts")
    if not HAVE_SCAPY:
        err("Scapy required."); return
    if os.geteuid() != 0:
        err("Root privileges required."); return

    print()
    iface      = pick_interface("Select scan interface")
    if not iface: return

    local_ip      = get_local_ip(iface)
    default_cidr  = ".".join(local_ip.split(".")[:3]) + ".0/24"

    cidr_r = input(color(f"  [»] Target CIDR [{default_cidr}]: ", C.CYAN)).strip()
    cidr   = cidr_r if cidr_r else default_cidr

    timeout_r = input(color("  [»] Timeout seconds [default: 2]: ", C.CYAN)).strip()
    try: timeout = float(timeout_r) if timeout_r else 2.0
    except: timeout = 2.0

    retry_r = input(color("  [»] Retries [default: 1]: ", C.CYAN)).strip()
    try: retries = int(retry_r) if retry_r else 1
    except: retries = 1

    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        err(f"Invalid CIDR: {e}"); return

    total = sum(1 for _ in net.hosts())
    if total > cfg_state.CFG.get("max_scan_hosts", 1024):
        warn(f"Large scan: {total} hosts. This may take a while.")
        if input(color("  [»] Continue? [y/N]: ", C.CYAN)).strip().lower() != "y":
            return

    section("Scan Configuration")
    print(f"    {color('Interface :', C.CYAN)} {color(iface, C.WHITE)}")
    print(f"    {color('Target    :', C.CYAN)} {color(cidr, C.WHITE + C.BOLD)}")
    print(f"    {color('Hosts     :', C.CYAN)} {color(str(total), C.DIM)}")
    print(f"    {color('Timeout   :', C.CYAN)} {color(f'{timeout}s', C.DIM)}")
    print(f"    {color('Retries   :', C.CYAN)} {color(str(retries), C.DIM)}")
    print()

    info(f"Sending ARP broadcasts to {cidr}…")
    print()

    arp_pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(cidr))
    t0 = time.time()
    try:
        answered, _ = srp(arp_pkt, iface=iface,
                          timeout=timeout, retry=retries, verbose=False)
    except Exception as e:
        err(f"Scan failed: {e}"); return

    duration = time.time() - t0

    section(f"Scan Results — {color(str(len(answered)), C.WHITE)} hosts found  "
            f"in {color(f'{duration:.2f}s', C.DIM)}")

    if not answered:
        info("No hosts responded."); return

    print(color(f"    {'IP Address':<20} {'MAC Address':<20} {'Vendor':<18} {'Risk':<8} Notes",
                C.DIM))
    print(color("  " + "─" * 70, C.DIM))

    devices: List[dict] = []
    mac_to_ips: Dict[str, List[str]] = defaultdict(list)

    for _, recv in sorted(answered, key=lambda x: socket.inet_aton(x[1].psrc)):
        ip     = recv.psrc
        mac    = recv.hwsrc
        vendor = lookup_oui(mac) or "Unknown"
        vm_f   = is_vm_mac(mac)
        risk_s = color("VM/Tool", C.ORANGE) if vm_f else color("—", C.DIM)
        mac_to_ips[mac].append(ip)
        host   = resolve_hostname(ip)
        note   = color(f"  {host}", C.DIM) if host else ""

        print(f"    {color(f'{ip:<20}', C.CYAN)}"
              f"{color(f'{mac:<20}', C.WHITE)}"
              f"{color(f'{vendor:<18}', C.DIM)}"
              f"{risk_s:<8}{note}")
        devices.append({"ip": ip, "mac": mac, "vendor": vendor,
                         "vm": vm_f, "hostname": host})

    # Duplicate MAC detection
    dupes = {mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 1}
    if dupes:
        section("⚠  Duplicate MAC Warning — Possible MITM")
        for mac, ips in dupes.items():
            warn(f"MAC {color(mac, C.WHITE)} claims {len(ips)} IPs: "
                 f"{color(', '.join(ips), C.RED + C.BOLD)}")
            log_alert("SCAN/Duplicate-MAC",
                      f"{mac} → {', '.join(ips)}", ips[0], mac)
    else:
        print()
        ok("No duplicate MACs detected.")

    log_session("ARP-Scan", iface, duration, len(answered), len(dupes),
                {"cidr": cidr, "total_hosts": total})

    # Export
    print()
    if input(color("  [»] Export scan results? [y/N]: ",
                   C.YELLOW)).strip().lower() == "y":
        stem   = f"scan_{datestamp()}"
        report = {
            "timestamp"     : stamp(), "interface": iface,
            "cidr"          : cidr, "duration": round(duration, 2),
            "hosts_found"   : len(answered),
            "devices"       : devices,
            "duplicate_macs": {k: v for k, v in dupes.items()},
        }
        csv_fields = ["ip", "mac", "vendor", "vm", "hostname"]
        do_export(report, devices, stem, csv_fields)
