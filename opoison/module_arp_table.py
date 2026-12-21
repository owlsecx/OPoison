from __future__ import annotations

import os
import re
import subprocess
from collections import defaultdict
from typing import Dict, List

from .baseline import compare_with_baseline
from .colours import C, color, datestamp, stamp
from .deps import ARP, Ether, HAVE_SCAPY, srp
from .export import do_export
from .logstore import log_alert
from .netiface import get_local_ip, pick_interface
from .oui import lookup_oui
from .ui import err, info, ok, print_header, section, warn

def module_arp_table():
    print_header("ARP Table Inspector & Cross-Checker")

    section("System ARP Cache  (ip neigh)")
    entries: List[dict] = []

    # Primary: ip neigh
    try:
        out = subprocess.check_output(["ip", "neigh"], text=True,
                                      stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                ip  = parts[0]
                mac = parts[idx + 1]
                dev = parts[2] if len(parts) > 2 else ""
                state_idx = idx + 2
                nstate = parts[state_idx] if len(parts) > state_idx else ""
                if re.match(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac):
                    entries.append({"ip": ip, "mac": mac,
                                    "iface": dev, "state": nstate})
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
                        entries.append({"ip": ip, "mac": mac,
                                        "iface": "", "state": ""})
        except Exception as e:
            err(f"Could not read ARP table: {e}"); return

    if not entries:
        info("ARP table is empty."); return

    mac_to_ips: Dict[str, List[str]] = defaultdict(list)
    for e in entries:
        mac_to_ips[e["mac"]].append(e["ip"])

    print(color(f"    {'IP Address':<20} {'MAC Address':<20} {'Vendor':<18} "
                f"{'Iface':<8} State", C.DIM))
    print(color("  " + "─" * 70, C.DIM))

    for e in entries:
        ip     = e["ip"]
        mac    = e["mac"]
        vendor = lookup_oui(mac) or ""
        iface  = e.get("iface", "")
        state  = e.get("state", "")
        is_dup = len(mac_to_ips[mac]) > 1
        mac_clr = C.RED + C.BOLD if is_dup else C.WHITE
        st_clr  = C.GREEN if state == "REACHABLE" else C.DIM
        dup_tag = color(" ← DUP", C.RED + C.BOLD) if is_dup else ""

        print(f"    {color(f'{ip:<20}', C.CYAN)}"
              f"{color(f'{mac:<20}', mac_clr)}"
              f"{color(f'{vendor:<18}', C.DIM)}"
              f"{color(f'{iface:<8}', C.DIM)}"
              f"{color(state, st_clr)}{dup_tag}")

    dupes = {mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 1}
    if dupes:
        print()
        section("⚠  Duplicate MAC Addresses Detected")
        for mac, ips in dupes.items():
            warn(f"MAC {color(mac, C.WHITE)} is claimed by: "
                 f"{color(', '.join(ips), C.RED + C.BOLD)}")
            log_alert("ARP-TABLE/Duplicate-MAC",
                      f"{mac} → {', '.join(ips)}", ips[0], mac)
    else:
        print(); ok("No duplicate MACs found in ARP table.")

    # Baseline comparison
    print()
    if input(color("  [»] Compare against saved baseline? [y/N]: ",
                   C.CYAN)).strip().lower() == "y":
        current_map = {e["ip"]: e["mac"] for e in entries}
        issues = compare_with_baseline(current_map)
        if issues:
            section("Baseline Comparison Anomalies")
            for iss in issues:
                warn(f"{iss['ip']}: baseline={iss['baseline_mac']}  "
                     f"current={iss['current_mac']}")
        else:
            ok("ARP table matches baseline.")

    # Live cross-check
    print()
    if (HAVE_SCAPY and os.geteuid() == 0 and
            input(color("  [»] Cross-check with live ARP scan? [y/N]: ",
                        C.CYAN)).strip().lower() == "y"):
        iface    = pick_interface()
        local_ip = get_local_ip(iface)
        cidr     = ".".join(local_ip.split(".")[:3]) + ".0/24"
        info(f"Live scanning {cidr}…")
        try:
            pkt      = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
            answered, _ = srp(pkt, iface=iface, timeout=2, verbose=False)
            live_map = {recv.psrc: recv.hwsrc for _, recv in answered}
            section("Cross-Check: ARP Cache vs Live Scan")
            mismatches = 0
            for ip, mac in live_map.items():
                cached = next((e["mac"] for e in entries if e["ip"] == ip), None)
                if cached and cached.lower() != mac.lower():
                    warn(f"Mismatch  {ip}: cache={cached}  live={mac}")
                    log_alert("ARP-TABLE/Live-Mismatch",
                              f"{ip}: cache={cached}, live={mac}", ip, mac)
                    mismatches += 1
            if mismatches == 0:
                ok("ARP cache matches live scan perfectly.")
        except Exception as e:
            err(f"Live scan error: {e}")

    # Export
    print()
    if input(color("  [»] Export ARP table? [y/N]: ",
                   C.YELLOW)).strip().lower() == "y":
        stem   = f"arptable_{datestamp()}"
        report = {"timestamp": stamp(), "entries": entries,
                  "duplicate_macs": {k: v for k, v in dupes.items()}}
        csv_fields = ["ip", "mac", "vendor", "iface", "state"]
        do_export(report, entries, stem, csv_fields)
