from __future__ import annotations

import os
import socket
import threading
import time

from .baseline import compare_with_baseline, save_baseline
from .colours import C, color, datestamp, stamp
from .deps import HAVE_SCAPY, sniff
from .export import do_export
from .logstore import log_session
from .monitor import MonitorState, _process_pkt, _status_thread
from .netiface import detect_gateway, get_local_ip, pick_interface, seed_arp_table
from .oui import is_vm_mac, lookup_oui
from .ui import err, print_header, risk_bar, risk_label, section, warn

def module_monitor():
    print_header("Live ARP Monitor — MITM / Spoof Detection")
    if not HAVE_SCAPY:
        err("Scapy is required.  →  pip install scapy"); return
    if os.geteuid() != 0:
        err("Root privileges required.  →  sudo ./OPoison"); return

    print()
    iface = pick_interface("Select monitoring interface")
    if not iface: return

    local_ip   = get_local_ip(iface)
    default_gw = detect_gateway(local_ip)

    gw_r = input(color(
        f"  [»] Gateway IP [detected: {default_gw or 'none'}]: ", C.CYAN)).strip()
    gateway_ip = gw_r if gw_r else default_gw

    bpf_r = input(color("  [»] BPF filter [default: arp]: ", C.CYAN)).strip()
    bpf   = bpf_r if bpf_r else "arp"

    use_bl = input(color("  [»] Load & compare with saved baseline? [y/N]: ",
                          C.CYAN)).strip().lower() == "y"

    state = MonitorState()
    state.gateway_ip = gateway_ip
    seed_arp_table(state.ip_mac_map)

    if use_bl:
        bl_issues = compare_with_baseline(state.ip_mac_map)
        if bl_issues:
            section("Baseline Anomalies at Start")
            for iss in bl_issues:
                warn(f"{iss['ip']}: baseline={iss['baseline_mac']}  "
                     f"current={iss['current_mac']}")

    section("Monitor Configuration")
    print(f"    {color('Interface  :', C.CYAN)} {color(iface, C.WHITE + C.BOLD)}")
    print(f"    {color('Local IP   :', C.CYAN)} {color(local_ip, C.WHITE)}")
    print(f"    {color('Gateway    :', C.CYAN)} {color(gateway_ip or 'unset', C.WHITE)}")
    print(f"    {color('BPF filter :', C.CYAN)} {color(bpf, C.DIM)}")
    print(f"    {color('Baseline   :', C.CYAN)} {color(str(len(state.ip_mac_map))+' devices seeded', C.DIM)}")
    print()
    warn("Monitoring active — press Ctrl+C to stop.")
    print()

    stat_t = threading.Thread(target=_status_thread, args=(state,), daemon=True)
    stat_t.start()

    t0 = time.time()
    try:
        sniff(iface=iface, filter=bpf,
              prn=lambda p: _process_pkt(p, state),
              store=False,
              stop_filter=lambda p: not state.running)
    except KeyboardInterrupt:
        pass
    finally:
        state.running = False

    duration = time.time() - t0
    print(); print()

    section("Session Report")
    print(f"    {color('Duration  :', C.CYAN)} {color(f'{duration:.1f}s', C.WHITE)}")
    print(f"    {color('Packets   :', C.CYAN)} {color(str(state.packet_count), C.WHITE)}")
    print(f"    {color('ARP pkts  :', C.CYAN)} {color(str(state.arp_count), C.YELLOW)}")
    print(f"    {color('Devices   :', C.CYAN)} {color(str(len(state.ip_mac_map)), C.WHITE)}")
    n_alts = len(state.alerts)
    a_clr  = C.RED + C.BOLD if n_alts else C.DIM
    print(f"    {color('Alerts    :', C.CYAN)} {color(str(n_alts), a_clr)}")

    if state.alerts:
        section("Alerts Summary")
        for a in state.alerts:
            lvl_clr = C.RED + C.BOLD if a["level"] == "CRITICAL" else C.ORANGE
            bar     = risk_bar(a["score"])
            lbl     = risk_label(a["score"])
            print(f"  {color('[!]', lvl_clr)} {color(a['ip'], C.WHITE)}  "
                  f"{color(a['old_mac'], C.DIM)} → {color(a['new_mac'], C.RED+C.BOLD)}"
                  f"  [{bar}] {lbl} {color(str(a['score'])+'/100', C.DIM)}")

    if state.ip_mac_map:
        section("Discovered Devices")
        print(color(f"    {'IP Address':<20} {'MAC Address':<20} {'Vendor':<18} Note", C.DIM))
        print(color("  " + "─" * 64, C.DIM))
        for ip, mac in sorted(state.ip_mac_map.items(),
                               key=lambda x: socket.inet_aton(x[0])):
            gw_tag = color(" ← GATEWAY", C.YELLOW + C.BOLD) if ip == gateway_ip else ""
            vendor = lookup_oui(mac)
            vm_tag = color(" [VM]", C.ORANGE) if is_vm_mac(mac) else ""
            print(f"    {color(f'{ip:<20}', C.CYAN)}"
                  f"{color(f'{mac:<20}', C.WHITE)}"
                  f"{color(f'{vendor:<18}', C.DIM)}"
                  f"{gw_tag}{vm_tag}")

    log_session("Monitor", iface, duration, state.packet_count, n_alts,
                {"devices": len(state.ip_mac_map), "gateway": gateway_ip})

    # Save baseline option
    print()
    if input(color("  [»] Save current device table as baseline? [y/N]: ",
                   C.CYAN)).strip().lower() == "y":
        save_baseline(state.ip_mac_map)

    # Export
    print()
    if input(color("  [»] Export session results? [y/N]: ",
                   C.YELLOW)).strip().lower() == "y":
        stem = f"monitor_{iface}_{datestamp()}"
        report = {
            "timestamp"  : stamp(), "interface": iface,
            "gateway"    : gateway_ip, "duration": round(duration, 1),
            "packet_count": state.packet_count, "arp_count": state.arp_count,
            "alerts"     : state.alerts,
            "devices"    : state.ip_mac_map,
        }
        csv_fields = ["time","src_ip","src_mac","dst_ip","op","alert","score"]
        do_export(report, state.log_rows, stem, csv_fields)
