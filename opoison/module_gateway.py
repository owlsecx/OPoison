from __future__ import annotations

import os
import sys
import threading
import time
from typing import List

from .colours import C, color, datestamp, stamp
from .deps import ARP, Ether, HAVE_SCAPY, sniff, sr1
from .export import do_export
from .logstore import log_alert, log_session
from .netiface import detect_gateway, get_local_ip, pick_interface
from .ui import critical, err, info, ok, print_header, section, warn

def module_gateway_guardian():
    print_header("Gateway Guardian — Continuous ARP Watch")
    if not HAVE_SCAPY:
        err("Scapy required."); return
    if os.geteuid() != 0:
        err("Root privileges required."); return

    print()
    local_ip   = get_local_ip()
    default_gw = detect_gateway(local_ip)

    gw_r = input(color(f"  [»] Gateway IP [detected: {default_gw or 'none'}]: ",
                       C.CYAN)).strip()
    gw_ip = gw_r if gw_r else default_gw
    if not gw_ip:
        err("No gateway IP provided."); return

    iface = pick_interface()
    if not iface: return

    interval_r = input(color("  [»] Check interval seconds [default: 5]: ",
                             C.CYAN)).strip()
    try: interval = float(interval_r) if interval_r else 5.0
    except: interval = 5.0

    multi_r = input(color("  [»] Watch additional IPs? (comma-separated, blank=none): ",
                          C.CYAN)).strip()
    extra_ips = [ip.strip() for ip in multi_r.split(",") if ip.strip()] if multi_r else []
    watch_ips = [gw_ip] + extra_ips

    # Probe gateway MAC
    info(f"Probing {gw_ip} for MAC address…")
    try:
        ans = sr1(ARP(pdst=gw_ip), iface=iface, timeout=3, verbose=False)
        if not ans:
            err(f"No ARP response from {gw_ip}. Verify IP."); return
        real_macs = {gw_ip: ans.hwsrc}
        ok(f"Gateway {gw_ip}  →  {color(ans.hwsrc, C.GREEN + C.BOLD)}")
    except Exception as e:
        err(f"ARP probe failed: {e}"); return

    # Probe extra IPs
    for extra_ip in extra_ips:
        try:
            ans2 = sr1(ARP(pdst=extra_ip), iface=iface, timeout=2, verbose=False)
            if ans2:
                real_macs[extra_ip] = ans2.hwsrc
                ok(f"Extra watch {extra_ip}  →  {ans2.hwsrc}")
            else:
                warn(f"No response from {extra_ip}")
        except: pass

    section("Guardian Configuration")
    for watch_ip, mac in real_macs.items():
        gw_tag = color("  [GATEWAY]", C.YELLOW + C.BOLD) if watch_ip == gw_ip else ""
        print(f"    {color(watch_ip, C.WHITE + C.BOLD)}  "
              f"→  {color(mac, C.GREEN + C.BOLD)}{gw_tag}")
    print(f"    {color('Interface :', C.CYAN)} {color(iface, C.WHITE)}")
    print(f"    {color('Interval  :', C.CYAN)} {color(f'{interval}s', C.DIM)}")
    print()
    warn("Guardian active — Ctrl+C to stop.")
    print()

    alerts_found = 0
    check_count  = [0]
    stop_flag    = threading.Event()
    event_log    : List[dict] = []

    def watch(pkt):
        nonlocal alerts_found
        if not (pkt.haslayer(ARP) and pkt[ARP].op == 2):
            return
        src_ip  = pkt[ARP].psrc
        src_mac = pkt[Ether].src if pkt.haslayer(Ether) else ""
        if src_ip not in real_macs:
            return
        expected = real_macs[src_ip]
        if src_mac.lower() != expected.lower():
            alerts_found += 1
            label = "GATEWAY" if src_ip == gw_ip else f"HOST {src_ip}"
            critical(f"{label} MAC CHANGED — POSSIBLE ATTACK",
                     f"Expected: {expected}  |  Received: {src_mac}")
            log_alert("CRITICAL/Guardian-MAC-Changed",
                      f"Expected {expected}, got {src_mac}", src_ip, src_mac)
            event_log.append({
                "time": stamp(), "ip": src_ip,
                "expected_mac": expected, "received_mac": src_mac,
            })

    def status_loop():
        while not stop_flag.is_set():
            check_count[0] += 1
            a_clr = C.RED + C.BOLD if alerts_found > 0 else C.GREEN
            sys.stdout.write(
                f"\r  {color('[»]', C.CYAN)} "
                f"Watching {color(', '.join(watch_ips), C.WHITE)}  |  "
                f"Checks:{color(str(check_count[0]), C.DIM)}  "
                f"Alerts:{color(str(alerts_found), a_clr)}  "
                f"{color('Ctrl+C stop', C.DIM)}   "
            )
            sys.stdout.flush()
            time.sleep(interval)

    stat_t = threading.Thread(target=status_loop, daemon=True)
    stat_t.start()

    t0 = time.time()
    try:
        sniff(iface=iface, filter="arp", prn=watch, store=False,
              stop_filter=lambda p: stop_flag.is_set())
    except KeyboardInterrupt:
        pass
    finally:
        stop_flag.set()

    duration = time.time() - t0
    print()
    section("Guardian Summary")
    print(f"    {color('Duration :', C.CYAN)} {color(f'{duration:.1f}s', C.WHITE)}")
    print(f"    {color('Checks   :', C.CYAN)} {color(str(check_count[0]), C.WHITE)}")
    if alerts_found == 0:
        ok("No MAC changes detected. Network looks clean.")
    else:
        critical(f"{alerts_found} MAC spoofing event(s) detected!")

    log_session("GW-Guardian", iface, duration, check_count[0], alerts_found,
                {"gateway": gw_ip, "watched_hosts": len(real_macs)})

    # Export
    if event_log:
        print()
        if input(color("  [»] Export guardian events? [y/N]: ",
                       C.YELLOW)).strip().lower() == "y":
            stem   = f"guardian_{datestamp()}"
            report = {
                "timestamp": stamp(), "gateway": gw_ip,
                "interface": iface, "duration": round(duration, 1),
                "alerts": alerts_found, "events": event_log,
            }
            csv_fields = ["time", "ip", "expected_mac", "received_mac"]
            do_export(report, event_log, stem, csv_fields)
