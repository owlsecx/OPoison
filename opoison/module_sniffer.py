from __future__ import annotations

import os
import threading
import time
from collections import defaultdict
from typing import Dict, List

from .colours import C, color, datestamp, stamp, tstamp
from .deps import ARP, DNSQR, Ether, HAVE_SCAPY, ICMP, IP, TCP, UDP, sniff
from .export import do_export
from .logstore import log_session
from .netiface import pick_interface
from .ui import err, print_header, section, warn

def module_sniffer():
    print_header("Passive Traffic Sniffer — Multi-Protocol Capture")
    if not HAVE_SCAPY:
        err("Scapy required."); return
    if os.geteuid() != 0:
        err("Root privileges required."); return

    print()
    iface = pick_interface("Select capture interface")
    if not iface: return

    print()
    print(color("  BPF Filter Examples:", C.DIM))
    examples = [
        ("ARP only",          "arp"),
        ("HTTP traffic",      "tcp port 80 or tcp port 443"),
        ("DNS queries",       "udp port 53"),
        ("Specific host",     "host 192.168.1.1"),
        ("All common",        "arp or tcp or udp"),
        ("ICMP (ping)",       "icmp"),
        ("Non-local only",    "not broadcast and not multicast"),
    ]
    for name, filt in examples:
        print(f"    {color(f'{name:<20}', C.DIM)} {color(filt, C.WHITE)}")
    print()

    bpf_r = input(color("  [»] BPF filter [default: arp or tcp or udp]: ",
                        C.CYAN)).strip()
    bpf   = bpf_r if bpf_r else "arp or tcp or udp"

    count_r = input(color("  [»] Packet limit [0 = infinite, default: 200]: ",
                          C.CYAN)).strip()
    try: count = int(count_r) if count_r else 200
    except: count = 200

    ring_r = input(color("  [»] Ring-buffer max lines [default: 1000]: ",
                         C.CYAN)).strip()
    try: max_ring = int(ring_r) if ring_r else 1000
    except: max_ring = 1000

    section("Sniffer Configuration")
    print(f"    {color('Interface:', C.CYAN)} {color(iface, C.WHITE)}")
    print(f"    {color('Filter   :', C.CYAN)} {color(bpf, C.DIM)}")
    print(f"    {color('Limit    :', C.CYAN)} {color(str(count) if count else 'Infinite', C.WHITE)}")
    print()
    warn("Sniffing — press Ctrl+C to stop.")
    print()
    print(color(f"  {'#':>4}  {'Time':<14} {'Proto':<6} {'Source':<18} "
                f"{'Destination':<18} {'Size':>5}  Info", C.DIM))
    print(color("  " + "─" * 76, C.DIM))

    pkt_log : List[dict] = []
    counter = [0]
    lock    = threading.Lock()
    stats: Dict[str, int] = defaultdict(int)

    def handle_pkt(pkt):
        with lock:
            counter[0] += 1
            n = counter[0]

        ts     = tstamp()
        proto  = "???"
        src = dst = info_s = ""
        p_clr  = C.DIM

        if pkt.haslayer(ARP):
            arp_l  = pkt[ARP]
            proto  = "ARP"
            src    = arp_l.psrc
            dst    = arp_l.pdst
            op_s   = "Reply" if arp_l.op == 2 else "Request"
            hw     = pkt[Ether].src if pkt.haslayer(Ether) else "?"
            info_s = f"{op_s}  {src} @ {hw}"
            p_clr  = C.YELLOW + C.BOLD

        elif pkt.haslayer(IP):
            ip_l = pkt[IP]
            src  = ip_l.src
            dst  = ip_l.dst
            if pkt.haslayer(TCP):
                proto  = "TCP"
                flags  = str(pkt[TCP].flags)
                info_s = f":{pkt[TCP].sport}→:{pkt[TCP].dport} [{flags}]"
                p_clr  = C.CYAN
            elif pkt.haslayer(UDP):
                proto  = "UDP"
                sport  = pkt[UDP].sport
                dport  = pkt[UDP].dport
                info_s = f":{sport}→:{dport}"
                if dport == 53 or sport == 53:
                    proto  = "DNS"
                    p_clr  = C.MAGENTA
                    if pkt.haslayer(DNSQR):
                        try: info_s += f"  Q:{pkt[DNSQR].qname.decode()}"
                        except: pass
                else:
                    p_clr = C.BLUE
            elif pkt.haslayer(ICMP):
                proto  = "ICMP"
                t      = pkt[ICMP].type
                codes  = {0: "Echo-Reply", 8: "Echo-Req", 3: "Dst-Unreach",
                          11: "TTL-Exceed"}
                info_s = codes.get(t, f"type={t}")
                p_clr  = C.MAGENTA
            else:
                proto  = f"IP/{ip_l.proto}"
                p_clr  = C.DIM
        else:
            return

        stats[proto] += 1
        size_s = f"{len(pkt)}B"
        print(f"\r  {color(f'{n:>4}', C.DIM)}  {color(ts, C.DIM)}"
              f"  {color(f'{proto:<6}', p_clr)}"
              f"  {color(f'{src:<18}', C.WHITE)}"
              f"  {color(f'{dst:<18}', C.CYAN)}"
              f"  {color(f'{size_s:>5}', C.DIM)}"
              f"  {color(info_s, C.DIM)}")

        if len(pkt_log) < max_ring:
            pkt_log.append({
                "time": ts, "proto": proto, "src": src,
                "dst": dst, "size": len(pkt), "info": info_s,
            })

    t0 = time.time()
    try:
        kwargs = {"iface": iface, "filter": bpf,
                  "prn": handle_pkt, "store": False}
        if count > 0:
            kwargs["count"] = count
        sniff(**kwargs)
    except KeyboardInterrupt:
        pass

    duration = time.time() - t0
    print()
    section("Capture Summary")
    print(f"    {color('Packets  :', C.CYAN)} {color(str(counter[0]), C.WHITE)}")
    print(f"    {color('Duration :', C.CYAN)} {color(f'{duration:.1f}s', C.DIM)}")
    if stats:
        print(f"    {color('Breakdown:', C.CYAN)} " +
              "  ".join(f"{color(p, C.WHITE)}:{color(str(c), C.DIM)}"
                        for p, c in sorted(stats.items(),
                                           key=lambda x: -x[1])))

    log_session("Sniffer", iface, duration, counter[0], 0,
                {"bpf": bpf, "protocols": dict(stats)})

    # Export
    print()
    if input(color("  [»] Export capture log? [y/N]: ",
                   C.YELLOW)).strip().lower() == "y":
        stem   = f"sniff_{iface}_{datestamp()}"
        report = {
            "timestamp": stamp(), "interface": iface,
            "bpf_filter": bpf, "duration": round(duration, 1),
            "packet_count": counter[0], "protocols": dict(stats),
            "packets": pkt_log,
        }
        csv_fields = ["time", "proto", "src", "dst", "size", "info"]
        do_export(report, pkt_log, stem, csv_fields)
