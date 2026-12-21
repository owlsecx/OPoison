from __future__ import annotations

from typing import List, Tuple

from .oui import is_vm_mac, lookup_oui

def arp_risk_score(ip_mac_map: dict, src_ip: str, src_mac: str,
                   gateway_ip: str) -> Tuple[int, List[str]]:
    score   = 0
    reasons = []

    # Rule 1: MAC changed for known IP
    known_mac = ip_mac_map.get(src_ip)
    if known_mac and known_mac.lower() != src_mac.lower():
        score += 45
        reasons.append(f"MAC changed: {known_mac} → {src_mac}")

    # Rule 2: Gateway claimed by different MAC
    if src_ip == gateway_ip:
        gw_mac = ip_mac_map.get(gateway_ip)
        if gw_mac and gw_mac.lower() != src_mac.lower():
            score += 50
            reasons.append(f"Gateway IP claimed by unexpected MAC")

    # Rule 3: VM/Tool MAC prefix
    if is_vm_mac(src_mac):
        vendor = lookup_oui(src_mac)
        score += 15
        reasons.append(f"VM/Tool MAC detected ({vendor or 'unknown'})")

    # Rule 4: Gratuitous ARP (unsolicited reply)
    score += 5
    reasons.append("Gratuitous ARP / broadcast reply")

    # Rule 5: One MAC claiming many IPs
    ips_for_mac = [ip for ip, mac in ip_mac_map.items()
                   if mac.lower() == src_mac.lower()]
    if len(ips_for_mac) > 2:
        score += 10
        reasons.append(f"MAC maps to {len(ips_for_mac)} IPs (possible MITM pivot)")

    return min(score, 100), reasons
