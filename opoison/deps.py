from __future__ import annotations

# ─── SCAPY ────────────────────────────────────────────────────────────────
try:
    import logging
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    logging.getLogger("scapy.loading").setLevel(logging.ERROR)
    from scapy.all import (
        get_if_list, get_if_hwaddr, sniff,
        ARP, Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw,
        srp, sr1, conf, get_if_addr
    )
    conf.verb = 0
    HAVE_SCAPY = True
except ImportError:
    HAVE_SCAPY = False
    get_if_list = get_if_hwaddr = sniff = None
    ARP = Ether = IP = TCP = UDP = ICMP = DNS = DNSQR = Raw = None
    srp = sr1 = conf = get_if_addr = None

# ─── OPTIONAL: NOTIFY / SOUND ─────────────────────────────────────────────
try:
    import subprocess as _sp
    def _beep():
        _sp.run(["paplay", "/usr/share/sounds/freedesktop/stereo/bell.oga"],
                capture_output=True)
except:
    def _beep(): pass
