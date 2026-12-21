from __future__ import annotations

import socket
from typing import Dict

from . import config as cfg_state

OUI_DB: Dict[str, str] = {
    "00:50:56": "VMware",           "00:0c:29": "VMware-Guest",
    "08:00:27": "VirtualBox",       "52:54:00": "QEMU/KVM",
    "00:1c:42": "Parallels",        "00:16:3e": "Xen",
    "02:42:"  : "Docker",           "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi 4",   "e4:5f:01": "Raspberry Pi 5",
    "00:1a:2b": "Cisco",            "00:1b:17": "Cisco-AP",
    "00:23:04": "Cisco",            "fc:fb:fb": "Cisco",
    "00:50:f2": "Microsoft",        "28:18:78": "Microsoft",
    "3c:5a:b4": "Google",           "f4:f5:d8": "Google Home",
    "a4:77:33": "Google Chromecast","00:1a:11": "Google",
    "18:65:90": "Apple",            "3c:d0:f8": "Apple",
    "a4:c3:f0": "Apple",            "ac:de:48": "Apple",
    "00:17:f2": "Apple",            "34:08:bc": "Apple",
    "ac:37:43": "HTC",              "00:bb:3a": "Amazon Echo",
    "fc:a1:83": "Amazon",           "74:c2:46": "Amazon Fire",
    "b0:7d:64": "Netgear",          "c0:3f:0e": "Netgear",
    "00:14:6c": "Netgear",          "20:e5:2a": "Belkin",
    "00:17:3f": "Belkin",           "00:1c:df": "Belkin",
    "d8:eb:97": "TP-Link",          "50:c7:bf": "TP-Link",
    "74:ea:3a": "TP-Link",          "14:cc:20": "TP-Link",
    "00:0f:66": "Linksys",          "00:18:f8": "D-Link",
    "1c:7e:e5": "D-Link",           "28:10:7b": "D-Link",
    "00:25:9c": "Cisco Meraki",     "88:15:44": "Cisco Meraki",
    "00:0e:8e": "Aruba",            "94:b4:0f": "Aruba",
    "00:1a:1e": "Fortinet",         "90:6c:ac": "Fortinet",
    "00:50:c2": "IEEE 802.3",       "ff:ff:ff": "Broadcast",
}

VM_PREFIXES = {"00:0c:29", "08:00:27", "52:54:00", "00:1c:42", "00:16:3e", "02:42:"}

def lookup_oui(mac: str) -> str:
    if not mac or len(mac) < 8:
        return ""
    prefix = ":".join(mac.lower().split(":")[:3])
    if prefix in OUI_DB:
        return OUI_DB[prefix]
    # Try partial match for Docker-style
    short = mac.lower()[:5]
    for oui, vendor in OUI_DB.items():
        if oui.endswith(":") and short.startswith(oui[:-1].lower()):
            return vendor
    return ""

def is_vm_mac(mac: str) -> bool:
    prefix = ":".join(mac.lower().split(":")[:3])
    return prefix in VM_PREFIXES

def resolve_hostname(ip: str) -> str:
    if not cfg_state.CFG.get("resolve_hostnames"):
        return ""
    try:
        return socket.gethostbyaddr(ip)[0]
    except: return ""
