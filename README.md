<h1 align="center">🦉 OPoison</h1>

<p align="center"><b>ARP Spoof & MITM Detection Engine</b><br/>
monitor · detect · scan · alert · forensics · report</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** Monitor and scan only networks you own or are
> explicitly permitted to assess. The live modules require **root** and **scapy**.

## 📌 Overview

OPoison is a **defensive ARP-spoofing and man-in-the-middle detection console**.
It watches the LAN in real time for ARP cache poisoning, scans for hosts and
duplicate MACs, cross-checks the system ARP cache, passively sniffs traffic,
and keeps a **gateway guardian** on the gateway and critical host MACs. It
enriches MACs with **OUI/vendor** and **VM** detection, scores events with a
**risk engine**, compares against a saved **baseline**, raises **alerts**, logs
every session, and exports findings to **JSON / CSV**. It runs as an interactive
console with direct-launch CLI flags.

## 💭 Why I built this

ARP spoofing is still one of the easiest ways to get in the middle of a LAN, and
most defenders only notice after something breaks. I wanted one console that
actively watches for the tell-tale signs — a gateway MAC that suddenly changes,
duplicate MACs, unsolicited replies — scores how suspicious each event is,
remembers a known-good baseline, and keeps an alert and session log, with a
passive sniffer and a gateway guardian for continuous watch.

## ✨ Features

- **Live Monitor** — real-time ARP spoof & MITM detection with risk scoring
- **ARP Scan** — host discovery, duplicate-MAC and gateway-impersonation detection
- **ARP Table** — inspect and cross-check the system ARP cache
- **Sniffer** — passive multi-protocol packet capture
- **Gateway Guardian** — continuous watch on gateway & host MACs
- **Forensics** — baseline compare, alerts, history, OUI/VM lookups, JSON/CSV export
- Interactive console TUI, a self-test, and direct-launch CLI flags

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPoison.git
cd OPoison
pip install .           # installs the `OPoison` command + scapy
# or: python3 -m opoison
```

Requires **scapy** and **root** for the live capture/scan modules.

## 🚀 Usage

```bash
sudo OPoison                 # interactive console
sudo OPoison --monitor       # launch the live monitor directly
sudo OPoison --scan          # ARP network scan
sudo OPoison --sniffer       # traffic sniffer
sudo OPoison --guardian      # gateway guardian
OPoison --self-test          # run the built-in self-test (no root)
OPoison --version
```

## 🗂️ Project layout

A Python package (`opoison/`): `deps`, `constants`, `config`, `colours`, `ui`,
`oui`, `logstore`, `risk`, `netiface`, `export`, `baseline`, `monitor`,
`module_monitor`, `module_arp_scan`, `module_arp_table`, `module_sniffer`,
`module_gateway`, `module_forensics`, `settings`, `views`, `help`, `menu`,
`selftest`, `cli` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-2.0](LICENSE).
