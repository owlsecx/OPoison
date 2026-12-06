<h1 align="center">🦉 OPoison</h1>

<p align="center"><b>ARP Spoof & MITM Detection Engine</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPoison/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use OPoison only on systems and networks you own
> or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OPoison is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

OPoison is an ARP spoofing and man-in-the-middle detection toolkit for Linux. It combines live monitoring, ARP scanning, traffic sniffing, a gateway guardian and forensics / baseline management to detect and alert on Layer-2 poisoning attempts.

---

## 💭 Why I built this

I needed a defensive ARP toolkit that does more than dump the cache — something that watches live, keeps a baseline, and turns a poisoning attempt into a clear alert with forensics I can hand over.

— Khaled.s.Haddad

---
## ✨ Features

- Live Monitor — real-time ARP spoof & MITM detection
- ARP Network Scan — discover hosts and find duplicate MACs
- ARP Table — inspect cache, cross-check, compare against a baseline
- Traffic Sniffer — passive multi-protocol packet capture
- Gateway Guardian — continuous gateway (and host) MAC watch
- Forensics — baseline management, alerts and history; JSON / CSV / gzipped JSON export
- CLI shortcuts: `--monitor`, `--scan`, `--sniffer`, `--guardian`, `--self-test`

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ and [Scapy](https://scapy.net/) (`pip install scapy`)
- Live capture / raw sockets typically need **root** (`sudo`)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OPoison` from the
[v1.0 release](https://github.com/owlsecx/OPoison/releases/tag/v1.0):

```bash
chmod +x OPoison
sudo ./OPoison
```

**From source:**

```bash
git clone https://github.com/owlsecx/OPoison.git
cd OPoison
pip install scapy
sudo python3 OPoison.py
```

---

## 🚀 Usage

Launch with no arguments for the interactive menu, or jump straight into a module:

```bash
sudo ./OPoison
sudo ./OPoison --monitor
sudo ./OPoison --scan
sudo ./OPoison --guardian
./OPoison --self-test
./OPoison --help
```

---

## 🗂️ Project layout

```
OPoison.py     single-file source (detection engine + interactive menu)
LICENSE        GNU GPL-2.0 (verbatim)
```

---

## 🔍 Transparency

OPoison is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a
whole is distributed under GPL-2.0.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OPoison/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OPoison is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0](LICENSE).

This tool links against Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0. Its full source code is published in this repository (`OPoison.py`).

> Other OwlSec tools are separate, independent programs and remain under their
> own licences. This licence applies only to this repository.
