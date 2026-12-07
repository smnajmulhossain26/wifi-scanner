# 📶 WiFi Guard — Guard Your Own Home Network

> **WiFi Guard** is a small Python project to see who is connected to
> your own home WiFi, flag unknown devices, test your internet speed,
> and get a basic idea of network traffic.

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

---

## 🚀 Quick Start

**The easiest way** — nothing to install by hand, just run it:

| System | What to do |
|---|---|
| 🪟 Windows | Double-click `run.bat` |
| 🐧 Linux / 🍎 Mac | Double-click `run.sh` (or run `./run.sh` in a terminal) |

On the first run, the required libraries install themselves, then the
desktop app opens.

Or run it manually:

```bash
pip install -r requirements.txt
python3 app.py          # Desktop app (the main product)
```

---

## ✨ Features

### 1. 📡 Devices — Who is on the network
- Scan the network in one click (ARP scan; fast with scapy, otherwise ping sweep + ARP table).
- For every device: **IP, MAC, vendor (manufacturer), hostname, first seen, how long it has been connected**.
- 🟢 **Green = known device**, 🔴 **Red = unknown (UNAUTHORIZED)** — clear at a glance.
- **Whitelist manager:** add/remove your own devices by MAC + name (`whitelist.json`). Double-click a device in the table to copy its MAC.
- **Auto-refresh (monitor):** when enabled, scans every N seconds; when a new unknown device appears, a red alert banner shows at the top and a message goes to the log panel.

### 2. 🌐 Traffic — Who is opening which site (live feed)
- Live rows show: `Device name → Domain → Destination IP → Time`
  - Example: `Rahim's phone → youtube.com (142.250.x.x) at 13:22`
- This feed comes from the **DNS logger** (see #5 below).

> ⚠️ **Honest limits:** this tab shows **only domain name + destination IP + time**.
> Full URLs, the text inside a page, messages, or passwords cannot be seen —
> HTTPS is encrypted, so that is not possible.
> This app does **not do ARP spoofing / MITM (sitting in the middle to capture traffic)** —
> that is outside this project and inappropriate.
> To see the full requests of your own device, use your browser's own **Network tab**
> (F12 → Network) — that is the correct and safe way.

### 3. ⚡ Speed Test — Your own internet speed
- Measures **download / upload / ping** with `speedtest-cli` — for your own connection.
- Other devices' speed cannot be measured from here — that is the router's job.

### 4. 🐢 Speed Limit (QoS) — Slowing down others
> ⚠️ **Know the truth first:** no app on a laptop **can slow down another device**.
> Only the **router** can set a speed limit (QoS / Bandwidth Control).
> So this app does not pretend to limit speed — instead, pick your router brand
> (TP-Link, D-Link, Netgear, Tenda, Asus, Xiaomi, Huawei) and device, and it
> **generates step-by-step QoS instructions** for you to follow in the router's settings.

- There is also a per-device usage list (how long each device has been connected).
- How much data a device is using cannot be measured directly from a laptop.
  To see real data usage, check **Traffic Statistics / Client List** on the router's admin page.
  That is why this tool shows no fake "per-device speed".

### 5. 🔍 DNS Log — Which device is opening which domain
- `dns_log.py` is a small local DNS forwarder: this computer runs as a DNS server.
- If a device (phone/laptop) uses this computer's IP as its DNS, the domains it
  opens get logged (`dns_queries.log`) — the same approach as Pi-hole.
- **Only domain names are visible**; nothing inside HTTPS can be seen.

Setup:
1. Find this computer's local IP (the app's DNS tab shows it, e.g. `192.168.1.5`).
2. Start the logger in the app's DNS Log tab (port 53 usually needs sudo/admin; otherwise use 5353).
3. Change the DNS in the phone's WiFi settings to this IP — **only on your own devices, or devices whose owners agreed.**
4. Watch the live feed in the Traffic tab.

### 6. 🔒 Captive Portal — "You are not authorized" notice page
- `portal.py` (Flask) shows a notice page — Bengali + English:
  > "আপনি বৈধভাবে কানেক্টেড নন — বৈধভাবে কানেক্ট করতে যোগাযোগ করুন"
  > "You are not authorized — please contact the network admin."
- If someone fills in the form, their name and number are saved in `requests.json` and can be seen at `/admin/requests`.

```bash
python3 portal.py     # then open http://127.0.0.1:5000
```

> ⚠️ **Honest limit:** this portal only works if **you run the hotspot or router yourself**
> (e.g. an OpenWrt router, or a hotspot created from a laptop) — the router's settings
> must redirect new devices to this page.
> **You cannot send a message or notification directly to a stranger's phone** — phones
> do not listen to unknown messages. A captive portal is the correct way.

---

## 📁 Project Structure

```
wifi-scanner/
├── app.py              # 🖥️ Main desktop app (Tkinter GUI) — run this
├── run.bat             # 🪟 Windows: double-click to run
├── run.sh              # 🐧 Linux/Mac: double-click to run
├── scanner.py          # ⌨️ Command-line scanner (ARP scan + whitelist + history)
├── monitor.py          # 🔁 Command-line monitor (ALERT on new/unknown devices, alerts.log)
├── dns_log.py          # 🔍 Local DNS forwarder/logger (domain logging)
├── portal.py           # 🔒 Captive portal notice page (Flask, Bengali + English)
├── whitelist.json      # ✅ List of known devices (MAC → name) — put your own here
├── requirements.txt    # 📦 Libraries: scapy, flask, requests, speedtest-cli
├── .gitignore          # 🙈 devices.json, alerts.log, requests.json stay off GitHub
├── LICENSE             # MIT
└── README.md           # This file
```

Using the scanner from the command line:

```bash
python3 scanner.py                 # Scan the auto-detected network
python3 scanner.py -n 192.168.1.0/24
python3 scanner.py --json out.json # Save results to JSON
python3 monitor.py -i 30           # Monitor every 30 seconds
python3 dns_log.py --port 5353     # DNS logger (test without sudo)
```

---

## 📸 Screenshots

> *(Add your screenshots here — run the app, take screenshots, put them in a `screenshots/` folder and link them like below)*
>
> `![Devices tab](screenshots/devices.png)`
> `![Traffic tab](screenshots/traffic.png)`

---

## ⚖️ Legal & Ethical Note

- **Use it only on your own network** — your home WiFi, or where you have
  clear written permission.
- Do **not** scan someone else's network, try to see another device's traffic, or
  send anything to someone's device without their permission. In many places,
  that can be a legal problem.
- This project was built for learning — the first step in learning cyber
  security is protecting your own things, not breaking someone else's.

---

## 🛠️ What You'll Learn

- What ARP is, what a MAC address is, how to tell the vendor from the OUI
- Sending packets with scapy, and falling back to ping + ARP table when needed
- Threading: keeping the GUI responsive (scan in the background, results via a queue)
- How DNS works (query → forward → answer), Pi-hole-style logging
- Small web pages with Flask, desktop apps with Tkinter
- The biggest lesson: **stating honestly what a tool can and cannot do**

---

## 📄 License

MIT License — see the [LICENSE](LICENSE) file.
