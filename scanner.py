#!/usr/bin/env python3
"""
wifi-scanner — নিজের হোম নেটওয়ার্কে কে কে কানেক্টেড আছে তা দেখার টুল।

কী করে:
  1. লোকাল নেটওয়ার্কে ARP স্ক্যান করে সব ডিভাইস খুঁজে বের করে
     (IP, MAC, ভেন্ডর, হোস্টনেম)।
  2. whitelist.json-এর সাথে মিলিয়ে অচেনা ডিভাইসকে UNAUTHORIZED
     হিসেবে চিহ্নিত করে।
  3. devices.json-এ প্রতিটি ডিভাইসের first_seen / last_seen সংরক্ষণ করে,
     যাতে কতক্ষণ ধরে কানেক্টেড আছে (duration) হিসাব করা যায়।

ব্যবহার (শুধুমাত্র নিজের নেটওয়ার্কে):
    python3 scanner.py                # অটো-ডিটেক্ট করা নেটওয়ার্ক স্ক্যান
    python3 scanner.py -n 192.168.1.0/24
    python3 scanner.py --json out.json
    python3 scanner.py --monitor      # monitor.py দিয়েও চালানো যায়

নোট:
  * scapy থাকলে ARP স্ক্যান দ্রুত ও নির্ভুল হয় — তবে scapy-এর জন্য
    সাধারণত root / sudo লাগে। scapy না থাকলে বা root না থাকলে
    টুলটি ping sweep + ARP টেবিল পড়ে কাজ চালিয়ে নেয়।
  * এই টুল শুধু নিজের নেটওয়ার্কে ব্যবহার করবে — অন্যের নেটওয়ার্ক
    স্ক্যান করা আইনগতভাবে সমস্যাজনক হতে পারে।
"""

import argparse
import concurrent.futures
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# ফাইলের পথ (এই স্ক্রিপ্ট যেখানে আছে, তার পাশেই সব ডেটা ফাইল থাকবে)
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WHITELIST_FILE = os.path.join(BASE_DIR, "whitelist.json")
DEVICES_FILE = os.path.join(BASE_DIR, "devices.json")

# ---------------------------------------------------------------------------
# ছোট অফলাইন OUI টেবিল: MAC ঠিকানার প্রথম 3 বাইট থেকে কোম্পানি বোঝা যায়।
# পুরো ডাটাবেস অনেক বড়; এখানে সবচেয়ে কমন কয়েকটি রাখা হয়েছে।
# না মিললে অনলাইন API (macvendors.com) দিয়ে চেষ্টা করা হয়।
# ---------------------------------------------------------------------------
OUI_TABLE = {
    "00:1A:2B": "Unknown",
    "3C:5A:B4": "Google",
    "00:1B:44": "SanDisk",
    "F4:F5:D8": "Google",
    "18:87:40": "Apple",
    "F0:18:98": "Apple",
    "AC:BC:32": "Apple",
    "DC:A6:32": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "00:15:5D": "Microsoft (Hyper-V)",
    "52:54:00": "QEMU / KVM",
    "00:16:3E": "Xen",
    "FC:FB:FB": "Samsung",
    "84:25:19": "Samsung",
    "D8:63:75": "Samsung",
    "E8:50:8B": "Samsung",
    "C0:EE:FB": "OnePlus",
    "9C:2B:00": "OnePlus",
    "70:BB:E6": "Xiaomi",
    "64:CC:2E": "Xiaomi",
    "34:CE:00": "Xiaomi",
    "A4:50:46": "Xiaomi",
    "50:8F:4C": "Xiaomi",
    "00:9E:C8": "Xiaomi",
    "28:6C:07": "Xiaomi",
    "7C:1D:D9": "Oppo",
    "70:14:A6": "Oppo",
    "A8:5B:2C": "Realme",
    "9C:5A:EB": "Vivo",
    "00:1A:11": "Google (Nest)",
    "C8:3A:35": "TP-Link",
    "50:C7:BF": "TP-Link",
    "14:CC:20": "TP-Link",
    "A8:2C:36": "TP-Link",
    "84:D8:1B": "TP-Link",
    "E8:DE:27": "TP-Link",
    "1C:3B:F3": "D-Link",
    "C4:A8:1D": "D-Link",
    "90:9F:33": "D-Link",
    "60:38:E0": "Netgear",
    "9C:3D:CF": "Netgear",
    "A0:04:60": "Netgear",
    "2C:30:33": "Netgear",
    "04:18:D6": "Netgear",
    "00:24:B2": "Netgear",
    "4C:60:DE": "Netgear",
    "AC:67:FB": "Asus",
    "2C:4D:54": "Asus",
    "04:D9:F5": "Asus",
    "54:A0:50": "Asus",
    "08:60:6E": "Asus",
    "1C:87:2C": "Asus",
    "D0:17:C2": "Asus",
    "04:EA:56": "Huawei",
    "E8:CD:2D": "Huawei",
    "0C:96:BF": "Huawei",
    "48:46:FB": "Huawei",
    "7C:60:97": "Huawei",
    "00:25:9E": "Huawei",
    "28:31:52": "Huawei",
    "00:18:82": "Huawei",
    "00:11:75": "Intel",
    "F4:96:34": "Intel",
    "A4:4E:31": "Intel",
    "34:02:86": "Intel",
    "34:E6:AD": "Intel",
    "98:FA:9B": "Intel",
    "BC:0F:2B": "Dell",
    "18:66:DA": "Dell",
    "F8:CA:B8": "Dell",
    "D4:BE:D9": "Dell",
    "84:7B:EB": "Dell",
    "4C:76:25": "Dell",
    "E4:B9:7A": "Dell",
    "B8:CA:3A": "Dell",
    "00:23:AE": "Dell",
    "00:21:9B": "Dell",
    "00:1E:C9": "Dell",
    "5C:F9:DD": "HP",
    "B4:B5:2F": "HP",
    "D8:9E:F3": "HP",
    "2C:44:FD": "HP",
    "00:25:B3": "HP",
    "00:1F:29": "HP",
    "3C:D9:2B": "HP",
    "00:26:55": "HP",
    "A0:B3:CC": "HP",
    "1C:5C:F2": "Lenovo",
    "F0:76:1C": "Lenovo",
    "A8:96:8A": "Lenovo",
    "8C:16:45": "Lenovo",
    "54:EE:75": "Lenovo",
    "00:23:5A": "Lenovo",
    "00:1F:16": "Lenovo",
    "60:45:CB": "Lenovo",
    "84:8F:69": "Lenovo",
    "C8:5B:76": "Lenovo",
    "E8:03:9A": "Lenovo",
    "04:7D:7B": "Lenovo",
    "38:63:BB": "Hon Hai (Foxconn)",
    "F8:0D:EA": "Hon Hai (Foxconn)",
    "E0:69:95": "Hon Hai (Foxconn)",
    "00:26:2D": "Hon Hai (Foxconn)",
    "CC:3A:61": "Hon Hai (Foxconn)",
    "64:00:6A": "Hon Hai (Foxconn)",
    "A4:DB:30": "Lite-On",
    "E4:AA:5D": "Lite-On",
    "00:22:68": "Lite-On",
    "08:00:27": "PCS Systemtechnik (VirtualBox)",
    "00:17:FA": "Microsoft",
    "00:03:FF": "Microsoft",
    "00:12:5A": "Microsoft",
    "00:50:F2": "Microsoft",
    "7C:ED:8D": "Microsoft",
    "28:18:78": "Microsoft",
    "00:15:FF": "VMware / Microsoft",
    "DC:4A:3E": "Amazon",
    "44:65:0D": "Amazon",
    "F0:27:2D": "Amazon",
    "74:75:48": "Amazon",
    "A8:51:AB": "Amazon",
    "50:F5:DA": "Amazon",
    "74:C2:46": "Amazon",
    "68:37:E9": "Amazon",
    "0C:47:C9": "Amazon",
    "34:D2:70": "Amazon",
    "88:71:E5": "Amazon",
    "40:B4:CD": "Amazon",
    "7C:2F:80": "Amazon",
    "FC:A1:83": "Amazon",
    "FC:A6:67": "Amazon",
}

# ---------------------------------------------------------------------------
# সাহায্যকারী ফাংশন
# ---------------------------------------------------------------------------


def now_iso() -> str:
    """বর্তমান সময় ISO ফরম্যাটে (UTC) — devices.json-এ সংরক্ষণের জন্য।"""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def format_duration(first_seen: str, last_seen: str | None = None) -> str:
    """first_seen থেকে এখন পর্যন্ত কতক্ষণ — '2h 15m' আকারে।"""
    try:
        start = datetime.fromisoformat(first_seen)
    except (TypeError, ValueError):
        return "-"
    end = datetime.now(timezone.utc)
    if start.tzinfo is None:
        start = start.replace(tzinfo=timezone.utc)
    delta = end - start
    total_seconds = int(delta.total_seconds())
    if total_seconds < 0:
        return "0m"
    days, rem = divmod(total_seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def get_local_network() -> ipaddress.IPv4Network:
    """নিজের IP ও নেটমাস্ক থেকে লোকাল নেটওয়ার্ক বের করো।

    উদাহরণ: IP 192.168.1.5, netmask 255.255.255.0 হলে নেটওয়ার্ক 192.168.1.0/24।
    """
    # বাইরের কোনো সার্ভারে আসলে কানেক্ট না করে শুধু নিজের IP জানার কৌশল।
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    # নেটমাস্ক বের করার সহজ উপায়: ip addr / ifconfig পড়া।
    netmask = "255.255.255.0"  # ডিফল্ট: /24 (বেশিরভাগ হোম রাউটার)
    try:
        if platform.system() == "Linux":
            out = subprocess.run(["ip", "-o", "-f", "inet", "addr", "show"],
                                 capture_output=True, text=True, timeout=5)
            for line in out.stdout.splitlines():
                if local_ip in line:
                    m = re.search(r"inet (\S+)/(\d+)", line)
                    if m:
                        return ipaddress.ip_network(
                            f"{local_ip}/{m.group(2)}", strict=False)
        elif platform.system() == "Windows":
            out = subprocess.run(["ipconfig"], capture_output=True,
                                 text=True, timeout=5)
            # ipconfig পার্স করা জটিল; ডিফল্ট /24 ব্যবহার করি
            pass
    except Exception:
        pass
    return ipaddress.ip_network(f"{local_ip}/24", strict=False)


def load_json(path: str, default):
    """JSON ফাইল পড়ো; না থাকলে default ফেরত দাও।"""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_json(path: str, data) -> None:
    """JSON ফাইল লেখো (মানুষের পড়ার মতো সুন্দরভাবে)।"""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# ভেন্ডর খোঁজা (MAC OUI)
# ---------------------------------------------------------------------------


def lookup_vendor(mac: str, online: bool = True) -> str:
    """MAC ঠিকানা থেকে কোম্পানির নাম বের করো।

    প্রথমে অফলাইন টেবিল, না মিললে macvendors.com API (ইন্টারনেট লাগবে)।
    """
    prefix = mac.upper()[:8]  # যেমন: "DC:A6:32"
    if prefix in OUI_TABLE:
        return OUI_TABLE[prefix]
    if not online:
        return "Unknown"
    try:
        import requests
        resp = requests.get(f"https://api.macvendors.com/{mac}", timeout=5)
        if resp.status_code == 200 and resp.text.strip():
            return resp.text.strip()
    except Exception:
        pass
    return "Unknown"


# ---------------------------------------------------------------------------
# হোস্টনেম খোঁজা (reverse DNS, best effort)
# ---------------------------------------------------------------------------


def lookup_hostname(ip: str) -> str:
    """IP থেকে হোস্টনেম বের করার চেষ্টা (না পেলে '-' ফেরত)।"""
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return "-"


# ---------------------------------------------------------------------------
# স্ক্যান মেথড ১: scapy দিয়ে ARP স্ক্যান (দ্রুত, root লাগতে পারে)
# ---------------------------------------------------------------------------


def scan_with_scapy(network: ipaddress.IPv4Network, timeout: int = 3):
    """scapy দিয়ে ARP request পাঠিয়ে কে কে উত্তর দেয় দেখো।"""
    from scapy.all import ARP, Ether, srp  # type: ignore

    ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network)),
                 timeout=timeout, verbose=0)
    devices = []
    for _, received in ans:
        devices.append({
            "ip": received.psrc,
            "mac": received.hwsrc.upper(),
        })
    return devices


# ---------------------------------------------------------------------------
# স্ক্যান মেথড ২: ping sweep + ARP টেবিল (root ছাড়াই চলে)
# ---------------------------------------------------------------------------


def _ping_host(ip: str, timeout_ms: int = 500) -> bool:
    """একটা IP-তে ping দাও; উত্তর এলে True।"""
    system = platform.system()
    if system == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=5)
        return result.returncode == 0
    except Exception:
        return False


def _read_arp_table() -> dict:
    """সিস্টেমের ARP টেবিল পড়ে IP -> MAC ম্যাপ বানাও।"""
    table = {}

    # Linux: /proc/net/arp পড়া সবচেয়ে নির্ভরযোগ্য
    try:
        with open("/proc/net/arp", "r") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and re.match(
                        r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", parts[3]):
                    table[parts[0]] = parts[3].upper()
        if table:
            return table
    except FileNotFoundError:
        pass

    # Windows / macOS: `arp -a` কমান্ডের আউটপুট পার্স করো
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True,
                             text=True, timeout=10)
        for line in out.stdout.splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+"
                          r"([0-9A-Fa-f:-]{17})", line)
            if m:
                mac = m.group(2).replace("-", ":").upper()
                table[m.group(1)] = mac
    except Exception:
        pass
    return table


def scan_with_ping(network: ipaddress.IPv4Network, workers: int = 64):
    """সব হোস্টে ping দিয়ে ARP টেবিল থেকে ডিভাইসের তালিকা বানাও।"""
    hosts = [str(ip) for ip in network.hosts()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(_ping_host, hosts))  # ফলাফল লাগবে না, ARP টেবিলই আসল
    arp = _read_arp_table()
    return [{"ip": ip, "mac": mac} for ip, mac in sorted(arp.items())]


# ---------------------------------------------------------------------------
# ডিভাইসের তথ্য সমৃদ্ধ করা + whitelist মেলানো + history সংরক্ষণ
# ---------------------------------------------------------------------------


def enrich_devices(found: list, whitelist: dict, history: dict,
                   online_vendor: bool = True) -> list:
    """প্রতিটি ডিভাইসে ভেন্ডর, হোস্টনেম, whitelist স্ট্যাটাস ও সময় যোগ করো।"""
    now = now_iso()

    def enrich_one(device: dict) -> dict:
        ip, mac = device["ip"], device["mac"]
        known = whitelist.get(mac.upper())
        record = history.get(mac.upper(), {})
        first_seen = record.get("first_seen", now)
        return {
            "ip": ip,
            "mac": mac.upper(),
            "vendor": lookup_vendor(mac, online=online_vendor),
            "hostname": lookup_hostname(ip),
            "name": known if known else None,
            "status": "KNOWN" if known else "UNAUTHORIZED",
            "first_seen": first_seen,
            "last_seen": now,
            "duration": format_duration(first_seen),
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        devices = list(pool.map(enrich_one, found))

    # history আপডেট করে সংরক্ষণ করো
    for d in devices:
        history[d["mac"]] = {
            "ip": d["ip"],
            "first_seen": d["first_seen"],
            "last_seen": d["last_seen"],
            "vendor": d["vendor"],
            "hostname": d["hostname"],
        }
    save_json(DEVICES_FILE, history)
    return sorted(devices, key=lambda d: d["ip"])


# ---------------------------------------------------------------------------
# আউটপুট
# ---------------------------------------------------------------------------


def print_table(devices: list, network: ipaddress.IPv4Network) -> None:
    """টার্মিনালে সুন্দর টেবিল আকারে ফলাফল দেখাও।"""
    print(f"\n[+] নেটওয়ার্ক: {network}  |  ডিভাইস পাওয়া গেছে: {len(devices)}")
    known = sum(1 for d in devices if d["status"] == "KNOWN")
    unknown = len(devices) - known
    print(f"    পরিচিত: {known}  |  অচেনা (UNAUTHORIZED): {unknown}")
    print("-" * 108)
    print(f"{'IP':<16}{'MAC':<19}{'VENDOR':<22}{'HOSTNAME':<24}{'DURATION':<10}STATUS")
    print("-" * 108)
    for d in devices:
        mark = "!! UNAUTHORIZED" if d["status"] == "UNAUTHORIZED" else "OK"
        name = f" ({d['name']})" if d["name"] else ""
        print(f"{d['ip']:<16}{d['mac']:<19}{d['vendor'][:21]:<22}"
              f"{d['hostname'][:23]:<24}{d['duration']:<10}{mark}{name}")
    print("-" * 108)
    if unknown:
        print("⚠️  সতর্কতা: অচেনা ডিভাইস পাওয়া গেছে! রাউটার সেটিংসে গিয়ে "
              "যাচাই করো — হয় পাসওয়ার্ড বদলাও, নয়তো MAC ফিল্টার চালু করো।\n")


# ---------------------------------------------------------------------------
# মূল প্রোগ্রাম
# ---------------------------------------------------------------------------


def run_scan(network: ipaddress.IPv4Network, timeout: int = 3,
             use_scapy: bool = True, online_vendor: bool = True) -> list:
    """একবার স্ক্যান চালাও এবং সমৃদ্ধ ডিভাইস তালিকা ফেরত দাও।"""
    whitelist = load_json(WHITELIST_FILE, {})
    history = load_json(DEVICES_FILE, {})

    found = []
    if use_scapy:
        try:
            found = scan_with_scapy(network, timeout=timeout)
        except Exception as e:
            print(f"[!] scapy স্ক্যান ব্যর্থ ({e}) — ping sweep ব্যবহার করা হচ্ছে...",
                  file=sys.stderr)
    if not found:
        found = scan_with_ping(network)

    return enrich_devices(found, whitelist, history,
                          online_vendor=online_vendor)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="WiFi Network Scanner — নিজের হোম নেটওয়ার্কে কে কে "
                    "কানেক্টেড আছে দেখো। (শুধুমাত্র নিজের নেটওয়ার্কে ব্যবহার করো!)")
    parser.add_argument("-n", "--network", default=None,
                        help="স্ক্যান করার নেটওয়ার্ক, যেমন 192.168.1.0/24 "
                             "(না দিলে অটো-ডিটেক্ট হবে)")
    parser.add_argument("-t", "--timeout", type=int, default=3,
                        help="ARP উত্তরের জন্য অপেক্ষার সময় (সেকেন্ড, ডিফল্ট 3)")
    parser.add_argument("--no-scapy", action="store_true",
                        help="scapy ব্যবহার না করে শুধু ping sweep চালাও")
    parser.add_argument("--no-online-vendor", action="store_true",
                        help="ভেন্ডর খুঁজতে অনলাইন API ব্যবহার করো না")
    parser.add_argument("--json", metavar="FILE", default=None,
                        help="ফলাফল JSON ফাইলে সংরক্ষণ করো")
    parser.add_argument("--monitor", action="store_true",
                        help="একবার স্ক্যান না করে মনিটর মোডে যাও "
                             "(monitor.py ব্যবহার করা ভালো)")
    args = parser.parse_args()

    if args.monitor:
        print("মনিটর মোডের জন্য চালাও:  python3 monitor.py")
        return 0

    network = (ipaddress.ip_network(args.network, strict=False)
               if args.network else get_local_network())

    print(f"[*] স্ক্যান করা হচ্ছে: {network} ...")
    devices = run_scan(network, timeout=args.timeout,
                       use_scapy=not args.no_scapy,
                       online_vendor=not args.no_online_vendor)
    print_table(devices, network)

    if args.json:
        save_json(args.json, devices)
        print(f"[+] ফলাফল সংরক্ষণ করা হয়েছে: {args.json}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
