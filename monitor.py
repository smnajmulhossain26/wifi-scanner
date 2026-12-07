#!/usr/bin/env python3
"""
monitor.py — WiFi নেটওয়ার্কের ক্রমাগত পর্যবেক্ষণ (monitoring)।

কী করে:
  * প্রতি N সেকেন্ড পর পর scanner.py দিয়ে নেটওয়ার্ক স্ক্যান করে।
  * নতুন ডিভাইস পেলে (বিশেষ করে অচেনা / UNAUTHORIZED) টার্মিনালে
    স্পষ্ট ALERT দেখায় এবং alerts.log ফাইলে লিখে রাখে।
  * devices.json-এ first_seen / last_seen আপডেট থাকে, তাই কোনো ডিভাইস
    কখন প্রথম এসেছিল আর কতক্ষণ ধরে আছে — রিস্টার্টের পরেও জানা যায়।

ব্যবহার:
    python3 monitor.py                  # প্রতি 60 সেকেন্ডে স্ক্যান
    python3 monitor.py -i 30            # প্রতি 30 সেকেন্ডে স্ক্যান
    python3 monitor.py -n 192.168.1.0/24

থামাতে: Ctrl+C
"""

import argparse
import ipaddress
import os
import sys
import time
from datetime import datetime

from scanner import (BASE_DIR, DEVICES_FILE, WHITELIST_FILE, get_local_network,
                     load_json, run_scan)

ALERTS_LOG = os.path.join(BASE_DIR, "alerts.log")


def log_alert(message: str) -> None:
    """ALERT টার্মিনালে দেখাও + alerts.log ফাইলে সময়সহ লিখে রাখো।"""
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{stamp}] {message}"
    print(line, flush=True)
    with open(ALERTS_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def monitor(network: ipaddress.IPv4Network, interval: int,
            use_scapy: bool = True) -> None:
    """মূল মনিটর লুপ — নতুন ডিভাইস শনাক্ত করে ALERT দেয়।"""
    print(f"[*] মনিটরিং শুরু: {network}  |  প্রতি {interval} সেকেন্ডে স্ক্যান")
    print("[*] থামাতে Ctrl+C চাপো\n")

    seen_macs: set = set()
    first_run = True

    while True:
        try:
            devices = run_scan(network, use_scapy=use_scapy)
        except KeyboardInterrupt:
            raise
        except Exception as e:  # স্ক্যানে সমস্যা হলে থেমে না গিয়ে আবার চেষ্টা
            log_alert(f"স্ক্যানে সমস্যা: {e} — {interval} সেকেন্ড পর আবার চেষ্টা হবে")
            time.sleep(interval)
            continue

        current_macs = {d["mac"] for d in devices}

        if first_run:
            # প্রথম স্ক্যানে যা আছে তা-ই "বেসলাইন" — এগুলোতে ALERT নয়।
            seen_macs = current_macs
            first_run = False
            unknown = [d for d in devices if d["status"] == "UNAUTHORIZED"]
            if unknown:
                log_alert(f"শুরুতেই {len(unknown)}টি অচেনা ডিভাইস আছে: " +
                          ", ".join(f"{d['ip']} ({d['mac']}, {d['vendor']})"
                                    for d in unknown))
            else:
                log_alert(f"বেসলাইন তৈরি: {len(devices)}টি পরিচিত ডিভাইস। "
                          "নতুন ডিভাইস এলেই জানানো হবে।")
        else:
            new_macs = current_macs - seen_macs
            for d in devices:
                if d["mac"] in new_macs:
                    if d["status"] == "UNAUTHORIZED":
                        log_alert(
                            "🚨 ALERT: নতুন অচেনা ডিভাইস! "
                            f"IP={d['ip']} MAC={d['mac']} "
                            f"ভেন্ডর={d['vendor']} হোস্টনেম={d['hostname']}")
                    else:
                        log_alert(
                            f"ℹ️  নতুন পরিচিত ডিভাইস কানেক্ট হয়েছে: "
                            f"{d['name']} (IP={d['ip']}, MAC={d['mac']})")
            gone_macs = seen_macs - current_macs
            for mac in gone_macs:
                log_alert(f"ℹ️  ডিভাইস চলে গেছে: MAC={mac}")
            seen_macs = current_macs

        print(f"[{datetime.now().strftime('%H:%M:%S')}] "
              f"স্ক্যান শেষ: {len(devices)}টি ডিভাইস | "
              f"পরের স্ক্যান {interval} সেকেন্ড পর", flush=True)
        time.sleep(interval)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="WiFi Monitor — নেটওয়ার্কে নতুন/অচেনা ডিভাইস এলেই ALERT দাও।")
    parser.add_argument("-n", "--network", default=None,
                        help="নেটওয়ার্ক, যেমন 192.168.1.0/24 (না দিলে অটো-ডিটেক্ট)")
    parser.add_argument("-i", "--interval", type=int, default=60,
                        help="দুই স্ক্যানের মাঝে বিরতি (সেকেন্ড, ডিফল্ট 60)")
    parser.add_argument("--no-scapy", action="store_true",
                        help="scapy ছাড়া শুধু ping sweep চালাও")
    args = parser.parse_args()

    network = (ipaddress.ip_network(args.network, strict=False)
               if args.network else get_local_network())
    try:
        monitor(network, interval=args.interval,
                use_scapy=not args.no_scapy)
    except KeyboardInterrupt:
        print("\n[*] মনিটরিং থামানো হয়েছে। আল্লাহ হাফেজ!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
