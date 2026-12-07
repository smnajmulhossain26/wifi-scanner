#!/usr/bin/env python3
"""
dns_log.py — ছোট লোকাল DNS ফরওয়ার্ডার / লগার।

এটা কী করে (সৎভাবে):
  * এই কম্পিউটার একটি ছোট DNS সার্ভার হিসেবে চলে — অন্য ডিভাইস
    (ফোন/ল্যাপটপ) যদি তাদের DNS সার্ভার হিসেবে এই কম্পিউটারের
    IP ব্যবহার করে, তাহলে তারা কোন ডোমেইন নাম খুলছে (যেমন
    facebook.com, youtube.com) তা এই লগে দেখা যায়।
  * শুধু ডোমেইন নামই দেখা যায় — HTTPS-এর কারণে কোন পেজের ভেতরের
    লেখা, পাসওয়ার্ড বা মেসেজ দেখা যায় না, সেটা এনক্রিপ্টেড থাকে।
  * এই টুল ARP spoofing / MITM করে অন্যের ট্রাফিক ছিনতাই করে না —
    সেটা এই প্রজেক্টের বাইরে এবং অনুপযুক্ত। এটা Pi-hole-এর মতো
    DNS-ভিত্তিক পদ্ধতি।

কীভাবে ব্যবহার করবে:
  1. এই মেশিনের লোকাল IP জেনে নাও (যেমন 192.168.1.5)।
  2. `python3 dns_log.py` চালাও (পোর্ট 53 ব্যবহার করতে Linux-এ
     সাধারণত sudo লাগে; sudo ছাড়া চালাতে --port 5353 ব্যবহার করো)।
  3. ফোনের WiFi সেটিংসে DNS বদলে এই মেশিনের IP বসাও।
     (শুধু নিজের ডিভাইসে / নিজের পরিবারের সম্মতিতে করবে।)
  4. ফোনে কোনো সাইট খুললে এখানে ডোমেইন নাম লগ হবে।

কমান্ড লাইন:
    python3 dns_log.py                # পোর্ট 53 (sudo লাগতে পারে)
    python3 dns_log.py --port 5353    # sudo ছাড়া টেস্ট করার জন্য
    python3 dns_log.py --upstream 1.1.1.1
"""

import argparse
import socket
import struct
import threading
import time
from datetime import datetime

# DNS সার্ভারের ঠিকানা — আসল উত্তর এখান থেকে আনা হয়।
DEFAULT_UPSTREAM = "8.8.8.8"
DEFAULT_PORT = 53


def parse_qname(data: bytes, offset: int = 12):
    """DNS প্রশ্ন থেকে ডোমেইন নামটি বের করো।

    DNS প্যাকেটে নাম থাকে লেবেল আকারে: [3]www[7]example[3]com[0]।
    এই ফাংশন সেটাকে 'www.example.com' বানিয়ে দেয়।
    """
    labels = []
    i = offset
    while i < len(data):
        length = data[i]
        if length == 0:
            i += 1
            break
        # 0xC0 দিয়ে শুরু মানে "পয়েন্টার" (কমপ্রেশন) — লগের জন্য এখানেই থামি
        if length & 0xC0 == 0xC0:
            i += 2
            break
        i += 1
        labels.append(data[i:i + length].decode("utf-8", errors="replace"))
        i += length
    return ".".join(labels), i


def parse_query(data: bytes):
    """DNS প্রশ্নের প্যাকেট থেকে (ডোমেইন, টাইপ) বের করো।"""
    if len(data) < 12:
        return None, None
    domain, end = parse_qname(data)
    qtype = None
    if end + 4 <= len(data):
        qtype = struct.unpack(">H", data[end:end + 2])[0]
    return domain, qtype


# DNS টাইপ নম্বর -> মানুষের পড়ার মতো নাম
QTYPE_NAMES = {1: "A", 28: "AAAA", 15: "MX", 2: "NS", 5: "CNAME", 33: "SRV",
               65: "HTTPS", 12: "PTR", 16: "TXT"}


def _skip_name(data: bytes, offset: int) -> int:
    """DNS প্যাকেটে নামের অংশটুকু এড়িয়ে পরের অংশের offset ফেরত দাও।

    নাম হয় লেবেল আকারে (যেমন [3]www[7]example[3]com[0]), নয়তো
    0xC0 পয়েন্টার আকারে (আগের নামের দিকে ইশারা করে)।
    """
    i = offset
    while i < len(data):
        length = data[i]
        if length == 0:
            return i + 1
        if length & 0xC0 == 0xC0:  # কমপ্রেশন পয়েন্টার — ২ বাইট
            return i + 2
        i += 1 + length
    return i


def parse_answer_ips(data: bytes) -> list:
    """DNS উত্তরের প্যাকেট থেকে A রেকর্ডের (IPv4) ঠিকানাগুলো বের করো।

    Traffic ট্যাবে 'গন্তব্য IP' দেখাতে এটা লাগে — যেমন youtube.com
    আসলে কোন IP-তে রেজলভ হয়েছে। AAAA (IPv6) আপাতত এড়ানো হয়েছে।
    ভুল প্যাকেট হলে খালি তালিকা ফেরত দেবে, ভেঙে পড়বে না।
    """
    ips = []
    try:
        if len(data) < 12:
            return ips
        qdcount, ancount = struct.unpack(">HH", data[4:8])
        i = 12
        # প্রশ্নের অংশটুকু এড়িয়ে যাও
        for _ in range(qdcount):
            i = _skip_name(data, i)
            i += 4  # QTYPE (2) + QCLASS (2)
        # উত্তরের অংশগুলো পড়ো
        for _ in range(ancount):
            i = _skip_name(data, i)
            if i + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[i:i + 10])
            i += 10
            rdata = data[i:i + rdlen]
            if rtype == 1 and rdlen == 4:  # A রেকর্ড = IPv4
                ips.append(socket.inet_ntoa(rdata))
            i += rdlen
    except Exception:
        pass
    return ips


class DNSLogger:
    """একটি ছোট UDP DNS ফরওয়ার্ডার যা প্রতিটি প্রশ্ন লগ করে।

    কাজের ধারা:
      ক্লায়েন্ট -> এই সার্ভার -> আসল DNS (8.8.8.8) -> উত্তর ফেরত
    মাঝখানে শুধু ডোমেইন নামটি লগ করা হয়; প্যাকেটের ভেতরের
    আর কিছু পড়া বা বদলানো হয় না।
    """

    def __init__(self, port: int = DEFAULT_PORT,
                 upstream: str = DEFAULT_UPSTREAM,
                 log_file: str = "dns_queries.log",
                 on_query=None):
        self.port = port
        self.upstream = upstream
        self.log_file = log_file
        # on_query: একটি ফাংশন যা প্রতিটি প্রশ্নে ডাকা হয় — GUI এটা দিয়ে
        # লাইভ টেবিল আপডেট করে। signature: on_query(entry_dict)
        self.on_query = on_query
        self.queries = []          # মেমোরিতে রাখা লগ (GUI দেখাবে)
        self.running = False
        self._sock = None
        self._thread = None

    # -- লগ করা ---------------------------------------------------------
    def _log(self, client_ip: str, domain: str, qtype: int | None,
             ips: list | None = None) -> None:
        entry = {
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "client": client_ip,
            "domain": domain or "(খালি প্রশ্ন)",
            "type": QTYPE_NAMES.get(qtype, str(qtype)),
            # গন্তব্য IP: ডোমেইনটি আসলে কোন IP-তে রেজলভ হয়েছে (Traffic ট্যাবে দেখাবে)
            "ips": ips or [],
        }
        self.queries.append(entry)
        ip_part = f" -> {', '.join(ips)}" if ips else ""
        line = (f"[{entry['time']}] {client_ip} -> {entry['domain']} "
                f"({entry['type']}){ip_part}")
        print(line, flush=True)
        try:
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass
        if self.on_query:
            try:
                self.on_query(entry)
            except Exception:
                pass

    # -- মূল সার্ভার লুপ ------------------------------------------------
    def _serve(self) -> None:
        """UDP প্যাকেট শুনে ফরওয়ার্ড করো — যতক্ষণ running থাকে।"""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("0.0.0.0", self.port))
        self._sock.settimeout(1.0)  # থামানোর সুযোগ দিতে ১ সেকেন্ড পর পর চেক
        print(f"[*] DNS লগার চালু: পোর্ট {self.port} | আপস্ট্রিম {self.upstream}")
        print("[*] থামাতে Ctrl+C চাপো\n")
        while self.running:
            try:
                data, client = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            domain, qtype = parse_query(data)
            # পুরো প্রশ্নটি আসল DNS সার্ভারে পাঠিয়ে উত্তর ফেরত দাও।
            # উত্তর পাওয়ার পর গন্তব্য IP-সহ লগ করি, যাতে Traffic ট্যাবে
            # "ডিভাইস → ডোমেইন → গন্তব্য IP" একসাথে দেখানো যায়।
            try:
                upstream_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                upstream_sock.settimeout(5)
                upstream_sock.sendto(data, (self.upstream, 53))
                response, _ = upstream_sock.recvfrom(4096)
                upstream_sock.close()
                self._sock.sendto(response, client)
                self._log(client[0], domain, qtype,
                          ips=parse_answer_ips(response))
            except Exception as e:
                print(f"[!] আপস্ট্রিম DNS-এ সমস্যা: {e}", flush=True)
                self._log(client[0], domain, qtype)

    def start(self) -> None:
        """ব্যাকগ্রাউন্ড থ্রেডে সার্ভার চালু করো (GUI থেকে ব্যবহারের জন্য)।"""
        if self.running:
            return
        self.running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """সার্ভার থামাও।"""
        self.running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2)

    def serve_forever(self) -> None:
        """কমান্ড লাইন থেকে চালানোর জন্য — Ctrl+C পর্যন্ত চলবে।"""
        self.start()
        try:
            while self.running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\n[*] DNS লগার বন্ধ হচ্ছে...")
        finally:
            self.stop()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="DNS Logger — নিজের নেটওয়ার্কে কোন ডিভাইস কোন "
                    "ডোমেইন খুলছে তা লগ করো (শুধু ডোমেইন নাম, HTTPS কনটেন্ট নয়)।")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help="শোনার পোর্ট (ডিফল্ট 53; sudo ছাড়া 5353 ব্যবহার করো)")
    parser.add_argument("--upstream", default=DEFAULT_UPSTREAM,
                        help="আসল DNS সার্ভার (ডিফল্ট 8.8.8.8)")
    args = parser.parse_args()

    if args.port < 1024:
        print("[!] পোর্ট 53 ব্যবহার করতে সাধারণত sudo/অ্যাডমিন লাগে।")
        print("    sudo ছাড়া চালাতে: python3 dns_log.py --port 5353\n")

    logger = DNSLogger(port=args.port, upstream=args.upstream)
    logger.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
