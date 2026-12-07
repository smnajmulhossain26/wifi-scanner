#!/usr/bin/env python3
"""
app.py — WiFi Guard ডেস্কটপ অ্যাপ (Tkinter GUI, মূল প্রোডাক্ট)।

এটাই প্রজেক্টের মূল অ্যাপ — ডাবল-ক্লিক করে run.bat / run.sh চালালেই খুলবে।
কমান্ড-লাইনের scanner.py আর Flask পোর্টাল (portal.py) সহায়ক অংশ হিসেবে
পাশে থাকবে।

ট্যাবগুলো:
  1. Devices     — স্ক্যান, ডিভাইসের তালিকা (সবুজ = পরিচিত, লাল = অচেনা),
                   হোয়াইটলিস্ট ম্যানেজার, অটো-রিফ্রেশ মনিটর, অ্যালার্ট ও লগ।
  2. Traffic     — লাইভ ফিড: কোন ডিভাইস → কোন ডোমেইন → কোন IP, কখন।
                   শুধু ডোমেইন নাম + গন্তব্য IP + সময়। সম্পূর্ণ URL, পেজের
                   ভেতরের লেখা, মেসেজ বা পাসওয়ার্ড দেখা যায় না — আর এই
                   অ্যাপ ARP spoofing / MITM করে না।
  3. Speed Test  — নিজের ইন্টারনেটের ডাউনলোড / আপলোড / পিং।
  4. Speed Limit — অন্য ডিভাইসের স্পিড ল্যাপটপ থেকে কমানো যায় না!
                   শুধু রাউটার পারে (QoS)। তাই এখানে রাউটারের QoS
                   নির্দেশনা বানিয়ে দেওয়া হয়।
  5. DNS Log     — লোকাল DNS লগার চালু/বন্ধ, ডোমেইন লগ দেখা।

চালানো:
    python3 app.py
  বা: run.bat (Windows) / run.sh (Linux/Mac) ডাবল-ক্লিক করো।

স্মোক-টেস্টের জন্য: WIFI_SCANNER_TEST=1 python3 app.py
  (৩ সেকেন্ড পর নিজে থেকে বন্ধ হয়ে যাবে — শুধু পরীক্ষার কাজে।)
"""

import ipaddress
import json
import os
import queue
import socket
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

from dns_log import DNSLogger
from scanner import (BASE_DIR, DEVICES_FILE, WHITELIST_FILE, format_duration,
                     get_local_network, load_json, run_scan, save_json)

APP_TITLE = "WiFi Guard — নিজের নেটওয়ার্কের পাহারাদার"
VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# রাউটার QoS নির্দেশনা — ব্র্যান্ড অনুযায়ী ধাপ (বাংলা + English)
# সতর্কতা: এই ধাপগুলো সাধারণ গাইড; রাউটারের মডেলভেদে মেনুর নাম
# একটু আলাদা হতে পারে। ল্যাপটপের কোনো অ্যাপ রাউটারের বদলে
# অন্য ডিভাইসের স্পিড কমাতে পারে না — QoS শুধু রাউটারেই চলে।
# ---------------------------------------------------------------------------
QOS_GUIDES = {
    "TP-Link": [
        "1. ব্রাউজারে 192.168.0.1 বা 192.168.1.1 খুলে রাউটারে লগইন করো (admin/admin — না জানলে রাউটারের গায়ে লেখা দেখো)।",
        "2. Advanced → QoS (বা Bandwidth Control) মেনুতে যাও।",
        "3. QoS চালু (Enable) করো; মোট ব্যান্ডউইথে তোমার লাইনের স্পিড বসাও (যেমন 40 Mbps)।",
        "4. Add Rule / Add Device-এ গিয়ে ডিভাইসের IP বা MAC বসাও।",
        "5. সেই ডিভাইসের জন্য সর্বোচ্চ ডাউনলোড/আপলোড সীমা বসাও (যেমন 5 Mbps) → Save।",
        "6. রাউটার রিস্টার্ট না করলেও সাধারণত সাথে সাথে কার্যকর হয়।",
    ],
    "D-Link": [
        "1. ব্রাউজারে 192.168.0.1 খুলে লগইন করো।",
        "2. Advanced → QoS Engine বা Traffic Control-এ যাও।",
        "3. QoS চালু করো, তারপর Add Rule-এ ডিভাইসের IP বসাও।",
        "4. Priority কমিয়ে দাও (যেমন Low) অথবা Rate Limit-এ Mbps বসাও → Save।",
    ],
    "Netgear": [
        "1. ব্রাউজারে routerlogin.net বা 192.168.1.1 খুলে লগইন করো।",
        "2. Advanced → Setup → QoS Setup-এ যাও।",
        "3. Turn Internet Access QoS On টিক দাও।",
        "4. QoS Policy-তে ডিভাইসের MAC/IP যোগ করে Priority (Low) বা সর্বোচ্চ গতি বসাও → Apply।",
    ],
    "Tenda": [
        "1. ব্রাউজারে 192.168.0.1 খুলে লগইন করো।",
        "2. Bandwidth Control / ব্যান্ডউইথ নিয়ন্ত্রণ মেনুতে যাও।",
        "3. ডিভাইসের IP বসিয়ে ডাউনলোড/আপলোড সীমা (KB/s) লিখে Save করো।",
    ],
    "Asus": [
        "1. ব্রাউজারে 192.168.0.1 বা router.asus.com খুলে লগইন করো।",
        "2. বাম মেনুতে Adaptive QoS বা Traditional QoS-এ যাও।",
        "3. QoS চালু করে Bandwidth Limiter ট্যাবে ডিভাইস বেছে সীমা বসাও → Apply।",
    ],
    "Xiaomi (MiWiFi)": [
        "1. ব্রাউজারে 192.168.31.1 খুলে লগইন করো (বা Mi WiFi অ্যাপ খুলো)।",
        "2. QoS / ডিভাইসের গতি সীমা (Speed Limit) সেকশনে যাও।",
        "3. ডিভাইসটি বেছে ডাউনলোড/আপলোড সীমা বসাও → Save।",
    ],
    "Huawei": [
        "1. ব্রাউজারে 192.168.3.1 খুলে লগইন করো (বা AI Life অ্যাপ)।",
        "2. More Functions → Wi-Fi Settings → Access Control / QoS-এ যাও।",
        "3. ডিভাইস বেছে গতি সীমা বসাও → Save।",
    ],
}


class WiFiGuardApp:
    """মূল GUI অ্যাপ।"""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"{APP_TITLE}  v{VERSION}")
        self.root.geometry("980x640")
        self.root.minsize(820, 520)

        # থ্রেড থেকে GUI-তে ডেটা পাঠানোর জন্য কিউ (Tkinter থ্রেড-সেফ নয়,
        # তাই ব্যাকগ্রাউন্ড থ্রেড সরাসরি উইজেট ছুঁবে না — কিউ দিয়ে পাঠাবে।)
        self.result_queue: queue.Queue = queue.Queue()
        self.log_queue: queue.Queue = queue.Queue()
        self.traffic_queue: queue.Queue = queue.Queue()

        # অবস্থা
        self.devices: list = []            # শেষ স্ক্যানের ডিভাইস তালিকা
        self.ip_to_device: dict = {}       # IP -> ডিভাইস (Traffic ট্যাবের জন্য)
        self.scanning = False
        self.monitor_on = False
        self.monitor_thread: threading.Thread | None = None
        self.monitor_stop = threading.Event()
        self.dns_logger: DNSLogger | None = None
        self.seen_macs: set = set()        # মনিটরে নতুন ডিভাইস ধরার জন্য

        self._build_ui()
        self._refresh_whitelist_list()
        self._poll_queues()  # কিউ চেক করার লুপ চালু
        self._log("WiFi Guard চালু হয়েছে। Scan চাপলে নেটওয়ার্ক স্ক্যান হবে।")
        self._log("মনে রেখো: এই টুল শুধু নিজের নেটওয়ার্কে ব্যবহার করবে।")

    # =======================================================================
    # UI তৈরি
    # =======================================================================
    def _build_ui(self) -> None:
        # --- উপরের শিরোনাম + অ্যালার্ট ব্যানার -------------------------
        header = ttk.Frame(self.root, padding=8)
        header.pack(fill=tk.X)
        ttk.Label(header, text="📶 WiFi Guard",
                  font=("TkDefaultFont", 16, "bold")).pack(side=tk.LEFT)
        ttk.Label(header, text="  নিজের হোম নেটওয়ার্কে কে কে আছে — দেখো, চিনো, সুরক্ষিত থাকো",
                  font=("TkDefaultFont", 10)).pack(side=tk.LEFT)

        # অ্যালার্ট ব্যানার: সাধারণত লুকানো; অচেনা ডিভাইস এলে লাল হয়ে দেখাবে
        self.alert_banner = tk.Label(
            self.root, text="", bg="#fdecea", fg="#b71c1c",
            font=("TkDefaultFont", 11, "bold"), wraplength=900, justify=tk.LEFT)
        # pack করা হয়নি — দরকার হলে _show_alert() pack করবে

        # --- ট্যাবগুলো ---------------------------------------------------
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        self.tab_devices = ttk.Frame(self.notebook)
        self.tab_traffic = ttk.Frame(self.notebook)
        self.tab_speed = ttk.Frame(self.notebook)
        self.tab_limit = ttk.Frame(self.notebook)
        self.tab_dns = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_devices, text="📡 Devices")
        self.notebook.add(self.tab_traffic, text="🌐 Traffic")
        self.notebook.add(self.tab_speed, text="⚡ Speed Test")
        self.notebook.add(self.tab_limit, text="🐢 Speed Limit (QoS)")
        self.notebook.add(self.tab_dns, text="🔍 DNS Log")

        self._build_devices_tab()
        self._build_traffic_tab()
        self._build_speed_tab()
        self._build_limit_tab()
        self._build_dns_tab()

    # ------------------------------------------------------------------
    # ট্যাব ১: Devices
    # ------------------------------------------------------------------
    def _build_devices_tab(self) -> None:
        tab = self.tab_devices

        # উপরের নিয়ন্ত্রণ বার
        controls = ttk.Frame(tab, padding=6)
        controls.pack(fill=tk.X)
        ttk.Label(controls, text="নেটওয়ার্ক:").pack(side=tk.LEFT)
        try:
            default_net = str(get_local_network())
        except Exception:
            default_net = "192.168.1.0/24"
        self.network_entry = ttk.Entry(controls, width=20)
        self.network_entry.insert(0, default_net)
        self.network_entry.pack(side=tk.LEFT, padx=4)

        self.scan_btn = ttk.Button(controls, text="🔍 Scan",
                                   command=self.start_scan)
        self.scan_btn.pack(side=tk.LEFT, padx=4)

        # অটো-রিফ্রেশ / মনিটর টগল
        self.monitor_var = tk.BooleanVar(value=False)
        self.monitor_check = ttk.Checkbutton(
            controls, text="অটো-রিফ্রেশ (মনিটর)", variable=self.monitor_var,
            command=self._toggle_monitor)
        self.monitor_check.pack(side=tk.LEFT, padx=8)
        ttk.Label(controls, text="প্রতি").pack(side=tk.LEFT)
        self.interval_entry = ttk.Entry(controls, width=4)
        self.interval_entry.insert(0, "60")
        self.interval_entry.pack(side=tk.LEFT)
        ttk.Label(controls, text="সেকেন্ড").pack(side=tk.LEFT)

        self.status_label = ttk.Label(controls, text="প্রস্তুত")
        self.status_label.pack(side=tk.RIGHT)

        # ডিভাইসের টেবিল
        columns = ("ip", "mac", "vendor", "hostname", "first_seen",
                   "duration", "status")
        self.tree = ttk.Treeview(tab, columns=columns, show="headings",
                                 height=12)
        headings = {"ip": "IP Address", "mac": "MAC Address",
                    "vendor": "Vendor", "hostname": "Hostname",
                    "first_seen": "প্রথম দেখা (First Seen)",
                    "duration": "কতক্ষণ (Duration)", "status": "Status"}
        widths = {"ip": 120, "mac": 140, "vendor": 140, "hostname": 160,
                  "first_seen": 150, "duration": 80, "status": 120}
        for col in columns:
            self.tree.heading(col, text=headings[col])
            self.tree.column(col, width=widths[col])
        # সবুজ = পরিচিত, লাল = অচেনা
        self.tree.tag_configure("known", background="#e8f5e9",
                                foreground="#1b5e20")
        self.tree.tag_configure("unknown", background="#fdecea",
                                foreground="#b71c1c")
        self.tree.pack(fill=tk.BOTH, expand=True, padx=6, pady=4)

        # নিচের ভাগ: হোয়াইটলিস্ট ম্যানেজার (বাম) + লগ প্যানেল (ডান)
        bottom = ttk.Frame(tab)
        bottom.pack(fill=tk.BOTH, expand=False, padx=6, pady=(0, 6))

        wl_frame = ttk.LabelFrame(bottom, text="✅ Whitelist — পরিচিত ডিভাইস",
                                  padding=6)
        wl_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 4))
        self.wl_listbox = tk.Listbox(wl_frame, height=5)
        self.wl_listbox.pack(fill=tk.BOTH, expand=True)
        wl_inputs = ttk.Frame(wl_frame)
        wl_inputs.pack(fill=tk.X, pady=4)
        ttk.Label(wl_inputs, text="MAC:").pack(side=tk.LEFT)
        self.wl_mac_entry = ttk.Entry(wl_inputs, width=20)
        self.wl_mac_entry.pack(side=tk.LEFT, padx=2)
        ttk.Label(wl_inputs, text="নাম:").pack(side=tk.LEFT)
        self.wl_name_entry = ttk.Entry(wl_inputs, width=16)
        self.wl_name_entry.pack(side=tk.LEFT, padx=2)
        wl_btns = ttk.Frame(wl_frame)
        wl_btns.pack(fill=tk.X)
        ttk.Button(wl_btns, text="➕ যোগ করো",
                   command=self._whitelist_add).pack(side=tk.LEFT, padx=2)
        ttk.Button(wl_btns, text="➖ মুছো",
                   command=self._whitelist_remove).pack(side=tk.LEFT, padx=2)
        ttk.Label(wl_frame, text="টেবিলে কোনো ডিভাইসে ডাবল-ক্লিক করলেও "
                  "MAC কপি হবে।", font=("TkDefaultFont", 8)).pack(anchor=tk.W)
        self.tree.bind("<Double-1>", self._tree_double_click)

        log_frame = ttk.LabelFrame(bottom, text="📝 লগ / Log", padding=6)
        log_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 0))
        self.log_text = tk.Text(log_frame, height=6, wrap=tk.WORD,
                                state=tk.DISABLED)
        self.log_text.pack(fill=tk.BOTH, expand=True)

    # ------------------------------------------------------------------
    # ট্যাব ২: Traffic — লাইভ ফিড (ডোমেইন + গন্তব্য IP + সময়)
    # ------------------------------------------------------------------
    def _build_traffic_tab(self) -> None:
        tab = self.tab_traffic
        info = tk.Label(
            tab,
            text="⚠️ এই ট্যাবে শুধু ডোমেইন নাম + গন্তব্য IP + সময় দেখা যায়।\n"
                 "সম্পূর্ণ URL, পেজের ভেতরের লেখা, মেসেজ বা পাসওয়ার্ড দেখা যায় না — "
                 "HTTPS এনক্রিপ্টেড থাকে। এই অ্যাপ ARP spoofing / MITM করে না; "
                 "শুধু DNS লগ দেখে (যেসব ডিভাইস এই কম্পিউটারকে DNS হিসেবে ব্যবহার করে)।",
            bg="#fff8e1", fg="#5d4037", wraplength=900, justify=tk.LEFT,
            font=("TkDefaultFont", 10), padx=10, pady=8)
        info.pack(fill=tk.X, padx=6, pady=6)

        bar = ttk.Frame(tab, padding=4)
        bar.pack(fill=tk.X)
        ttk.Label(bar, text="DNS লগার চালু থাকলে এখানে লাইভ ফিড আসবে। "
                  "চালু করতে DNS Log ট্যাবে যাও।").pack(side=tk.LEFT)
        ttk.Button(bar, text="🗑️ ফিড মুছো",
                   command=lambda: self.traffic_tree.delete(
                       *self.traffic_tree.get_children())).pack(side=tk.RIGHT)

        columns = ("time", "device", "domain", "dest_ip")
        self.traffic_tree = ttk.Treeview(tab, columns=columns, show="headings",
                                         height=16)
        for col, title, width in (("time", "সময় (Time)", 140),
                                  ("device", "ডিভাইস (Device)", 220),
                                  ("domain", "ডোমেইন (Domain)", 280),
                                  ("dest_ip", "গন্তব্য IP (Destination IP)", 180)):
            self.traffic_tree.heading(col, text=title)
            self.traffic_tree.column(col, width=width)
        self.traffic_tree.pack(fill=tk.BOTH, expand=True, padx=6, pady=4)

    # ------------------------------------------------------------------
    # ট্যাব ৩: Speed Test
    # ------------------------------------------------------------------
    def _build_speed_tab(self) -> None:
        tab = self.tab_speed
        ttk.Label(tab, text="নিজের ইন্টারনেটের গতি মাপো",
                  font=("TkDefaultFont", 13, "bold")).pack(pady=10)
        ttk.Label(tab, text="এই টেস্ট তোমার নিজের কানেকশনের গতি মাপে — "
                  "অন্য ডিভাইসের গতি এখান থেকে মাপা যায় না।",
                  wraplength=700).pack()
        self.speed_btn = ttk.Button(tab, text="⚡ Speed Test চালাও",
                                    command=self.start_speed_test)
        self.speed_btn.pack(pady=12)

        self.speed_result = tk.Label(tab, text="এখনো টেস্ট করা হয়নি।",
                                     font=("TkDefaultFont", 13), pady=10)
        self.speed_result.pack()
        self.speed_detail = tk.Label(tab, text="", wraplength=700,
                                     justify=tk.LEFT)
        self.speed_detail.pack(pady=6)

    # ------------------------------------------------------------------
    # ট্যাব ৪: Speed Limit (QoS নির্দেশনা)
    # ------------------------------------------------------------------
    def _build_limit_tab(self) -> None:
        tab = self.tab_limit
        warn = tk.Label(
            tab,
            text="⚠️ সত্যিটা জানো: ল্যাপটপের কোনো অ্যাপ অন্য ডিভাইসের স্পিড কমাতে পারে না।\n"
                 "স্পিড সীমা (QoS / Bandwidth Control) শুধু রাউটারই দিতে পারে।\n"
                 "নিচে তোমার রাউটারের জন্য ধাপে ধাপে নির্দেশনা বানিয়ে নাও।",
            bg="#fdecea", fg="#7f0000", wraplength=900, justify=tk.LEFT,
            font=("TkDefaultFont", 11, "bold"), padx=10, pady=8)
        warn.pack(fill=tk.X, padx=6, pady=6)

        form = ttk.Frame(tab, padding=6)
        form.pack(fill=tk.X)
        ttk.Label(form, text="রাউটারের ব্র্যান্ড:").pack(side=tk.LEFT)
        self.router_combo = ttk.Combobox(form, values=list(QOS_GUIDES.keys()),
                                         state="readonly", width=18)
        self.router_combo.current(0)
        self.router_combo.pack(side=tk.LEFT, padx=4)
        ttk.Label(form, text="ডিভাইস:").pack(side=tk.LEFT, padx=(8, 0))
        self.qos_device_combo = ttk.Combobox(form, state="readonly", width=28)
        self.qos_device_combo.pack(side=tk.LEFT, padx=4)
        ttk.Label(form, text="সীমা (Mbps):").pack(side=tk.LEFT, padx=(8, 0))
        self.qos_limit_entry = ttk.Entry(form, width=6)
        self.qos_limit_entry.insert(0, "5")
        self.qos_limit_entry.pack(side=tk.LEFT, padx=4)
        ttk.Button(form, text="📋 নির্দেশনা বানাও",
                   command=self._generate_qos).pack(side=tk.LEFT, padx=8)

        self.qos_text = tk.Text(tab, height=12, wrap=tk.WORD)
        self.qos_text.pack(fill=tk.BOTH, expand=True, padx=6, pady=4)
        self.qos_text.insert(
            tk.END,
            "উপরে রাউটারের ব্র্যান্ড আর ডিভাইস বেছে 'নির্দেশনা বানাও' চাপো।\n\n"
            "আর হ্যাঁ — কোন ডিভাইস কত ডাটা খাচ্ছে, সেটা ল্যাপটপ থেকে সরাসরি "
            "মাপা যায় না। নিচের তালিকায় প্রতিটি ডিভাইস কতক্ষণ ধরে কানেক্টেড "
            "আছে তা দেখা যাবে; আসল ডাটা ব্যবহার দেখতে রাউটারের অ্যাডমিন পেজে "
            "Traffic Statistics / Client List দেখতে হবে।")
        self.qos_text.configure(state=tk.DISABLED)

        # প্রতি-ডিভাইস ব্যবহার (সৎভাবে: duration + first_seen; ট্রাফিক N/A)
        ttk.Label(tab, text="প্রতি-ডিভাইস ব্যবহার (শেষ স্ক্যান অনুযায়ী)",
                  font=("TkDefaultFont", 11, "bold")).pack(anchor=tk.W, padx=8)
        cols = ("device", "ip", "first_seen", "duration", "traffic")
        self.usage_tree = ttk.Treeview(tab, columns=cols, show="headings",
                                       height=6)
        for col, title, width in (("device", "ডিভাইস", 180),
                                  ("ip", "IP", 120),
                                  ("first_seen", "প্রথম কানেক্ট", 160),
                                  ("duration", "কতক্ষণ", 90),
                                  ("traffic", "ডাটা ব্যবহার", 220)):
            self.usage_tree.heading(col, text=title)
            self.usage_tree.column(col, width=width)
        self.usage_tree.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))

    # ------------------------------------------------------------------
    # ট্যাব ৫: DNS Log
    # ------------------------------------------------------------------
    def _build_dns_tab(self) -> None:
        tab = self.tab_dns
        info = tk.Label(
            tab,
            text="এই ট্যাব থেকে লোকাল DNS লগার চালানো যায়। এটা শুধু ডোমেইন নাম লগ করে — "
                 "কোনো পেজের ভেতরের লেখা, মেসেজ বা পাসওয়ার্ড দেখা যায় না।\n"
                 "কাজ করতে হলে: (১) লগার চালাও, (২) নিজের/পরিবারের ডিভাইসের WiFi DNS-এ "
                 "এই কম্পিউটারের IP বসাও। বিস্তারিত README-তে আছে।",
            bg="#e8f5e9", fg="#1b5e20", wraplength=900, justify=tk.LEFT,
            font=("TkDefaultFont", 10), padx=10, pady=8)
        info.pack(fill=tk.X, padx=6, pady=6)

        bar = ttk.Frame(tab, padding=6)
        bar.pack(fill=tk.X)
        ttk.Label(bar, text="পোর্ট:").pack(side=tk.LEFT)
        self.dns_port_entry = ttk.Entry(bar, width=8)
        self.dns_port_entry.insert(0, "53")
        self.dns_port_entry.pack(side=tk.LEFT, padx=4)
        ttk.Label(bar, text="(53-তে sudo লাগতে পারে; না হলে 5353 দাও)",
                  font=("TkDefaultFont", 9)).pack(side=tk.LEFT)
        self.dns_start_btn = ttk.Button(bar, text="▶️ DNS লগার চালু করো",
                                        command=self._toggle_dns)
        self.dns_start_btn.pack(side=tk.LEFT, padx=8)
        ttk.Button(bar, text="🗑️ লগ মুছো",
                   command=lambda: self._set_text(self.dns_text, "")).pack(
                       side=tk.LEFT)
        self.dns_status = ttk.Label(bar, text="বন্ধ আছে")
        self.dns_status.pack(side=tk.RIGHT)

        self.dns_text = tk.Text(tab, wrap=tk.WORD, state=tk.DISABLED)
        self.dns_text.pack(fill=tk.BOTH, expand=True, padx=6, pady=4)

    # =======================================================================
    # স্ক্যান + মনিটর
    # =======================================================================
    def start_scan(self) -> None:
        """Scan বোতাম: ব্যাকগ্রাউন্ড থ্রেডে স্ক্যান চালাও (UI জমে যাবে না)।"""
        if self.scanning:
            return
        try:
            network = ipaddress.ip_network(
                self.network_entry.get().strip(), strict=False)
        except ValueError:
            messagebox.showerror("ভুল নেটওয়ার্ক",
                                 "নেটওয়ার্ক ঠিকভাবে লেখো, যেমন 192.168.1.0/24")
            return
        self.scanning = True
        self.scan_btn.configure(state=tk.DISABLED)
        self.status_label.configure(text="স্ক্যান চলছে...")
        self._log(f"স্ক্যান শুরু: {network}")

        def worker():
            try:
                devices = run_scan(network, use_scapy=True)
                self.result_queue.put(("scan", devices))
            except Exception as e:
                self.result_queue.put(("error", str(e)))

        threading.Thread(target=worker, daemon=True).start()

    def _toggle_monitor(self) -> None:
        """অটো-রিফ্রেশ চেকবক্স: চালু/বন্ধ।"""
        if self.monitor_var.get():
            try:
                interval = int(self.interval_entry.get())
                if interval < 10:
                    interval = 10
            except ValueError:
                interval = 60
            self.monitor_stop.clear()
            self.seen_macs = {d["mac"] for d in self.devices}
            self.monitor_on = True
            self._log(f"মনিটর চালু: প্রতি {interval} সেকেন্ডে স্ক্যান হবে।")
            self.monitor_thread = threading.Thread(
                target=self._monitor_loop, args=(interval,), daemon=True)
            self.monitor_thread.start()
        else:
            self.monitor_on = False
            self.monitor_stop.set()
            self._log("মনিটর বন্ধ করা হয়েছে।")

    def _monitor_loop(self, interval: int) -> None:
        """মনিটর থ্রেড: নির্দিষ্ট বিরতিতে স্ক্যান করে নতুন ডিভাইস ধরো।"""
        while not self.monitor_stop.wait(interval):
            try:
                network = ipaddress.ip_network(
                    self.network_entry.get().strip(), strict=False)
            except ValueError:
                continue
            try:
                devices = run_scan(network, use_scapy=True)
            except Exception as e:
                self.log_queue.put(f"মনিটর স্ক্যানে সমস্যা: {e}")
                continue
            current = {d["mac"] for d in devices}
            new_unknown = [d for d in devices
                           if d["mac"] not in self.seen_macs
                           and d["status"] == "UNAUTHORIZED"]
            new_known = [d for d in devices
                         if d["mac"] not in self.seen_macs
                         and d["status"] == "KNOWN"]
            for d in new_unknown:
                self.log_queue.put(
                    f"🚨 ALERT: নতুন অচেনা ডিভাইস! IP={d['ip']} MAC={d['mac']} "
                    f"ভেন্ডর={d['vendor']}")
            for d in new_known:
                self.log_queue.put(
                    f"ℹ️ নতুন পরিচিত ডিভাইস: {d['name']} (IP={d['ip']})")
            self.seen_macs = current
            self.result_queue.put(("scan", devices))

    # =======================================================================
    # কিউ পোলিং — থ্রেডের ফলাফল GUI-তে দেখাও (প্রতি 200 ms)
    # =======================================================================
    def _poll_queues(self) -> None:
        # স্ক্যানের ফলাফল
        while True:
            try:
                kind, payload = self.result_queue.get_nowait()
            except queue.Empty:
                break
            if kind == "scan":
                self.scanning = False
                self.scan_btn.configure(state=tk.NORMAL)
                self._show_devices(payload)
            elif kind == "speed":
                self._show_speed(payload)
            elif kind == "speed_error":
                self.speed_btn.configure(state=tk.NORMAL)
                self.speed_result.configure(text="স্পিড টেস্ট হয়নি।")
                self.speed_detail.configure(text=str(payload))
                self._log(f"স্পিড টেস্ট ব্যর্থ: {payload}")
            elif kind == "error":
                self.scanning = False
                self.scan_btn.configure(state=tk.NORMAL)
                self.status_label.configure(text="স্ক্যান ব্যর্থ হয়েছে")
                self._log(f"স্ক্যানে সমস্যা: {payload}")
                messagebox.showerror("স্ক্যান ব্যর্থ", str(payload))
        # লগ মেসেজ
        while True:
            try:
                msg = self.log_queue.get_nowait()
            except queue.Empty:
                break
            self._log(msg)
        # ট্রাফিক ফিড
        while True:
            try:
                entry = self.traffic_queue.get_nowait()
            except queue.Empty:
                break
            self._add_traffic_row(entry)
        self.root.after(200, self._poll_queues)

    def _show_devices(self, devices: list) -> None:
        """টেবিলে ডিভাইস দেখাও + অচেনা থাকলে অ্যালার্ট ব্যানার।"""
        self.devices = devices
        self.ip_to_device = {d["ip"]: d for d in devices}
        self.tree.delete(*self.tree.get_children())
        unknown = 0
        for d in devices:
            tag = "known" if d["status"] == "KNOWN" else "unknown"
            if d["status"] == "UNAUTHORIZED":
                unknown += 1
            first = d["first_seen"].replace("T", " ")[:19]
            status = "✅ পরিচিত" + (f" ({d['name']})" if d["name"] else "")
            if d["status"] == "UNAUTHORIZED":
                status = "🚨 অচেনা!"
            self.tree.insert("", tk.END, values=(
                d["ip"], d["mac"], d["vendor"], d["hostname"],
                first, d["duration"], status), tags=(tag,))
        self.status_label.configure(
            text=f"{len(devices)}টি ডিভাইস | অচেনা: {unknown} | "
                 f"{datetime.now().strftime('%H:%M:%S')}")
        self._refresh_usage_tree()
        self._refresh_qos_devices()
        if unknown:
            self._show_alert(f"🚨 সতর্কতা: {unknown}টি অচেনা ডিভাইস "
                             "নেটওয়ার্কে আছে! রাউটারের পাসওয়ার্ড বদলাও "
                             "বা MAC ফিল্টার চালু করো।")
            self._log(f"সতর্কতা: {unknown}টি অচেনা ডিভাইস পাওয়া গেছে।")
        else:
            self._hide_alert()
            self._log(f"স্ক্যান শেষ: {len(devices)}টি পরিচিত ডিভাইস, অচেনা নেই।")

    # =======================================================================
    # অ্যালার্ট ব্যানার + লগ প্যানেল
    # =======================================================================
    def _show_alert(self, text: str) -> None:
        self.alert_banner.configure(text=text)
        self.alert_banner.pack(fill=tk.X, padx=8, pady=(0, 4))

    def _hide_alert(self) -> None:
        self.alert_banner.pack_forget()

    def _log(self, message: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, f"[{stamp}] {message}\n")
        self.log_text.see(tk.END)
        self.log_text.configure(state=tk.DISABLED)

    @staticmethod
    def _set_text(widget: tk.Text, text: str) -> None:
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, text)
        widget.configure(state=tk.DISABLED)

    # =======================================================================
    # হোয়াইটলিস্ট ম্যানেজার
    # =======================================================================
    def _refresh_whitelist_list(self) -> None:
        whitelist = load_json(WHITELIST_FILE, {})
        self.wl_listbox.delete(0, tk.END)
        for mac, name in sorted(whitelist.items()):
            self.wl_listbox.insert(tk.END, f"{mac}  —  {name}")

    def _whitelist_add(self) -> None:
        mac = self.wl_mac_entry.get().strip().upper()
        name = self.wl_name_entry.get().strip()
        if not mac or not name:
            messagebox.showwarning("তথ্য লাগবে", "MAC আর নাম — দুটোই লেখো।")
            return
        whitelist = load_json(WHITELIST_FILE, {})
        whitelist[mac] = name
        save_json(WHITELIST_FILE, whitelist)
        self._refresh_whitelist_list()
        self._log(f"হোয়াইটলিস্টে যোগ হয়েছে: {name} ({mac})")
        self.wl_mac_entry.delete(0, tk.END)
        self.wl_name_entry.delete(0, tk.END)

    def _whitelist_remove(self) -> None:
        selected = self.wl_listbox.curselection()
        if not selected:
            messagebox.showwarning("বেছে নাও", "তালিকা থেকে একটা ডিভাইস বেছে নাও।")
            return
        line = self.wl_listbox.get(selected[0])
        mac = line.split("  —  ")[0].strip()
        whitelist = load_json(WHITELIST_FILE, {})
        whitelist.pop(mac, None)
        save_json(WHITELIST_FILE, whitelist)
        self._refresh_whitelist_list()
        self._log(f"হোয়াইটলিস্ট থেকে মুছে ফেলা হয়েছে: {mac}")

    def _tree_double_click(self, event) -> None:
        """টেবিলের কোনো ডিভাইসে ডাবল-ক্লিক করলে তার MAC হোয়াইটলিস্ট ফর্মে বসাও।"""
        item = self.tree.identify_row(event.y)
        if not item:
            return
        values = self.tree.item(item, "values")
        if values:
            self.wl_mac_entry.delete(0, tk.END)
            self.wl_mac_entry.insert(0, values[1])
            self.wl_name_entry.focus()

    # =======================================================================
    # Traffic ট্যাব — DNS লগ থেকে লাইভ ফিড
    # =======================================================================
    def _on_dns_query(self, entry: dict) -> None:
        """DNS লগারের প্রতিটি প্রশ্ন ট্রাফিক কিউতে পাঠাও (থ্রেড-সেফ)।"""
        self.traffic_queue.put(entry)

    def _add_traffic_row(self, entry: dict) -> None:
        """একটি ট্রাফিক সারি যোগ করো: ডিভাইস → ডোমেইন → গন্তব্য IP → সময়।"""
        client_ip = entry.get("client", "")
        device = self.ip_to_device.get(client_ip)
        if device:
            label = f"{device['name'] or device['vendor']} ({client_ip})"
        else:
            label = client_ip
        ips = entry.get("ips") or []
        dest_ip = ips[0] if ips else "—"
        time_str = entry.get("time", "")[11:]  # শুধু সময়টুকু
        self.traffic_tree.insert("", tk.END, values=(
            time_str, label, entry.get("domain", ""), dest_ip))
        # বেশি পুরনো সারি মুছে ফেলো (সর্বোচ্চ ৫০০)
        children = self.traffic_tree.get_children()
        if len(children) > 500:
            self.traffic_tree.delete(children[0])
        self.traffic_tree.see(children[-1] if children else "")

    # =======================================================================
    # Speed Test ট্যাব
    # =======================================================================
    def start_speed_test(self) -> None:
        """স্পিড টেস্ট চালাও (ব্যাকগ্রাউন্ড থ্রেডে — UI আটকাবে না)।"""
        self.speed_btn.configure(state=tk.DISABLED)
        self.speed_result.configure(text="টেস্ট চলছে... কয়েক সেকেন্ড লাগবে।")
        self.speed_detail.configure(text="")

        def worker():
            try:
                import speedtest  # speedtest-cli লাইব্রেরি
                st = speedtest.Speedtest()
                st.get_best_server()
                download = st.download() / 1_000_000  # Mbps
                upload = st.upload() / 1_000_000
                ping = st.results.ping
                server = st.results.server.get("sponsor", "")
                self.result_queue.put(("speed", (download, upload, ping, server)))
            except ImportError:
                self.result_queue.put(
                    ("speed_error", "speedtest লাইব্রেরি নেই। চালাও:\n"
                                    "pip install speedtest-cli"))
            except Exception as e:
                self.result_queue.put(("speed_error", f"স্পিড টেস্ট ব্যর্থ: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def _show_speed(self, data) -> None:
        download, upload, ping, server = data
        self.speed_btn.configure(state=tk.NORMAL)
        self.speed_result.configure(
            text=f"⬇️ ডাউনলোড: {download:.1f} Mbps    "
                 f"⬆️ আপলোড: {upload:.1f} Mbps    "
                 f"🏓 পিং: {ping:.0f} ms")
        self.speed_detail.configure(
            text=f"সার্ভার: {server}\n"
                 f"মনে রেখো: এটা তোমার নিজের কানেকশনের গতি। অন্য ডিভাইসের "
                 f"গতি এখান থেকে মাপা যায় না — সেটা রাউটারের কাজ।")
        self._log(f"স্পিড টেস্ট: ডাউন {download:.1f} Mbps, "
                  f"আপ {upload:.1f} Mbps, পিং {ping:.0f} ms")

    # =======================================================================
    # Speed Limit (QoS) ট্যাব
    # =======================================================================
    def _refresh_qos_devices(self) -> None:
        options = []
        for d in self.devices:
            label = f"{d['name'] or d['vendor']} — {d['ip']} ({d['mac']})"
            options.append(label)
        self.qos_device_combo["values"] = options
        if options and not self.qos_device_combo.get():
            self.qos_device_combo.current(0)

    def _refresh_usage_tree(self) -> None:
        self.usage_tree.delete(*self.usage_tree.get_children())
        for d in self.devices:
            first = d["first_seen"].replace("T", " ")[:19]
            self.usage_tree.insert("", tk.END, values=(
                d["name"] or d["vendor"], d["ip"], first, d["duration"],
                "N/A — রাউটারের Traffic Statistics দেখো"))

    def _generate_qos(self) -> None:
        brand = self.router_combo.get()
        device = self.qos_device_combo.get()
        limit = self.qos_limit_entry.get().strip() or "5"
        steps = QOS_GUIDES.get(brand, [])
        text = (f"রাউটার: {brand}\nডিভাইস: {device or '(স্ক্যান করে ডিভাইস বেছে নাও)'}\n"
                f"সীমা: {limit} Mbps\n\nধাপগুলো:\n" + "\n".join(steps) +
                "\n\nমনে রেখো: এই নির্দেশনা রাউটারে গিয়ে নিজে করতে হবে — "
                "এই অ্যাপ নিজে অন্য ডিভাইসের স্পিড কমাতে পারে না।\n"
                "সীমা বসানোর পর সেই ডিভাইসে স্পিড টেস্ট করে দেখে নাও।")
        self._set_text(self.qos_text, text)
        self._log(f"QoS নির্দেশনা বানানো হয়েছে ({brand}, সীমা {limit} Mbps)।")

    # =======================================================================
    # DNS Log ট্যাব
    # =======================================================================
    def _toggle_dns(self) -> None:
        if self.dns_logger and self.dns_logger.running:
            self.dns_logger.stop()
            self.dns_logger = None
            self.dns_start_btn.configure(text="▶️ DNS লগার চালু করো")
            self.dns_status.configure(text="বন্ধ আছে")
            self._append_dns_text("[*] DNS লগার বন্ধ করা হয়েছে।\n")
            self._log("DNS লগার বন্ধ করা হয়েছে।")
            return
        try:
            port = int(self.dns_port_entry.get())
        except ValueError:
            messagebox.showerror("ভুল পোর্ট", "পোর্ট নম্বর ঠিকভাবে লেখো (যেমন 53)।")
            return
        try:
            logger = DNSLogger(port=port, on_query=self._on_dns_query,
                               log_file=os.path.join(BASE_DIR, "dns_queries.log"))
            logger.start()
        except PermissionError:
            messagebox.showerror(
                "অনুমতি নেই",
                "পোর্ট 53 ব্যবহার করতে sudo/অ্যাডমিন লাগে।\n"
                "হয় sudo দিয়ে অ্যাপ চালাও, নয়তো পোর্ট 5353 ব্যবহার করো।")
            return
        except OSError as e:
            messagebox.showerror("চালু হয়নি", f"DNS লগার চালু হয়নি: {e}")
            return
        self.dns_logger = logger
        self.dns_start_btn.configure(text="⏹️ DNS লগার বন্ধ করো")
        self.dns_status.configure(text=f"চালু আছে (পোর্ট {port})")
        self._append_dns_text(
            f"[*] DNS লগার চালু: পোর্ট {port}\n"
            f"[*] এই কম্পিউটারের IP: {self._local_ip()}\n"
            "[*] ডিভাইসের DNS-এ এই IP বসালে তাদের ডোমেইন লগ এখানে আসবে।\n")
        self._log(f"DNS লগার চালু (পোর্ট {port})।")
        # Traffic ট্যাবে যাওয়ার ইঙ্গিত
        self._log("ট্রাফিক দেখতে Traffic ট্যাবে যাও।")

    @staticmethod
    def _local_ip() -> str:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                return s.getsockname()[0]
        except Exception:
            return "জানা যায়নি"

    def _append_dns_text(self, text: str) -> None:
        self.dns_text.configure(state=tk.NORMAL)
        self.dns_text.insert(tk.END, text)
        self.dns_text.see(tk.END)
        self.dns_text.configure(state=tk.DISABLED)

    # =======================================================================
    # বন্ধ করার সময় পরিষ্কার করা
    # =======================================================================
    def on_close(self) -> None:
        self.monitor_stop.set()
        if self.dns_logger:
            self.dns_logger.stop()
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    app = WiFiGuardApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_close)
    # স্মোক-টেস্ট হুক: WIFI_SCANNER_TEST=1 থাকলে ৩ সেকেন্ড পর নিজে বন্ধ হবে
    if os.environ.get("WIFI_SCANNER_TEST") == "1":
        root.after(3000, root.destroy)
    root.mainloop()


if __name__ == "__main__":
    main()
