#!/usr/bin/env python3
"""
portal.py — ক্যাপটিভ পোর্টাল নোটিস পেজ (Flask)।

এই পেজটি দেখায়:
    "আপনি বৈধভাবে কানেক্টেড নন — বৈধভাবে কানেক্ট করতে যোগাযোগ করুন"
    "You are not authorized — please contact the network admin."

গুরুত্বপূর্ণ সত্য (README-তেও লেখা আছে):
  * এই পোর্টাল শুধু তখনই কাজ করবে, যদি তুমি নিজে হটস্পট বা রাউটারটি
    চালাও (যেমন: OpenWrt রাউটার, অথবা ল্যাপটপ দিয়ে তৈরি হটস্পট)।
    রাউটারের সেটিংসে নতুন ডিভাইসকে এই পেজে রিডাইরেক্ট করতে হয়।
  * অচেনা কারো ফোনে সরাসরি মেসেজ/নোটিফিকেশন পাঠানো যায় না —
    ফোন অচেনা মেসেজ শোনে না। ক্যাপটিভ পোর্টালই সঠিক উপায়।

ব্যবহার:
    pip install -r requirements.txt
    python3 portal.py
    # তারপর ব্রাউজারে খুলো: http://127.0.0.1:5000

ফর্ম: কেউ "যোগাযোগ করুন" ফর্মটি পূরণ করলে নাম ও নম্বর requests.json-এ
জমা হয় (কোনো ডাটাবেস লাগে না)।
"""

import json
import os
from datetime import datetime

from flask import Flask, render_template_string, request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REQUESTS_FILE = os.path.join(BASE_DIR, "requests.json")

app = Flask(__name__)

# ---------------------------------------------------------------------------
# নোটিস পেজ — বাংলা + ইংরেজি, একটাই HTML টেমপ্লেট (ফাইল আলাদা লাগে না)
# ---------------------------------------------------------------------------
PAGE_HTML = """<!DOCTYPE html>
<html lang="bn">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>নেটওয়ার্ক নোটিস | Network Notice</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Noto Sans Bengali', sans-serif; background: #f4f6f8;
         color: #222; display: flex; justify-content: center; padding: 24px 12px; }
  .card { background: #fff; max-width: 520px; width: 100%; border-radius: 16px;
          padding: 32px 24px; box-shadow: 0 4px 24px rgba(0,0,0,.1); text-align: center; }
  .icon { font-size: 56px; }
  h1 { font-size: 24px; color: #c0392b; margin: 12px 0 8px; }
  h2 { font-size: 18px; color: #555; font-weight: 400; margin-bottom: 20px; }
  p { font-size: 15px; line-height: 1.7; color: #444; margin-bottom: 12px; }
  .en { color: #666; font-size: 14px; }
  form { margin-top: 20px; text-align: left; }
  label { display: block; font-size: 14px; margin: 10px 0 4px; }
  input { width: 100%; padding: 10px 12px; border: 1px solid #ccc;
          border-radius: 8px; font-size: 15px; }
  button { width: 100%; margin-top: 16px; padding: 12px; border: none;
           border-radius: 8px; background: #2e86de; color: #fff;
           font-size: 16px; cursor: pointer; }
  button:hover { background: #1e6fc4; }
  .ok { background: #eafaf1; color: #1e8449; padding: 12px; border-radius: 8px;
        margin-top: 16px; font-size: 15px; }
  .footer { margin-top: 24px; font-size: 12px; color: #999; }
</style>
</head>
<body>
<div class="card">
  <div class="icon">🔒</div>
  <h1>আপনি বৈধভাবে কানেক্টেড নন</h1>
  <h2>You are not authorized to use this network</h2>
  <p>এই WiFi নেটওয়ার্কটি একটি ব্যক্তিগত নেটওয়ার্ক। আপনার ডিভাইসটি
     অনুমোদিত তালিকায় নেই। বৈধভাবে কানেক্ট করতে নেটওয়ার্কের
     মালিক / অ্যাডমিনের সাথে যোগাযোগ করুন।</p>
  <p class="en">This is a private WiFi network. Your device is not on the
     authorized list. To connect legally, please contact the network owner
     or administrator.</p>

  {% if saved %}
  <div class="ok">✅ ধন্যবাদ! আপনার অনুরোধটি জমা হয়েছে — অ্যাডমিন শীঘ্রই যোগাযোগ করবেন।</div>
  {% else %}
  <form method="post" action="/request">
    <label for="name">আপনার নাম / Your name</label>
    <input id="name" name="name" required placeholder="যেমন: রহিম উদ্দিন">
    <label for="phone">মোবাইল নম্বর / Phone number</label>
    <input id="phone" name="phone" required placeholder="01XXXXXXXXX">
    <button type="submit">যোগাযোগের অনুরোধ পাঠান / Send Request</button>
  </form>
  {% endif %}

  <div class="footer">WiFi Guard — Private Network Notice Page</div>
</div>
</body>
</html>"""


@app.route("/", methods=["GET"])
def index():
    """নোটিস পেজ দেখাও।"""
    return render_template_string(PAGE_HTML, saved=False)


@app.route("/request", methods=["POST"])
def contact_request():
    """ফর্মের তথ্য requests.json-এ জমা করো (সহজ ডাটাবেস হিসেবে JSON ফাইল)।"""
    entry = {
        "name": request.form.get("name", "").strip(),
        "phone": request.form.get("phone", "").strip(),
        "ip": request.remote_addr,
        "time": datetime.now().isoformat(timespec="seconds"),
    }
    try:
        with open(REQUESTS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        data = []
    data.append(entry)
    with open(REQUESTS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    return render_template_string(PAGE_HTML, saved=True)


@app.route("/admin/requests", methods=["GET"])
def list_requests():
    """জমা হওয়া অনুরোধগুলো দেখো (সহজ JSON ভিউ)।"""
    try:
        with open(REQUESTS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        data = []
    return {"total": len(data), "requests": data}


if __name__ == "__main__":
    print("[*] ক্যাপটিভ পোর্টাল চালু হচ্ছে: http://127.0.0.1:5000")
    print("[*] থামাতে Ctrl+C চাপো")
    app.run(host="0.0.0.0", port=5000, debug=False)
