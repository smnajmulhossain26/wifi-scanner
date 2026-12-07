#!/bin/bash
# WiFi Guard চালু করার স্ক্রিপ্ট (Linux / Mac)
# ডাবল-ক্লিক করলেই চলবে — প্রথমবার প্রয়োজনীয় লাইব্রেরি ইনস্টল হবে।

set -e
cd "$(dirname "$0")"

echo "[*] WiFi Guard চালু হচ্ছে..."

if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] Python3 পাওয়া যায়নি! Python 3.9+ ইনস্টল করো।"
    exit 1
fi

echo "[*] প্রয়োজনীয় লাইব্রেরি ইনস্টল করা হচ্ছে (প্রথমবার একটু সময় লাগবে)..."
python3 -m pip install --quiet --upgrade pip 2>/dev/null || true
python3 -m pip install --quiet -r requirements.txt

echo "[*] অ্যাপ খুলছে..."
exec python3 app.py
