@echo off
REM WiFi Guard চালু করার স্ক্রিপ্ট (Windows)
REM ডাবল-ক্লিক করলেই চলবে — প্রথমবার প্রয়োজনীয় লাইব্রেরি ইনস্টল হবে।

cd /d "%~dp0"
echo [*] WiFi Guard চালু হচ্ছে...
python --version >nul 2>&1
if errorlevel 1 (
    echo [!] Python পাওয়া যায়নি! https://www.python.org থেকে Python ইনস্টল করো
    echo     (ইনস্টলের সময় "Add Python to PATH" টিক দিতে ভুলো না)
    pause
    exit /b 1
)

echo [*] প্রয়োজনীয় লাইব্রেরি ইনস্টল করা হচ্ছে (প্রথমবার একটু সময় লাগবে)...
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt
if errorlevel 1 (
    echo [!] লাইব্রেরি ইনস্টলে সমস্যা হয়েছে — ইন্টারনেট চেক করে আবার চালাও।
    pause
    exit /b 1
)

echo [*] অ্যাপ খুলছে...
python app.py
pause
