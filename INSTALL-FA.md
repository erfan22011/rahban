# راهنمای نصب و راه‌اندازی کامل راهبان (Rahban) — اوبونتو 22.04 / 24.04 / 26.04

> **معماری تک‌پنل مرکزی:** هستهٔ **راهبان (`sentinel-core`)** را فقط روی **یک سرور مرکزی** نصب کنید. سایر سرورهای ایران و خارج از طریق گواهی امن **mTLS 1.3** به همین پنل متصل می‌شوند.

---

## ۱. پیش‌نیازها

* سیستم‌عامل: **Ubuntu 22.04 / 24.04 / 26.04** (معماری `amd64`) با `systemd`
* دسترسی `root` یا `sudo`
* پورت‌های پیشنهادی باز در فایروال:
  * **`8090/tcp`**: پنل وب امن (HTTPS / TLS 1.3)
  * **`8443/tcp`**: ارتباط رمزنگاری‌شدهٔ Agentها (mTLS 1.3)
* مصرف منابع بسیار کم: محدودیت پیش‌فرض سرویس **`MemoryMax=192M`**، **`GOMEMLIMIT=128MiB`** و **`CPUQuota=40%`**.

---

## ۲. روش اول: نصب از بستهٔ آماده (`rahban-ubuntu-amd64`)

1. پوشهٔ `release/rahban-ubuntu-amd64` را روی سرور آپلود کنید (مثلاً در `/root/rahban-ubuntu-amd64`).
2. درستی فایل‌ها را با SHA-256 بررسی کنید:

```bash
cd /root/rahban-ubuntu-amd64
sha256sum -c SHA256SUMS
```

3. اسکریپت نصب را اجرا کنید:

```bash
sudo bash scripts/install-ubuntu.sh
```

> اگر می‌خواهید تنظیمات امن **BBR + fq** نیز هنگام نصب اعمال شود:
> ```bash
> sudo bash scripts/install-ubuntu.sh --apply-bbr
> ```

---

## ۳. روش دوم: دریافت از گیت‌هاب و کامپایل از سورس

```bash
git clone https://github.com/erfan22011/rahban.git
cd rahban

# نصب Go در صورت نبودن:
# sudo apt update && sudo apt install -y golang-go

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-core ./cmd/sentinel-core
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-agent ./cmd/sentinel-agent

sudo bash scripts/install-ubuntu.sh
```

---

## ۴. دریافت توکن ورود و باز کردن پنل

```bash
sudo grep SENTINEL_ADMIN_TOKEN /etc/sentinel/core.env
```

سپس در مرورگر (یا نصب به‌عنوان **PWA** روی موبایل و دسکتاپ) وارد شوید:

```text
https://<IP-سرور-مرکزی>:8090
```

* اگر هنوز دامنه و SSL رسمی ندارید، مرورگر دربارهٔ گواهی self-signed هشدار می‌دهد؛ پس از ورود از بخش **تنظیمات ← امنیت و SSL** می‌توانید دامنه خود را وارد و SSL رسمی (Let's Encrypt) فعال کنید.
* حتماً بعد از اولین ورود، رمز/توکن ورود را از بخش **تنظیمات ← امنیت و SSL** تغییر دهید.

---

## ۵. دستورات مدیریت سرویس

```bash
# وضعیت سرویس
systemctl status sentinel-core

# مشاهدهٔ لاگ‌های زنده
journalctl -u sentinel-core -f

# ری‌استارت سرویس
sudo systemctl restart sentinel-core

# توقف و حذف کامل سرویس (دیتابیس و بکاپ‌ها برای امنیت باقی می‌مانند)
sudo systemctl disable --now sentinel-core
sudo rm -f /etc/systemd/system/sentinel-core.service
sudo systemctl daemon-reload
```

---

## ۶. امکانات کلیدی فعال در این نسخه

1. **شناسایی خودکار فقط‌خواندنی (Read-Only):** در اولین اجرا، تانل‌ها و سرویس‌های قبلی سرور را شناسایی و بدون دست‌زدن به پیکربندی‌ها نمایش می‌دهد.
2. **همگام‌سازی خودترمیمی با کلودفلر (Cloudflare DNS):** اولویت سرور جایگزین (`fallback_order`)، حفظ پورت‌ها و بازگشت خودکار (`Auto-Failback`) پس از سلامت سرور اصلی.
3. **ساخت همزمان چند تانل:** امکان ساخت همزمان تانل اصلی و جایگزین با **پورت تانل یکتا** و **پورت کانفیگ مشترک**.
4. **انتخابگر دو‌مرحله‌ای و استقرار واقعی Backhaul:** پشتیبانی از تمام ترنسپورت‌های `backhaul-ir_spoof` (`tcp`, `tcpmux`, `xtcpmux`, `ws`, `wss`, `wsmux`, `wssmux`, `xwsmux`, `anytls`, `tun`)، تولید خودکار توکن PSK امن، ساخت TOML واقعی، اعتبارسنجی با `backhaul -check` و راه‌اندازی سرویس systemd.
5. **تفکیک ارسال بین چند تانل (پیش‌فرض: خاموش):** با Affinity پایدار (FNV-1a) و حذف خودکار تانل قطع‌شده.
6. **چرخش هوشمند ایران/خارج (پیش‌فرض: خاموش):** انتخاب بهترین سرور سالم در کل شبکه هنگام Failover.
7. **ممیزی ترافیک و تشخیص ضریب دیتاسنتر:** مقایسهٔ ترافیک واقعی پنل، ترافیک خام تانل و صورت‌حساب دیتاسنتر (هشدار ضریب بالای `1.15x`).
8. **بهینه‌سازی امن BBR و پکت‌ها:** سه پروفایل قابل بازگردانی (`balanced`، `low_latency_gaming`، `high_throughput`).
9. **آلارم و ارسال بکاپ ۱۲ ساعته تلگرام (پیش‌فرض: خاموش):** اعلان قطعی، ترمیم، چنج و بکاپ رمزنگاری‌شدهٔ دوره‌ای.
10. **تقویم شمسی و منطقه زمانی تهران (پیش‌فرض)** با قابلیت تغییر به UTC و میلادی، دو‌زبانه (فارسی/انگلیسی)، حالت تاریک/روشن، کاملاً ریسپانسیو و قابل نصب به‌صورت **PWA**.
