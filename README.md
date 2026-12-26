# Rahban (راهبان)

پلتفرم سبک، امن و هوشمند مدیریت زیرساخت، پایش تطبیقی، خودترمیمی چندتانلی و تعویض خودکار رکوردهای Cloudflare DNS — نوشته‌شده به زبان **Go** (Zero-CGO).

## ویژگی‌های کلیدی

- **پنل وب مدرن و رمزنگاری‌شده (TLS 1.3 + CSP + XSS-Safe):** رابط کاربری فارسی (RTL) با تم تیره، ورود با توکن مدیریتی (`Bearer Token`)، اتصال زنده WebSocket (`wss://`) و نمودار لحظه‌ای Latency (SVG Sparkline).
- **کشف و خودترمیمی چندتانلی:** پشتیبانی از `WireGuard`، `WireGuard Gaming` (کم‌تأخیر)، `Local-IP / Mesh`، `IPX`، `Stealth TLS`، `GRE`، `IPIP`، `VXLAN`، `OpenVPN`، `SSH`، `Backhaul`، `Rathole` و `Gost`.
- **انتخاب بهترین تانل و تعویض دستی:** رتبه‌بندی خودکار تانل‌ها بر اساس امتیاز عملکرد (`Latency`, `Jitter`, `Packet Loss`, `Stability`) + نمایش ترافیک زنده (`Mbps`) + تعویض دستی با بکاپ‌گیری پیش از تغییر.
- **اتصال به Cloudflare DNS (API v4):** تعویض خودکار و دستی رکوردهای ساب‌دامنه (`A`/`AAAA`/`CNAME`) هنگام Failover با **Rollback فوری**، رمزنگاری توکن با AES-256-GCM و حالت `Dry-Run` شفاف.
- **Failover هوشمند و Self-Healing:** عدم اعتماد صرف به ICMP، تأیید چندشاخصی، Hysteresis، Cooldown، Circuit Breaker و بازگشت اولیه سرور ترمیم‌شده به `standby`.
- **بکاپ‌گیری تراکنشی و بازیابی واقعی:** رمزنگاری **AES-256-GCM**، اعتبارسنجی **SHA-256**، بکاپ ایمنی پیش از Restore (`pre_restore`) و Retention Pruning.
- **نصب و راه‌اندازی خودکار سرور ایران / خارج:** ویزارد گرافیکی در پنل و اسکریپت تعاملی `scripts/setup-wizard.sh` با رمزنگاری فوری اطلاعات حساس و صدور توکن mTLS یک‌بارمصرف.
- **پایش اختیاری 3X-UI / Xray ثنایی (پیش‌فرض: خاموش):** شناسایی خودکار نصب پنل و پایش آمار آپلود/دانلود اینباندها با فعال‌سازی اختیاری کاربر.
- **Load Balancing چندسروری (پیش‌فرض: خاموش):** پشتیبانی از استراتژی‌های `weighted`، `capacity`، `connection` و `health` با Session Affinity.
- **اعلان‌های Telegram / Webhook و بازیابی Provider / OOB:** هر دو اختیاری (پیش‌فرض: خاموش) و محافظت‌شده در برابر SSRF (`SafeDialContext`).
- **SSL / TLS دامنه پنل (Hot-Reload):** امکان تنظیم دامنه و فعال‌سازی بدون ریستارت (گواهی `self_signed` فوری یا `letsencrypt` از طریق `certbot`).
- **امنیت mTLS 1.3 بین Agent و Core:** CA داخلی، امضای CSR روی خود سرور، ابطال گواهی (CRL ماندگار)، RBAC، Rate Limiter، Replay Protection و Panic Recovery.

---

## نصب سریع روی Ubuntu 22.04 / 24.04 / 26.04

### روش ۱: نصب از فایل Release فشرده
```bash
mkdir -p /tmp/rahban-install
tar -xzf sentinel-linux-amd64.tar.gz -C /tmp/rahban-install
sudo bash /tmp/rahban-install/scripts/setup-wizard.sh
```

### روش ۲: ساخت از سورس (Go 1.23+)
```bash
git clone https://github.com/erfan22011/rahban.git
cd rahban
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-core ./cmd/sentinel-core
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-agent ./cmd/sentinel-agent
sudo bash scripts/setup-wizard.sh
```

### مشاهده وضعیت و توکن ورود
```bash
systemctl status sentinel-core
journalctl -u sentinel-core -f
sudo grep SENTINEL_ADMIN_TOKEN /etc/sentinel/core.env
```
سپس در مرورگر آدرس `https://<SERVER-IP>:8090` را باز کنید و توکن مدیریتی را وارد نمایید.

---

## اجرای لوکال در ویندوز (CMD)
```cmd
cd /d f:\antigravity\paneltunnell
go build -trimpath -ldflags="-s -w" -o bin\sentinel-core.exe .\cmd\sentinel-core
.\bin\sentinel-core.exe
```
آدرس پنل: `https://127.0.0.1:8090` (توکن ورود در `data\.admin.token`).

---

## اجرای تست‌ها
```bash
go vet ./...
go test -v ./...
```

## ساختار پروژه
```text
cmd/sentinel-core/    # سرور مرکزی و API/داشبورد
cmd/sentinel-agent/   # ایجنت سبک سرورها
internal/api/         # REST API + میان‌افزار امنیتی و Panic Recovery
internal/backup/      # بکاپ رمزنگاری‌شده AES-256-GCM و Restore تراکنشی
internal/bootstrap/   # کشف SSH و نصب خودکار سرور ایران/خارج
internal/cloudflare/  # اتصال به Cloudflare API v4
internal/core/        # هسته هماهنگ‌کننده و ماشین حالت
internal/failover/    # موتور Failover با Hysteresis و Cooldown
internal/healing/     # دسته‌بندی ۷گانه خطا و Circuit Breaker
internal/integrations/# پایش اختیاری 3X-UI / Xray ثنایی
internal/lb/          # Load Balancing اختیاری (پیش‌فرض خاموش)
internal/notify/      # اعلان‌های Telegram و Webhook
internal/provider/    # بازیابی سطح Provider / OOB (پیش‌فرض خاموش)
internal/security/    # PKI, mTLS 1.3, RBAC, SSRF Guard, AES-256-GCM
internal/tlsauto/     # صدور و Hot-Reload گواهی SSL دامنه
internal/tunnel/      # کشف چندتانلی و گراف توپولوژی
internal/ws/          # WebSocket لحظه‌ای (RFC 6455)
migrations/           # اسکیماهای SQLite و PostgreSQL
scripts/              # اسکریپت‌های نصب Ubuntu 22/24/26 و systemd
web/static/           # پنل وب فارسی تیره و واکنش‌گرا
```

## مجوز و نکات امنیتی
- در محیط عملیاتی حتماً `SENTINEL_DEV_MODE=false`، `SENTINEL_ENABLE_TLS=true` و `SENTINEL_ENABLE_MTLS=true` باشد.
- کلید `SENTINEL_MASTER_KEY` را جدا از فایل‌های پشتیبان نگهداری کنید.
- این پروژه برای مدیریت زیرساخت، پایش، خودترمیمی و اتوماسیون مجاز سرورها طراحی شده است.
