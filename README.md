<div align="center">

# Rahban (راهبان)

**Lightweight Self-Healing Multi-Tunnel & Cloudflare DNS Failover Platform**  
**پلتفرم سبک و هوشمند مدیریت تانل‌های چندگانه، خودترمیمی و فِیل‌اوور کلودفلر**

[English](#english) • [فارسی](#فارسی) • [Quick Install](#quick-install-ubuntu-2204--2404--2604) • [Persian Guide (INSTALL-FA.md)](./INSTALL-FA.md)

![Rahban Dashboard Preview](./docs/screenshots/overview.svg)

</div>

> **Privacy Notice:** Preview above uses sanitized documentation IPs (`198.51.100.10`, `203.0.113.20`). This repository contains **zero** real server IPs, passwords, tokens, databases, or obfuscated third-party binaries.

---

<a id="english"></a>
## English

**Rahban** is a zero-CGO Go control plane installed on **one central server**. Managed nodes connect over **mTLS 1.3** with minimal RAM/CPU overhead (`MemoryMax=192M`, `CPUQuota=40%`).

### Core Highlights
- **Auto-Discovery (Read-Only):** Detects existing tunnel interfaces & systemd services on first run without modifying configs.
- **2-Level Tunnel Catalog & Real Backhaul Engine:** Clean cascading selector (**Tunnel Family → Transport**) with built-in **`backhaul-ir_spoof`** TOML config generator, validator (`backhaul -check`), and systemd deployer covering `tcp`, `tcpmux`, `xtcpmux`, `ws`, `wss`, `wsmux`, `wssmux`, `xwsmux`, `anytls`, and `tun`, alongside WireGuard / Gaming WG, Xray-Rev, IPX (`icmp`, `bip`), Rathole, Gost, Hysteria, TUIC, Stealth TLS, ShadowTLS, GRE/IPIP/VXLAN, OpenVPN, and SSH.
- **Self-Healing + Cloudflare DNS:** Multi-check health verification, `fallback_order`, port-preserving failover, and automatic failback.
- **Concurrent Multi-Tunnels & Split (Default OFF):** Run multiple standby tunnels with unique `tunnel_port` and shared config `ports`; optional FNV-1a flow-affinity traffic splitting.
- **BBR & Traffic Audit:** Safe reversible Linux `sysctl` presets (`balanced`, `low_latency_gaming`, `high_throughput`) + billing multiplier anomaly detection (`> 1.15x`).
- **Telegram Alerts & 12h Backup Report (Default OFF):** Outage, recovery, switch alerts, and periodic AES-256-GCM snapshot reports.
- **Modern Responsive PWA:** Dark/Light theme, **FA/EN**, **Asia/Tehran (default) / UTC**, **Jalali (default) / Gregorian**.

### Quick Install (Ubuntu 22.04 / 24.04 / 26.04)

```bash
git clone https://github.com/erfan22011/rahban.git && cd rahban && \
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-core ./cmd/sentinel-core && \
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-agent ./cmd/sentinel-agent && \
sudo bash scripts/install-ubuntu.sh
```

Optional safe BBR + `fq` tuning during install:
```bash
sudo bash scripts/install-ubuntu.sh --apply-bbr
```

Get your generated admin token & open `https://<SERVER-IP>:8090`:
```bash
sudo grep SENTINEL_ADMIN_TOKEN /etc/sentinel/core.env
```

---

<a id="فارسی"></a>
## فارسی

**راهبان (Rahban)** یک سیستم کنترل و خودترمیمی سبک (نوشته‌شده با Go و بدون وابستگی CGO) است که فقط روی **یک سرور مرکزی** نصب می‌شود و سایر سرورها با گواهی امن **mTLS 1.3** به آن متصل می‌شوند.

### امکانات کلیدی
- **شناسایی خودکار فقط‌خواندنی:** هنگام اولین اجرا، تانل‌ها و سرویس‌های قبلی سرور را بدون تغییر پیکربندی‌ها کشف و نمایش می‌دهد.
- **انتخابگر دو‌مرحله‌ای و موتور واقعی Backhaul:** تولید و اعتبارسنجی کانفیگ واقعی `backhaul-ir_spoof` (`tcp`, `tcpmux`, `xtcpmux`, `ws`, `wss`, `wsmux`, `wssmux`, `xwsmux`, `anytls`, `tun`) به همراه `WireGuard`، `IPX`، `Xray-Rev`، `GRE/VXLAN`، `Rathole`، `Gost`، `Hysteria` و...
- **خودترمیمی متصل به کلودفلر:** بررسی چندگانهٔ سلامت، اولویت سرور جایگزین، حفظ پورت‌ها و بازگشت خودکار (`Auto-Failback`).
- **تانل‌های همزمان و تفکیک ارسال (پیش‌فرض: خاموش):** ساخت چند تانل با `tunnel_port` یکتا و پورت کانفیگ مشترک + تفکیک ترافیک با ثبات نشست.
- **بهینه‌سازی امن BBR و ممیزی ترافیک:** پروفایل‌های قابل بازگردانی `sysctl` + محاسبهٔ سربار تانل و هشدار ضریب دیتاسنتر (`> 1.15x`).
- **آلارم و بکاپ ۱۲ ساعته تلگرام (پیش‌فرض: خاموش):** گزارش قطعی، ترمیم، چنج و اسنپ‌شات رمزنگاری‌شدهٔ AES-256-GCM.
- **پنل وب ریسپانسیو و PWA:** حالت روز/شب، فارسی/انگلیسی، منطقه زمانی **تهران (پیش‌فرض) / UTC** و تقویم **شمسی (پیش‌فرض) / میلادی**.

### نصب خودکار روی اوبونتو 22 / 24 / 26

```bash
git clone https://github.com/erfan22011/rahban.git && cd rahban && \
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-core ./cmd/sentinel-core && \
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-agent ./cmd/sentinel-agent && \
sudo bash scripts/install-ubuntu.sh
```

اعمال اختیاری **BBR + fq** در هنگام نصب:
```bash
sudo bash scripts/install-ubuntu.sh --apply-bbr
```

مشاهدهٔ توکن ورود و دسترسی به پنل (`https://<IP-سرور>:8090`):
```bash
sudo grep SENTINEL_ADMIN_TOKEN /etc/sentinel/core.env
```

برای راهنمای کامل فارسی به فایل **[INSTALL-FA.md](./INSTALL-FA.md)** مراجعه کنید.

---

## License
MIT License — Zero obfuscated third-party binaries included.
