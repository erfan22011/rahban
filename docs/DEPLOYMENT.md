# راهنمای استقرار و Backup/Restore

## ۱. متغیرهای محیطی Core
```bash
export SENTINEL_DEV_MODE=false
export SENTINEL_SIMULATION=false
export SENTINEL_ENABLE_MTLS=true
export SENTINEL_LISTEN_ADDR="127.0.0.1:8090"
export SENTINEL_AGENT_LISTEN_ADDR="0.0.0.0:8443"
export SENTINEL_MASTER_KEY="<32-byte-random-secret>"
export SENTINEL_ADMIN_TOKEN="<strong-admin-token>"
export SENTINEL_DATA_DIR="/var/lib/sentinel"
```

## ۲. ساخت باینری‌ها برای لینوکس (Static, Zero-CGO)
```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o sentinel-core ./cmd/sentinel-core
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o sentinel-agent ./cmd/sentinel-agent
```

## ۳. عضویت امن Agent با mTLS 1.3
1. از طریق `POST /api/v1/enrollment/tokens` یک توکن یک‌بارمصرف ۱۵ دقیقه‌ای دریافت کنید.
2. روی سرور مقصد باینری `sentinel-agent` را با `SENTINEL_CORE_URL` و `SENTINEL_ENROLLMENT_TOKEN` اجرا کنید.
3. کلید خصوصی ECDSA P-256 روی همان سرور ساخته می‌شود و هرگز به بیرون منتقل نمی‌شود.

## ۴. پشتیبان‌گیری و بازگردانی (Backup & Restore)
- تمام فایل‌های پشتیبان با **AES-256-GCM** رمزنگاری و با **SHA-256** اعتبارسنجی می‌شوند.
- قبل از هر تغییر شبکه، Failover یا تعویض رکورد کلودفلر، یک Snapshot پیش از تغییر ثبت می‌شود.
- برای حفظ امنیت، کلید `SENTINEL_MASTER_KEY` را جدا از فایل‌های پشتیبان نگهداری کنید.
