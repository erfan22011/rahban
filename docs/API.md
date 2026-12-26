# مستندات REST API و WebSocket پلتفرم Sentinel

تمام اندپوینت‌ها در حالت عملیاتی نیازمند هدر زیر هستند:
```http
Authorization: Bearer <SENTINEL_ADMIN_TOKEN>
```

## سلامت و نمای کلی
- `GET /api/v1/health` — بررسی وضعیت سرویس و فعال بودن mTLS / Simulation Mode
- `GET /api/v1/summary` — خلاصه سرورها، تانل‌ها، ترافیک، وضعیت Load Balancing
- `GET /ws` — استریم لحظه‌ای رویدادها و توپولوژی (WebSocket RFC 6455)

## سرورها و Failover
- `GET /api/v1/servers` — فهرست سرورها
- `POST /api/v1/servers` — ثبت سرور جدید (فقط IP، پورت SSH، نقش و منطقه)
- `POST /api/v1/servers/{id}/simulate-failure` — شبیه‌سازی خرابی چندشاخصی و تست Failover
- `POST /api/v1/servers/{id}/recover` — بازیابی سرور و قرارگیری اولیه در حالت `standby`

## تانل‌ها و توپولوژی
- `GET /api/v1/tunnels` — لیست تانل‌های کشف‌شده با امتیاز مسیر
- `POST /api/v1/tunnels` — ثبت تانل (وضعیت اولیه: `unknown` تا راستی‌آزمایی واقعی)
- `POST /api/v1/tunnels/{id}/heal` — خودترمیمی تانل پس از بکاپ‌گیری
- `GET /api/v1/topology` — گراف پویای توپولوژی شبکه

## Cloudflare DNS
- `GET /api/v1/cloudflare/accounts` — لیست حساب‌ها (توکن‌ها فقط به‌صورت ماسک‌شده نمایش داده می‌شوند)
- `POST /api/v1/cloudflare/accounts` — افزودن حساب با API Token رمزنگاری‌شده (AES-256-GCM)
- `GET /api/v1/cloudflare/records` — لیست رکوردهای ساب‌دامنه
- `POST /api/v1/cloudflare/records` — اتصال رکورد ساب‌دامنه به سرور اصلی و ترتیب پشتیبان
- `POST /api/v1/cloudflare/records/{id}/switch` — تعویض IP رکورد با بکاپ قبلی
- `POST /api/v1/cloudflare/records/{id}/rollback` — بازگشت فوری به مقدار قبلی رکورد

## پشتیبان‌گیری، توزیع بار و امنیت
- `GET /api/v1/backups`, `POST /api/v1/backups`, `POST /api/v1/backups/{id}/verify`, `POST /api/v1/backups/{id}/restore`
- `GET /api/v1/lb`, `PUT /api/v1/lb` (**پیش‌فرض: خاموش**)
- `POST /api/v1/enrollment/tokens` — صدور توکن یک‌بارمصرف برای عضویت Agent
- `POST /api/v1/enrollment/register` — امضای CSR و صدور گواهی mTLS
- `GET /api/v1/certificates`, `POST /api/v1/certificates/{serial}/revoke`
- `GET /api/v1/events`, `GET /api/v1/audit`, `GET /api/v1/settings`, `PUT /api/v1/settings`
