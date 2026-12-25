# راهنمای X / Twitter در DNSUI

## ۱. وضعیت فعلی (مرجع رسمی)

| مشخصه | مقدار |
|---|---|
| **آخرین بازبینی** | 2026-12-24 13:06 UTC (`DNSUI v0.2.0-l7.1`) |
| **وضعیت** | **دائمی و فعال** برای مشتریان مجاز (کارکرد اصلی و Live توسط کاربر تأیید شده است) |
| **گروه در پنل** | گروه `8` (`X Twitter via Iran`) — `Enabled` |
| **مسیر / Layer** | `L7`، `Forward to: Direct (this server)` (خروجی آلمان `node_id=1`)، `L7 ingress IPv4 = 87.107.128.233` |
| **تعداد قواعد** | **۱۶ دامنه دقیق** (شامل ۳ دامنه Live)؛ ثبت‌شده در `/etc/haproxy/dnsui-l7-domains.regex` (تراز پس از افزودن: `180 -> 196`) |
| **تایمر آزمایشی** | لغو و حذف شده (`dnsui-x-pilot-expire.timer` و بلوک‌های ACL موقت پاک شده‌اند) |
| **Snapshot مرجع** | [X-PANEL-SNAPSHOT.json](../snapshots/X-PANEL-SNAPSHOT.json) |

---

## ۲. دامنه‌های دقیق گروه `8` (۱۶ دامنه)

- **اصلی و API / رسانه (۱۳ دامنه):** `x.com`, `www.x.com`, `twitter.com`, `api.x.com`, `api.twitter.com`, `abs.twimg.com`, `pbs.twimg.com`, `video.twimg.com`, `t.co`, `upload.twitter.com`, `ton.twitter.com`, `cdn.syndication.twimg.com`, `ton.twimg.com`
- **پخش زنده Live (۳ دامنه):** `chat-ws.x.com`, `probe.twitter.com`, `prod-fastly-a.video.pscp.tv`

مسیر ترافیک: `Smart DNS -> ورودی ایران 87.107.128.233 -> HAProxy (SNI/Host + PROXY v2) -> Kariz -> DNSUI آلمان -> مقصد اصلی`.

---

## ۳. شواهد و مرز تأیید

- پس از نهایی‌سازی دائمی: ۷/۷ مقصد نمونه (اصلی و Live) پاسخ DNS درست (`87.107.128.233`) و TLS معتبر داشتند؛ ۷ اتصال بسته‌شده با `49,116` بایت دریافتی در لاگ ثبت شد.
- عملکرد واقعی تایم‌لاین، رسانه و پخش Live توسط کاربر تأیید شده است.
- `Whitelist` فعال است و دسترسی عمومی ایجاد نشده است.

---

## ۴. روش بازگشت امن (Rollback)

1. در پنل DNSUI، فقط گروه `8` (`X Twitter via Iran`) را غیرفعال کنید یا فیلد `L7 ingress IPv4` آن را خالی بگذارید.
2. در سرور ایران، پس از بررسی `diff`، **فقط ۱۶ خط regex دقیق X** را از `/etc/haproxy/dnsui-l7-domains.regex` حذف کنید (قوانین YouTube، Telegram و Instagram دست‌نخورده بمانند).
3. اعتبارسنجی با `haproxy -c -f /etc/haproxy/haproxy.cfg` و سپس فقط `systemctl reload haproxy`.
4. پشتیبان‌های پیش از دائمی‌سازی در `/etc/haproxy`: `haproxy.cfg.before-x-permanent-20261224130634` و `dnsui-l7-domains.regex.before-x-permanent-20261224130634` (در صورت وجود تغییرات بعدی، کل فایل قدیمی را بدون بررسی بازنویسی نکنید).

---

## ۵. تاریخچه آزمایش‌ها (2026-12-24)

1. **پایلوت مستقیم آلمان (`144.31.139.228`، بدون ingress):** پیش و پس از فعال‌سازی روی ۱۱ دامنه (و سپس ۱۳ دامنه)، پاسخ DNS درست بود اما TLS از ویندوز `0/11` موفق (`SEC_E_INVALID_TOKEN` / قطع قبل از TLS)، در حالی که از آلمان `11/11` سالم بود.
2. **پایلوت موقت ورودی ایران (`87.107.128.233`):** با دو بلوک ACL موقت محدود به `<TEST_CLIENT_IP>` (بدون تغییر قوانین یوتیوب)، `13/13` تست DNS و HTTPS موفق (`130–520ms`). پس از گزارش عدم پخش Live، ۳ دامنه Live اضافه شد و کاربر در `12:48 UTC` کارکرد X و Live را تأیید کرد.
3. **تثبیت دائمی (`13:06 UTC`):** تغییر نام به `X Twitter via Iran`، انتقال ۱۶ الگوی دقیق به `dnsui-l7-domains.regex` (`180 -> 196`)، حذف بلوک‌های موقت و لغو تایمر بازگشت.
