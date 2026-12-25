# راهنمای Instagram در DNSUI

## ۱. وضعیت فعلی (مرجع رسمی)

| مشخصه | مقدار |
|---|---|
| **آخرین بازبینی** | 2026-12-24 17:13 UTC (`DNSUI v0.2.0-l7.1`) |
| **وضعیت** | **دائمی و فعال برای مشتریان مجاز** — اپ و Explore تأیید شده؛ **پست‌های چنداسلایدی (Carousel) در انتظار بازآزمایی روی گوشی** |
| **گروه در پنل** | گروه `10` (`Instagram via Iran`) — `Enabled` |
| **مسیر / Layer** | `L7`، `Forward to: Direct (this server)` (`node_id=1`)، `L7 ingress IPv4 = 87.107.128.233` |
| **تعداد قواعد** | **۲۱ دامنه دقیق + ۱ regex محدود CDN** (`22` قانون در `/etc/haproxy/dnsui-l7-domains.regex`؛ تراز کل: `229 -> 251`) |
| **سایر خدمات Meta** | بدون تغییر (هیچ Wildcard عمومی روی دامنه‌های مشترک Meta اضافه نشده است) |
| **Snapshot مرجع** | [INSTAGRAM-PANEL-SNAPSHOT.json](../snapshots/INSTAGRAM-PANEL-SNAPSHOT.json) |

---

## ۲. قواعد فعال گروه `10` (`21` دامنه دقیق + `1` الگو)

- **دامنه‌های دقیق (۲۱ مورد):** مطابق [INSTAGRAM-PANEL-SNAPSHOT.json](../snapshots/INSTAGRAM-PANEL-SNAPSHOT.json) (شامل `instagram.com`, `www.instagram.com`, `i.instagram.com`, `graph.instagram.com`, `api.instagram.com`, `accountscenter.instagram.com`, `static.cdninstagram.com`, `scontent.cdninstagram.com`, `gateway.instagram.com`, `b.i.instagram.com`, `test-gateway.instagram.com`, `graph-fallback.instagram.com`, `i-fallback.instagram.com` و ۸ دامنه `scontent-*`).
- **الگوی اختصاصی محدود CDN:**
  ```text
  regexp:^scontent-[a-z]{3}[0-9]+-[0-9]+\.cdninstagram\.com$
  ```
- **نکته QUIC/UDP:** پورت `UDP/443` روی ingress فعلی سرویس ندارد و در نمونه‌برداری `12/12` پاسخ `ICMP port unreachable` داد؛ بنابراین افزودن قانون reject تکراری یا تغییر تانل لازم نیست.

---

## ۳. شواهد و مرز تأیید

- **پس از دائمی‌سازی (`17:13 UTC`):** `5/5` تست TLS مقصد روی آلمان موفق (`18–29ms`)، `12` پاسخ DNS با `87.107.128.233`، `19` اتصال بسته‌شده عادی و حدود `4 MB` دانلود روی اشتراک مجاز ثبت شد.
- **وضعیت کاربری:** اتصال اپ و پخش کارت‌های ویدیویی Explore در آزمایش روی گوشی تأیید شدند؛ کندی/بازنشدن برخی پست‌های چندعکسی (Carousel) نیازمند بازآزمایی روی گوشی (و بررسی اثر مرحله ۳ `L7 Failover`) است.
- `Whitelist` فعال است و تایمر آزمایشی غیرفعال شده است.

---

## ۴. روش بازگشت امن (Rollback)

1. در پنل DNSUI، فقط گروه `10` (`Instagram via Iran`) را غیرفعال و فیلد `L7 ingress IPv4` آن را خالی کنید.
2. در سرور ایران، پس از بررسی `diff`، **فقط ۲۲ خط اینستاگرام** را از `/etc/haproxy/dnsui-l7-domains.regex` حذف کنید (۲۲۹ قانون قبلی دست‌نخورده بمانند).
3. اعتبارسنجی با `haproxy -c -f /etc/haproxy/haproxy.cfg` و سپس فقط `systemctl reload haproxy`.
4. پشتیبان‌های پیش از دائمی‌سازی در `/etc/haproxy`: `dnsui-l7-domains.regex.before-instagram-permanent-20261224171308` و `haproxy.cfg.before-instagram-permanent-20261224171308` (بدون بررسی تغییرات بعدی، کل فایل پشتیبان را بازنویسی نکنید).

---

## ۵. تاریخچه آزمایش‌ها (2026-12-24)

1. **پایلوت مستقیم آلمان (`144.31.139.228`):** ۱۰ دامنه اصلی روی آلمان سالم (`10/10`) ولی از ویندوز `0/10` موفق (`SEC_E_INVALID_TOKEN`)؛ گروه غیرفعال شد (`edge-mqtt.instagram.com` و `mqtt-mini.instagram.com` پاسخ DNS نداشتند و اضافه نشدند).
2. **پایلوت ایران (`14:39 -> 15:38 UTC`):** فعال‌سازی با `87.107.128.233` و ACL موقت؛ تکمیل ۱۱ دامنه fallback/CDN (`21` دامنه، TLS `0.11–0.42s`)؛ افزودن regex محدود `scontent-*` برای رفع کندی ویدیوهای Explore (اروپا `144–178ms`، آمریکا `333–366ms`)؛ ثبت بیش از `26 MB` انتقال با `0.23%` بازفرست و تایید اپ/Explore توسط کاربر. در `15:38 UTC` تایمر ایران بلوک‌های موقت را با موفقیت پاک کرد.
3. **تثبیت دائمی (`17:13 UTC`):** با تایید صریح کاربر، گروه ۱۰ با نام `Instagram via Iran` دائمی شد و ۲۲ قانون به `dnsui-l7-domains.regex` (`229 -> 251`) اضافه گردید.
- منابع رسمی: https://developers.facebook.com/docs/instagram/platform/instagram-api/changelog/ · https://engineering.fb.com/2022/07/26/web/launching-instagram-messaging-on-desktop/
