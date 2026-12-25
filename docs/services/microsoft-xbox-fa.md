# راهنمای Microsoft Store و Xbox در DNSUI

## ۱. وضعیت فعلی (مرجع رسمی)

| مشخصه | مقدار |
|---|---|
| **آخرین بازبینی** | 2026-12-25 (`DNSUI v0.2.0-l7.1`) |
| **گروه `12` (`Microsoft Store - Germany Pilot`)** | **غیرفعال** — `L7` مستقیم آلمان (`node_id=1`، ingress خالی) — ۷ دامنه دقیق |
| **گروه `13` (`Xbox Sign-in - Germany Pilot`)** | **غیرفعال** — `L7` مستقیم آلمان (`node_id=1`، ingress خالی) — ۵ دامنه دقیق (ورود بازی هنوز تأیید نشده) |
| **دانلود بازی‌ها (Warzone و سایر بازی‌ها)** | **مستقیم از CDN اصلی (بدون پروکسی)** — کاندید پایلوت **مرحله ۲ (`Direct CDN`) در Staging** |
| **Windows Update، مجوز، خرید و مچ** | **بدون تغییر** (خارج از دامنه پروکسی و پایلوت) |
| **Snapshot مرجع** | [MICROSOFT-XBOX-PANEL-SNAPSHOT.json](../snapshots/MICROSOFT-XBOX-PANEL-SNAPSHOT.json) |

---

## ۲. دامنه‌های دقیق ثبت‌شده

### گروه `12` — Microsoft Store (فعلاً غیرفعال)
```text
displaycatalog.mp.microsoft.com
storeedgefd.dsx.mp.microsoft.com
storesdk.dsx.mp.microsoft.com
store-images.s-microsoft.com
img-prod-cms-rt-microsoft-com.akamaized.net
cdn.storeedgefd.dsx.mp.microsoft.com
storeedge.microsoft.com
```

### گروه `13` — Xbox Sign-in (فعلاً غیرفعال)
```text
sisu.xboxlive.com
title.mgt.xboxlive.com
user.auth.xboxlive.com
xsts.auth.xboxlive.com
login.live.com
```

### دامنه‌های دانلود مستقیم CDN (کاندید پایلوت مرحله ۲ — بدون پروکسی)
- **پایلوت محدود مرحله ۲ (`Direct CDN`):**
  - `tlu.dl.delivery.mp.microsoft.com`
  - `1d.tlu.dl.delivery.mp.microsoft.com`
  - `assets1.xboxlive.com`
- مشاهده‌شده در دانلود (خارج از لیست پایلوت اولیه مگر در صورت نیاز مستند): `assets-srvs.xboxlive.com`
- **ممنوعیت صریح:** به دلیل حجم بالا (مانند `87.6 GB` برای Warzone)، فایل‌های دانلود هرگز از L7 DNSUI عبور داده نمی‌شوند و Windows Update یا Wildcard عمومی به گروه‌ها اضافه نمی‌گردد.

---

## ۳. شواهد عملی و ارتباط با ممیزی کش/CDN

- **ورود و کاتالوگ:** اتصال TLS دامنه‌های گروه ۱۲ و ۱۳ معتبر بود، اما ورود واقعی بازی ابتدا خطای کشور و سپس خطای عدم اتصال اینترنت داشت (تأیید TLS معادل تأیید مجوز یا ورود بازی نیست).
- **دانلود مستقیم (`GamingServicesNet` روی HTTP/80):**
  - در حالت عادی پس از Resume، نرخ دریافت Wi-Fi برابر `53.5` تا `65.54 Mbps` (روی لینک `144.4 Mbps`) با ۵ مقصد و حدود ۷۹ اتصال فعال ثبت شد.
  - در زمان توقف (ممیزی [CACHE-CDN-AUDIT-FA.md](../CACHE-CDN-AUDIT-FA.md))، دریافت شبکه به `0.01–0.12 Mbps` سقوط کرد، صف دیسک صفر بود و `GamingServicesNet` چند اتصال `SynSent` داشت.
  - علت ریشه‌ای: IP ناموفق `92.223.97.79` از سرور آلمان `5ms` بود ولی از ویندوز مشتری **Timeout** می‌داد (در حالی که ۵ IP معتبر دیگر همین دامنه‌ها از ویندوز `97–115ms` سالم بودند) و هر ۳ پاسخ بد با `cache=0` برگشته بودند.
  - دو دامنه HTTP در تست HTTPS خطای تطابق گواهی داشتند؛ این خطا دلیلی برای غیرفعال‌سازی اعتبارسنجی TLS نیست و IP ثابت نیز برای CDN ثبت نمی‌شود.

---

## ۴. روند پایلوت مرحله ۲ (`Direct CDN`) و بازگشت امن (Rollback)

1. پس از تکمیل مرحله ۱ (`Safe Cache Core`) در محیط مجزا، مرحله ۲ ابتدا در حالت **`shadow`** و سپس به‌صورت پایلوت ۳۰ دقیقه‌ای تنها روی اشتراک آزمایشی و ۳ دامنه دقیق دانلود بالا اجرا می‌شود.
2. سلامت IPهای واقعی RRset همان دامنه‌ها منحصراً از **شبکه مشتری** با **سرعت واقعی دانلود (`throughput_mbps`) و درصد زمان توقف (`stall_pct`)** سنجیده می‌شود؛ `92.223.97.79` فقط به‌صورت موقت در پروفایل آزمایشی به عنوان شاهد منفی ثبت می‌گردد.
3. در طول پایلوت، نرخ RX، درصد سرعت صفر، خطای TCP، صف دیسک و **۰ بایت مصرف پروکسی L7** پایش می‌شوند.
4. **بازگشت:** در صورت هرگونه خطا فقط گروه/پروفایل آزمایشی را غیرفعال کنید تا پاسخ‌ها بی‌وقفه به DNS عادی بازگردند؛ فایل دانلود را پاک نکنید، Reset نکنید و تنظیمات Region یا مجوز را تغییر ندهید.

---

## ۵. منابع رسمی

- https://learn.microsoft.com/windows/deployment/do/delivery-optimization-troubleshoot
- https://support.microsoft.com/en-us/windows/deployment/updates-lifecycle/delivery-optimization-in-windows
