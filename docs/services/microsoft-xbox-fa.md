# راهنمای Microsoft Store و Xbox در DNSUI

> **اصلاحیه v0.4.3 (2026-12-25):** مرحله آزمایشی Direct CDN به‌دلیل عدم اثبات بهبود دانلود از سورس، API، پنل و ابزار پروب حذف شد. مسیر عادی DNS و گروه‌های L4/L7 مستقل حفظ شدند. [گزارش بازگردانی](../ROLLBACK-DIRECT-CDN-FA.md).


## ۱. وضعیت فعلی (مرجع رسمی)

| مشخصه | مقدار |
|---|---|
| **آخرین بازبینی** | 2026-12-25 (`DNSUI v0.2.0-l7.1`) |
| **گروه `12` (`Microsoft Store - Germany Pilot`)** | **غیرفعال** — `L7` مستقیم آلمان (`node_id=1`، ingress خالی) — ۷ دامنه دقیق |
| **گروه `13` (`Xbox Sign-in - Germany Pilot`)** | **غیرفعال** — `L7` مستقیم آلمان (`node_id=1`، ingress خالی) — ۵ دامنه دقیق (ورود بازی هنوز تأیید نشده) |
| **دانلود بازی‌ها (Warzone و سایر بازی‌ها)** | **DNS عادی و اتصال مستقیم به CDN؛ افت مقطعی حل نشده** |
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

### دامنه‌های دیده‌شده هنگام دانلود (صرفاً تاریخچه آزمایش)
- دامنه‌های پایلوت بازنشسته:
  - `tlu.dl.delivery.mp.microsoft.com`
  - `1d.tlu.dl.delivery.mp.microsoft.com`
  - `assets1.xboxlive.com`
  - `msedge.b.tlu.dl.delivery.mp.microsoft.com`
- مشاهده‌شده در دانلود (خارج از لیست پایلوت اولیه مگر در صورت نیاز مستند): `assets-srvs.xboxlive.com`
- **ممنوعیت صریح:** به دلیل حجم بالا (مانند `87.6 GB` برای Warzone)، فایل‌های دانلود هرگز از L7 DNSUI عبور داده نمی‌شوند و Windows Update یا Wildcard عمومی به گروه‌ها اضافه نمی‌گردد.

---

## ۳. شواهد عملی و ارتباط با ممیزی کش/CDN

- **ورود و کاتالوگ:** اتصال TLS دامنه‌های گروه ۱۲ و ۱۳ معتبر بود، اما ورود واقعی بازی ابتدا خطای کشور و سپس خطای عدم اتصال اینترنت داشت (تأیید TLS معادل تأیید مجوز یا ورود بازی نیست).
- **دانلود مستقیم (`GamingServicesNet` روی HTTP/80):**
  - در حالت عادی پس از Resume، نرخ دریافت Wi-Fi برابر `53.5` تا `65.54 Mbps` (روی لینک `144.4 Mbps`) با ۵ مقصد و حدود ۷۹ اتصال فعال ثبت شد.
  - در زمان توقف (ممیزی [CACHE-CDN-AUDIT-FA.md](../CACHE-CDN-AUDIT-FA.md))، دریافت شبکه به `0.01–0.12 Mbps` سقوط کرد، صف دیسک صفر بود و `GamingServicesNet` چند اتصال `SynSent` داشت.
  - در آن نمونه یک IP ناموفق `92.223.97.79` از سرور آلمان `5ms` بود ولی از ویندوز مشتری **Timeout** می‌داد (در حالی که ۵ IP معتبر دیگر همین دامنه‌ها از ویندوز `97–115ms` سالم بودند) و هر ۳ پاسخ بد با `cache=0` برگشته بودند.
  - دو دامنه HTTP در تست HTTPS خطای تطابق گواهی داشتند؛ این خطا دلیلی برای غیرفعال‌سازی اعتبارسنجی TLS نیست و IP ثابت نیز برای CDN ثبت نمی‌شود.

---

## ۴. نتیجه پایلوت و بازگردانی v0.4.3

سه درخواست DNS به گروه ۱۵ ثبت شد، صفر نمونه معتبر سرعت تفکیکی؛ توقف در دانلود دوباره گزارش شد. گروه ۱۵ غیرفعال شد و با نصب نسخه 0.4.3، گروه آزمایشی به رکورد L7 بازنشسته و غیرفعال تبدیل می‌شود. هیچ مسیر دانلودی به‌صورت خودکار به پروکسی منتقل نمی‌شود. آزمون ورود Xbox نیز به‌دلیل خطای احراز هویت جداگانه حل نشده است.

---

## ۵. منابع رسمی

- https://learn.microsoft.com/windows/deployment/do/delivery-optimization-troubleshoot
- https://support.microsoft.com/en-us/windows/deployment/updates-lifecycle/delivery-optimization-in-windows
