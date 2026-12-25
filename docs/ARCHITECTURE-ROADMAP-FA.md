# نقشه معماری و قرارداد فنی توسعه ۴ مرحله‌ای DNS-UI

> **اصلاحیه v0.4.3 (2026-12-25):** مرحله آزمایشی Direct CDN به‌دلیل عدم اثبات بهبود دانلود از سورس، API، پنل و ابزار پروب حذف شد. مسیر عادی DNS و گروه‌های L4/L7 مستقل حفظ شدند. [گزارش بازگردانی](ROLLBACK-DIRECT-CDN-FA.md).


**تاریخ تصویب طرح:** 2026-12-25 | **شاخه Staging:** `staging/cache-cdn-v1` | **پایه مستقر:** `v0.2.0-l7.1`  
**سیاست انتشار:** هیچ تغییری بدون تکمیل تست‌های واحد و عبور از دروازه پذیرش محیط مجزا (Staging) وارد Production نمی‌شود.

---

## ۱. هم‌ترازی خط مبنا (`v0.2.0-l7.1`)

- کامیت پایه مشترک: `2a3158daadc24a73cad305d4838ecd2f6ae2edc0`
- پچ مستقر هم‌تراز شده روی شاخه Staging: `dnsui-l7-ingress.patch` (۱۴ فایل شامل `l7_ingress_ipv4` و شنونده‌های `PROXY v2` روی loopback `19443/19480`).
- **شماره‌گذاری SQLite Migrations (حفظ سازگاری ۱۰۰٪ با دیتابیس تولید):**
  - Migration `#1`: جداول پایه DNS-UI
  - Migration `#2`: جدول `public_usage`
  - Migration `#3` *(مستقر در `v0.2.0-l7.1`)*: `ALTER TABLE groups ADD COLUMN l7_ingress_ipv4 TEXT NOT NULL DEFAULT '';`
  - Migration `#4+` *(فازهای جدید)*: فقط پس از شماره ۳ اضافه می‌شوند.

---

## ۲. نمای معماری یکپارچه

```mermaid
flowchart TB
    subgraph ClientNet["شبکه مشتری (Whitelist ON)"]
        Client["Client (Windows / Android)"]
    end

    subgraph PanelDE["پنل و DNS در آلمان (Staging / v0.2.0-l7.2)"]
        DNS["dnssrv.Server\nPolicy -> L7 | L4 | DIRECT"]
        Cache["مرحله ۱: Safe Cache Core\n4 پارتیشن: direct | engine | negative | error\nSingleflight + بدون افزایش TTL + حفظ DNSSEC\nECS خاموش + Serve-Stale ممنوع برای مسیر حساس"]
        L7["مرحله ۳: L7 Pre-Send Failover\nتلاش IP جایگزین فقط در مرحله Dial\nقبل از ارسال هر داده ClientHello/HTTP\nجدول سلامت: (host, port, egress, ip)"]
        L4["مرحله ۴: L4 Strict Isolation\nنگاشت (client . pool_ip) -> real_ip در nftables\nفقط روی استخر IPv4 قابل‌مسیریابی\nعدم بازنویسی مقصد فعال / DNS TTL معتبر"]
    end

    Client -->|"DNS Query"| DNS
    DNS -->|"DIRECT"| Cache
    DNS -->|"L7 (آلمان یا Ingress ایران)"| L7
    DNS -->|"L4 (Strict)"| L4
```

---

## ۳. قرارداد فنی مرحله ۱: Safe Cache Core (اولویت اول — Staging)

### قوانین اجباری
1. **۴ پارتیشن مستقل با سقف ظرفیت مجزا و ۳۲ شارد (LRU دترمینیستیک):**
   - `direct`: پاسخ‌های مثبت `NOERROR` (دارای Answer).
   - `engine`: رزولوشن خروجی موتور مسیریابی (نود)، کاملاً جدا از کش پاسخ کلاینت.
   - `negative`: پاسخ‌های منفی `NXDOMAIN` و `NODATA` طبق **RFC 2308** (سهمیه محدود تا سیل ساب‌دامین کش مثبت را تخلیه نکند).
   - `error`: **کش خطای کوتاه‌مدت جداگانه طبق RFC 9520** (پیش‌فرض `5s`، حداکثر `15s`) تنها پس از شکست تمام مسیرهای مجاز.
2. **کلید کش امن:**
   `(partition, networkProfile, egressPath, upstreamSetHash, policyEpoch, ecsScope, qnameLower, qtype, qclass, dnssecDO, checkingDisabled)`
   - **ECS پیش‌فرض خاموش (`ecs_enabled = false`):** هیچ اطلاعات شبکه‌ای از مشتری بدون سیاست صریح به Resolver بیرونی فرستاده نمی‌شود؛ اما در صورت وجود ECS مجاز، کلید کش آن را کاملاً تفکیک می‌کند تا پاسخ یک Subnet به دیگری نشت نکند (RFC 7871).
3. **حفظ TTL واقعی مقصد و عدم دستکاری DNSSEC:**
   - **TTL واقعی سرور مقصد هرگز به اجبار افزایش نمی‌یابد** (`effectiveTTL = min(rawUpstreamTTL, policyMaxTTL)`؛ مقدار `TTL = 0` کش نمی‌شود).
   - **Negative Cache مطابق RFC 2308:** فقط در صورت وجود `SOA` برابر `min(SOA.Header.Ttl, SOA.Minttl)` با سقف `NegMaxTTL` (بدون افزایش). در نبود `SOA` کش نمی‌شود (`0s`) — برخلاف عدد ۳۰ ثانیه فعلی در `resolver.go`.
   - رکوردهای `RRSIG`، `NSEC`، `NSEC3`، `DS` و فلگ‌های `AD`/`DO` دست‌نخورده حفظ می‌شوند.
4. **مدیریت خطا و Serve-Stale:**
   - در خطای Transport یا RCODEهای موقت (`SERVFAIL` / `REFUSED`)، Upstream مجاز بعدی امتحان می‌شود؛ `NXDOMAIN` معتبر هرگز به زور جایگزین نمی‌شود.
   - پس از شکست تمام مسیرهای مجاز، نتیجه در پارتیشن `error` با TTL کوتاه (`5s`) ذخیره می‌شود.
   - **Serve-Stale پیش‌فرض خاموش است** و در کد برای پارتیشن‌های `negative`، `error` و مسیرهای حساس/پویای بازی **مطلقاً غیرمجاز** است.
5. **Singleflight، حفظ کش هنگام `Rebuild()` و بازگشت کنترل‌شده:**
   - ادغام درخواست‌های همزمان (`singleflight`) با کانتکست مستقل (bounded timeout).
   - حفظ نمونه `SafeCache` در `Panel.Rebuild()` و `Engine.Apply()`؛ فقط در تغییر واقعی Upstream یا سیاست مربوط، `epoch` همان پارتیشن افزایش می‌یابد.
   - سوییچ لحظه‌ای `cache_policy.mode`: `"safe"` | `"legacy"` | `"off"` و `POST /api/v1/dns/cache/flush` (به تفکیک پارتیشن) بدون ری‌استارت.
   - شمارنده‌های فنی بدون محتوای خصوصی: `hits`, `misses`, `neg_hits`, `err_hits`, `coalesced`, `evictions`, `rcodes`, `lookup_p50_ms`, `lookup_p95_ms`.

---

## ۴. مرحله ۲: حذف‌شده در v0.4.3

این مرحله دیگر بخشی از معماری اجرایی نیست. تاریخچه آن در Git نسخه v0.4.2 محفوظ است.

---

## ۵. قرارداد فنی مرحله ۳: L7 Failover (فقط پیش از ارسال داده)

### قوانین اجباری
1. **بازتلاش در نسخه ۱ صرفاً پیش از ارسال داده به مقصد (Dial-Only):**
   - بررسی چند IP مجاز (`allowedDest`) از پاسخ DNS با بودجه زمانی محدود (`DialTimeout=2s`، `MaxAttempts=3`، `TotalDialBudget=6s`) به‌جای انتظار ۸ ثانیه‌ای روی یک IP.
   - **پس از برقراری TCP و ارسال هرگونه داده (`ClientHello` یا هدر HTTP)، هیچ بازپخشی (Replay) انجام نمی‌شود**؛ TLS بدون دستکاری یا MITM عبور می‌کند.
   - شامل هر دو مسیر L7 مستقیم آلمان و ورودی `PROXY v2` ایران.
2. **جدول سلامت تفکیک‌شده (بدون Blacklist سراسری IP):**
   - کلید سلامت دقیقاً `(hostnameLower, port, egressPath, destIP)` با انقضای کوتاه و مخصوص خروجی L7 آلمان.
3. **متریک و آزمون بازگشت:** ثبت `dest_ip`، تعداد تلاش و دلیل خطای Dial (بدون URL خصوصی یا داده احراز هویت) و آزمون بازگشت برای YouTube، Instagram، Telegram Web، X، Riot و Microsoft Store / Xbox Sign-in.

---

## ۶. قرارداد فنی مرحله ۴: L4 Isolation (`strict` پیش‌فرض)

### قوانین اجباری
1. **شفافیت کامل در محدودیت تک-IPv4 عمومی:** با یک IPv4 مشترک و `(proto, port)` یکسان نمی‌توان دو مقصد متفاوت را بدون شناسه مستقل ایزوله کرد؛ پنل ظرفیت واقعی ایزوله‌سازی را نمایش می‌دهد و وعده کاذب نمی‌دهد.
2. **استخر IPv4 واقعاً قابل‌مسیریابی + نگاشت دوبعدی `nftables`:**
   - اعتبارسنجی اینکه Pool IPها واقعاً روی اینترفیس نود قابل‌مسیریابی باشند.
   - نگاشت اتمیک `set g<ID>_k` + `map g<ID>_m` با کلید `ipv4_addr . ipv4_addr : ipv4_addr` برای `(client_ip, pool_ip) -> real_ip`.
3. **حالت پیش‌فرض `strict` (عدم بازنویسی مقصد فعال):**
   - تا زمانی که اتصال فعال (`conntrack`/lease) **یا** پاسخ DNS قبلی (`lastDNSTime + dnsTTL`) معتبر است، آدرس به مقصد دیگری اختصاص داده نمی‌شود.
   - در صورت پر شدن استخر در حالت `strict`، بازنویسی بی‌صدا ممنوع است و تعارض صریح (`SERVFAIL` + شمارنده `l4_isolation_conflict`) ثبت می‌شود.
4. **بهداشت نگاشت و همپوشانی گروه‌ها:**
   - کلید `recent` در `dnssrv` از `(group, client)` به `(group, client, qname)` + `singleflight` ارتقا می‌یابد و در تغییرات نامرتبط `Rebuild()` پاک نمی‌شود.
   - نمایش هشدار خواندنی همپوشانی اولویت گروه‌ها (مثل `geosite:anthropic`) در پنل بدون تغییر خودکار ترتیب گروه‌ها.

---

## ۷. ترتیب اجرا و دروازه‌های پذیرش Staging

1. **فاز الف (هم‌اکنون):** یکپارچه‌سازی و اصلاح مستندات + هم‌ترازی پچ `v0.2.0-l7.1` روی شاخه مجزا `staging/cache-cdn-v1` + تست‌های خط مبنا.
2. **فاز ب (Staging — مرحله ۱):** پیاده‌سازی و آزمایش کامل `Safe Cache Core` در محیط مجزا (`go test -race` + ماتریس پذیرش TTL/SOA/RFC 9520/DNSSEC/Singleflight/Rebuild/ECS/Rollback).
3. **فاز ج (مرحله ۲):** حذف‌شده در v0.4.3؛ آزمون ریشه‌ای Xbox مستقل از این قابلیت ادامه می‌یابد.
4. **فاز د (پس از تایید فاز ب و ج):** پیاده‌سازی و آزمایش مرحله ۳ (`L7 Failover`) و مرحله ۴ (`L4 Isolation`).

### مراجع استاندارد
- [RFC 2308 — Negative Caching of DNS Queries](https://www.rfc-editor.org/rfc/rfc2308.html)
- [RFC 9520 — Negative Caching of DNS Resolution Failures](https://www.rfc-editor.org/rfc/rfc9520.html)
- [RFC 7871 — Client Subnet in DNS Queries](https://www.rfc-editor.org/info/rfc7871/)
- [RFC 9199 — Considerations for Large Authoritative DNS Server Operators](https://www.rfc-editor.org/rfc/rfc9199.html)
