# نقشه معماری و قرارداد فنی توسعه ۴ مرحله‌ای DNS-UI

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
        Probe["Client-Network Probe Agent\nاندازه‌گیری Throughput + Stall% + TCP\n(هرگز از سرور آلمان!)"]
    end

    subgraph PanelDE["پنل و DNS در آلمان (Staging / v0.2.0-l7.2)"]
        DNS["dnssrv.Server\nPolicy -> L7 | L4 | DIRECT_CDN | DIRECT"]
        Cache["مرحله ۱: Safe Cache Core\n5 پارتیشن: direct | direct_cdn | engine | negative | error\nSingleflight + بدون افزایش TTL + حفظ DNSSEC\nECS خاموش + Serve-Stale ممنوع برای CDN/حساس"]
        CDN["مرحله ۲: Direct CDN Engine\nفقط IPهای RRset واقعی همان دامنه\nسلامت از شبکه مشتری (Throughput + Stall%)\nFallback: DNS عادی (۰ بایت پروکسی)"]
        L7["مرحله ۳: L7 Pre-Send Failover\nتلاش IP جایگزین فقط در مرحله Dial\nقبل از ارسال هر داده ClientHello/HTTP\nجدول سلامت: (host, port, egress, ip)"]
        L4["مرحله ۴: L4 Strict Isolation\nنگاشت (client . pool_ip) -> real_ip در nftables\nفقط روی استخر IPv4 قابل‌مسیریابی\nعدم بازنویسی مقصد فعال / DNS TTL معتبر"]
    end

    Client -->|"DNS Query"| DNS
    Probe -->|"متریک فنی بدون URL/IP کامل مشتری"| CDN
    DNS -->|"DIRECT"| Cache
    DNS -->|"DIRECT_CDN (پایلوت Xbox)"| CDN --> Cache
    CDN -->|"پاسخ مستقیم IP سالم همان دامنه"| Client
    Client -.->|"دانلود مستقیم (۰ بایت روی پروکسی)"| RealCDN["CDN Edge"]
    DNS -->|"L7 (آلمان یا Ingress ایران)"| L7
    DNS -->|"L4 (Strict)"| L4
```

---

## ۳. قرارداد فنی مرحله ۱: Safe Cache Core (اولویت اول — Staging)

### قوانین اجباری
1. **۵ پارتیشن مستقل با سقف ظرفیت مجزا و ۳۲ شارد (LRU دترمینیستیک):**
   - `direct`: پاسخ‌های مثبت `NOERROR` (دارای Answer).
   - `direct_cdn`: پاسخ‌های Direct CDN تفکیک‌شده بر اساس `network_profile` و `policy_epoch`.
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
   - **Serve-Stale پیش‌فرض خاموش است** و در کد برای پارتیشن‌های `direct_cdn`، `negative`، `error` و مسیرهای حساس/پویای بازی **مطلقاً غیرمجاز** است.
5. **Singleflight، حفظ کش هنگام `Rebuild()` و بازگشت کنترل‌شده:**
   - ادغام درخواست‌های همزمان (`singleflight`) با کانتکست مستقل (bounded timeout).
   - حفظ نمونه `SafeCache` در `Panel.Rebuild()` و `Engine.Apply()`؛ فقط در تغییر واقعی Upstream یا سیاست مربوط، `epoch` همان پارتیشن افزایش می‌یابد.
   - سوییچ لحظه‌ای `cache_policy.mode`: `"safe"` | `"legacy"` | `"off"` و `POST /api/v1/dns/cache/flush` (به تفکیک پارتیشن) بدون ری‌استارت.
   - شمارنده‌های فنی بدون محتوای خصوصی: `hits`, `misses`, `neg_hits`, `err_hits`, `coalesced`, `evictions`, `rcodes`, `lookup_p50_ms`, `lookup_p95_ms`.

---

## ۴. قرارداد فنی مرحله ۲: Direct CDN (Shadow ← پایلوت Xbox)

### قوانین اجباری
1. **محدوده دقیق پایلوت (بدون Wildcard گسترده و بدون IP دائمی):**
   - فقط ۳ دامنه دقیق:
     - `tlu.dl.delivery.mp.microsoft.com`
     - `1d.tlu.dl.delivery.mp.microsoft.com`
     - `assets1.xboxlive.com`
   - فقط روی **یک اشتراک آزمایشی (Whitelist Client)**؛ Windows Update، مجوز و بقیه اشتراک‌ها بدون تغییر.
2. **فقط IPهای معتبر همان دامنه (`Strict RRset Provenance`):**
   - هیچ IP دستی، استخر دلخواه یا Override دائمی تزریق نمی‌شود.
   - تنها IPهای برگشتی از RRset واقعی همان دامنه از Upstreamهای مورد اعتماد و **حداکثر تا پایان TTL واقعی همان پاسخ Upstream** (`TTL <= upstreamTTL`) نامزد بررسی هستند.
3. **ارزیابی سلامت از شبکه مشتری (نه سرور آلمان!):**
   - شواهد سلامت فقط از دید **شبکه مشتری** پذیرفته می‌شود (پروبر سبک `cmd/cdn-probe` با ارسال متریک فنی به `POST /api/v1/cdn/probes/report`).
   - سنجه‌های الزامی علاوه بر TCP Connect:
     - **سرعت واقعی دریافت (`throughput_mbps`)** در نمونه کنترل‌شده؛
     - **درصد زمان توقف (`stall_pct`)** برای تشخیص افت‌های نزدیک صفر (`0.01–0.12 Mbps`)؛
     - **نرخ خطای TCP / Reset** و **انقضای کوتاه شواهد (`evidence_ttl`)** تا هر IP ناموفق (مانند `92.223.97.79` در پروفایل آزمایشی) صرفاً موقتاً و محدود به همان پروفایل شاهد منفی باشد.
4. **تضمین دانلود مستقیم بدون پروکسی و حفظ `AAAA`/`HTTPS`/`SVCB` و DNSSEC:**
   - گروه‌های `DIRECT_CDN` وارد موتور پروکسی L7/L4 نمی‌شوند (**۰ بایت** مصرف سرور).
   - در صورت شکست یا فقدان شواهد کافی، بازگشت قطعی به **DNS عادی** است و هرگز خودکار وارد تونل نمی‌شود.
   - حذف `AAAA` و `HTTPS/SVCB` به‌صورت عمومی انجام **نمی‌شود** (هر دو پیش‌فرض `false`؛ فقط با اثبات نیاز موردی و بدون هرگونه نقض یا تغییر RRset امضاشده **DNSSEC**).
5. **چرخه آزمایش:** ابتدا `rollout_mode = "shadow"` (ثبت مقایسه بدون تغییر پاسخ)، سپس پایلوت ۳۰ دقیقه‌ای روی اشتراک آزمایشی Xbox، بررسی نرخ RX، درصد سرعت صفر، خطای TCP، صف دیسک و ۰ بایت ترافیک L7، و اجرای Rollback.

---

## ۵. قرارداد فنی مرحله ۳: L7 Failover (فقط پیش از ارسال داده)

### قوانین اجباری
1. **بازتلاش در نسخه ۱ صرفاً پیش از ارسال داده به مقصد (Dial-Only):**
   - بررسی چند IP مجاز (`allowedDest`) از پاسخ DNS با بودجه زمانی محدود (`DialTimeout=2s`، `MaxAttempts=3`، `TotalDialBudget=6s`) به‌جای انتظار ۸ ثانیه‌ای روی یک IP.
   - **پس از برقراری TCP و ارسال هرگونه داده (`ClientHello` یا هدر HTTP)، هیچ بازپخشی (Replay) انجام نمی‌شود**؛ TLS بدون دستکاری یا MITM عبور می‌کند.
   - شامل هر دو مسیر L7 مستقیم آلمان و ورودی `PROXY v2` ایران.
2. **جدول سلامت تفکیک‌شده (بدون Blacklist سراسری IP):**
   - کلید سلامت دقیقاً `(hostnameLower, port, egressPath, destIP)` با انقضای کوتاه و مخصوص خروجی L7 آلمان (کاملاً جدا از سلامت شبکه مشتری در Direct CDN).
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
3. **فاز ج (Staging — مرحله ۲):** پیاده‌سازی و آزمایش `Direct CDN` ابتدا در حالت `shadow` و سپس پایلوت ۳۰ دقیقه‌ای اشتراک آزمایشی Xbox (نرخ RX، درصد توقف، خطای TCP، صف دیسک، ۰ بایت پروکسی و Rollback).
4. **فاز د (پس از تایید فاز ب و ج):** پیاده‌سازی و آزمایش مرحله ۳ (`L7 Failover`) و مرحله ۴ (`L4 Isolation`).

### مراجع استاندارد
- [RFC 2308 — Negative Caching of DNS Queries](https://www.rfc-editor.org/rfc/rfc2308.html)
- [RFC 9520 — Negative Caching of DNS Resolution Failures](https://www.rfc-editor.org/rfc/rfc9520.html)
- [RFC 7871 — Client Subnet in DNS Queries](https://www.rfc-editor.org/info/rfc7871/)
- [RFC 9199 — Considerations for Large Authoritative DNS Server Operators](https://www.rfc-editor.org/rfc/rfc9199.html)
