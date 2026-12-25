# گزارش راستی‌آزمایی و ارزیابی مراحل ۴گانه (شاخه `staging/cache-cdn-v1`)

> **اصلاحیه v0.4.3 (2026-12-25):** مرحله آزمایشی Direct CDN به‌دلیل عدم اثبات بهبود دانلود از سورس، API، پنل و ابزار پروب حذف شد. مسیر عادی DNS و گروه‌های L4/L7 مستقل حفظ شدند. [گزارش بازگردانی](ROLLBACK-DIRECT-CDN-FA.md).


> این گزارش نتایج تست‌های خودکار، سازگاری با سرویس‌های فعلی (`v0.2.0-l7.1`)، عملکرد، امنیت/حریم خصوصی و مسیر Rollback هر مرحله را پیش از هرگونه استقرار در Production ثبت می‌کند.

---

## مرحله ۱: Safe Cache Core

### ۱. تست‌های خودکار و بیلد
- `go test -count=1 -v ./internal/resolver/... ./internal/dnssrv/... ./internal/config/... ./internal/engine/... ./internal/panel/... ./internal/store/...` — **PASS**
  - `TestNoForcedTTLInflationAndZeroTTLNotCached`: حفظ دقیق `TTL=3s` بدون افزایش اجباری، عدم کش `TTL=0`، محدودسازی صرفاً به پایین (`7200s -> 60s`).
  - `TestRFC2308NegativeCacheAndFloodIsolation`: کش `NXDOMAIN` با `SOA` برابر `min(SOA.TTL, SOA.MinTTL)`؛ عدم کش `NXDOMAIN` بدون `SOA`؛ بقای کش `direct` زیر سیل ۳۰۰ کوئری `NXDOMAIN`.
  - `TestDNSSECPreservationAndECSPrivacy`: حفظ کامل `AD` و `RRSIG`؛ حذف/عدم ارسال `ECS` به Upstream بیرونی در حالت پیش‌فرض (`ECSEnabled=false`).
  - `TestUpstreamFailoverAndRFC9520ErrorCache`: Failover روی `SERVFAIL`، عدم جایگزینی `NXDOMAIN` معتبر، کش خطای کوتاه‌مدت ۵ ثانیه‌ای (`PartError` / RFC 9520) پس از شکست تمام مسیرهای مجاز و بازیابی پس از انقضا.
  - `TestStaleForbiddenForCDNAndDefaultOff`: ممنوعیت قطعی Serve-Stale روی `PartDirectCDN` حتی اگر Serve-Stale به‌صورت سراسری روشن شود.
  - `TestSingleflightCoalescingAndRebuildCachePreservation`: ادغام ۴۰ درخواست همزمان در ۱ کوئری Upstream (حتی با لغو کانتکست یکی از درخواست‌کنندگان)، حفظ کش گرم در `Reconfigure`/`Rebuild`، پاک‌سازی انتخابی یک پارتیشن (`FlushCache`) و Rollback لحظه‌ای (`ModeOff`).
- `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./... && go build ./...` — **PASS**

### ۲. سازگاری با سرویس‌های فعلی
- پاسخ گروه‌های فعال `L7` (مستقیم آلمان و `l7_ingress_ipv4` ایران) و `L4` پیش از کش Resolver ساخته می‌شوند (`TestL7IngressAnswers`, `TestProxyV2*` PASS).
- تنظیمات قبلی `settings.dns` در SQLite بدون فیلد `cache_policy` با پیش‌فرض‌های امن (`mode=safe`, `stale_enabled=false`, `ecs_enabled=false`) بارگذاری می‌شوند؛ API `GET /api/v1/dns` فیلد قدیمی `cache` را حفظ و `cache_stats` را اضافه کرده است (`TestRoutesAreDocumented`, `TestPanelCallsExist` PASS).

### ۳. عملکرد (Performance)
- `BenchmarkSafeCacheParallelHit-12`: **`210.7 ns/op`**, `400 B/op`, `10 allocs/op` (~4.7M ops/sec همزمان روی ۳۲ شارد LRU با deep-copy کامل `dns.Msg`).
- توفان کش پس از `Panel.Rebuild()` و `Engine.Apply()` حذف شد (حفظ کش گرم و وضعیت سلامت Upstreamهای تغییری‌نیافته).

### ۴. امنیت و حریم خصوصی
- **ECS پیش‌فرض خاموش:** `stripECS` مانع نشت سابنت مشتری به Resolverهای بیرونی می‌شود؛ در صورت فعال‌سازی صریح آینده، `ECSScope` در کلید کش تفکیک شده است.
- **Anti-Poisoning & DNSSEC:** تطابق `QNAME`/`QTYPE`/`QCLASS` پاسخ با سوال بررسی می‌شود؛ پاسخ‌های `TC=1` کش نمی‌شوند؛ `RRSIG`/`NSEC`/`AD` تغییر نمی‌کنند.
- **حفاظت در برابر سیل `NXDOMAIN`:** پارتیشن `negative` (۱۵٪) و `error` (۱۰٪) سقف مستقل از `direct` (۵۰٪) دارند.
- **متریک‌های بدون محتوای خصوصی:** `cache_stats` صرفاً شمارنده‌ها و `p50/p95` را گزارش می‌دهد و هیچ دامنه یا IP مشتری ذخیره نمی‌کند.

### ۵. مسیر Rollback
- بازگشت فوری بدون ری‌استارت از طریق API: ارسال `PUT /api/v1/settings/dns` با `cache_policy.mode: "legacy"` (بازگشت به کش سابق) یا `"off"` (غیرفعال‌سازی کش).
- پاک‌سازی انتخابی اتمیک بدون ری‌استارت: `POST /api/v1/dns/cache/flush` با بدنه `{"partition": "direct|engine|negative|error|all"}`.

---

## مرحله ۲: بازنشسته در v0.4.3

آزمایش شبکه واقعی توقف دانلود را برطرف نکرد و پروب معتبر ثبت نشد. نتایج پیشین تست‌های واحد در تاریخچه v0.4.2 محفوظ است.

---

## مرحله ۳: L7 Failover (فقط پیش از ارسال داده)

### ۱. تست‌های خودکار و بیلد
- `go test -count=1 -v ./internal/engine/... ./internal/panel/... ./internal/config/... ./internal/cdn/... ./internal/resolver/... ./internal/dnssrv/... ./internal/store/...` — **PASS**
  - `TestL7DialFailoverScopedHealthAndRollback`: عبور از IP خصوصی (حفظ فیلتر SSRF)، شکست Dial روی `104.16.120.50` و سوییچ موفق به `104.16.119.50` در تلاش دوم، انتخاب مستقیم IP سالم در اتصال بعدی، اثبات **نبود Blacklist سراسری IP** (تفکیک دقیق کلید سلامت `(host, port, egressPath, destIP)` برای Host/Port/Ingress متفاوت) و تایید Rollback به رفتار تک-IP (`Enabled=false`).
  - `TestL7HandleFailoverBeforeSendAndNoPostWriteReplay`: آزمون end-to-end متد `Engine.handle` با سوکت واقعی TCP loopback — تایید انتقال بدون تغییر `ClientHello` به IP دوم هنگام شکست Dial، و اثبات **عدم Replay پس از برقراری TCP و ارسال `ClientHello`** (`ip1Conns=1, ip2Conns=0`).
  - `TestProxyV2*`: سازگاری کامل با شنونده‌های `PROXY v2` ورودی ایران (`87.107.128.233`).
- `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./... && go build ./...` — **PASS**.

### ۲. سازگاری با سرویس‌های فعلی
- برای هر دو مسیر **L7 مستقیم آلمان** (Riot Auth، Riot Launcher CDN، Microsoft Store/Xbox Sign-in) و **L7 ورودی ایران (`PROXY v2`)** (YouTube، X، Telegram Web، Instagram) با کلید `egressPath` جداگانه عمل می‌کند.
- فیلد `l7_failover` در `engine.Config` و `settings.dns` کاملاً `omitempty` و سازگار با نودها و دیتابیس‌های قبلی است.

### ۳. عملکرد (Performance)
- جایگزینی انتظار ۸ ثانیه‌ای روی یک IP خراب با بودجه کنترل‌شده (`DialTimeoutMS=2000`, `MaxAttempts=3`, `TotalBudgetMS=6000`) و Cooldown نمایی (`30s -> 60s -> 120s`) تا اتصالات بعدی فوراً از IP سالم شروع شوند.
- روی مسیر سالم اولیه، صفر میلی‌ثانیه سربار اضافی ایجاد می‌شود.

### ۴. امنیت و حریم خصوصی
- **قانون ایمنی نسخه ۱ (Pre-Send-Only):** هیچ بازپخش TLS یا HTTP پس از ارسال داده انجام نمی‌شود؛ هیچ MITM یا تغییر اعتبارسنجی TLS وجود ندارد.
- **حفظ کامل فیلتر `allowedDest`:** IPهای خصوصی، Loopback، Link-Local، CGNAT و IPهای خود سرور پیش از Dial حذف می‌شوند.
- **جداسازی جدول سلامت:** جدول سلامت L7 منحصراً داخل موتور پروکسی است؛ در لاگ‌های فنی هیچ URL خصوصی یا Credential ثبت نمی‌گردد.

### ۵. مسیر Rollback
- بازگشت آنی بدون ری‌استارت به رفتار تک-IP سابق از طریق `PUT /api/v1/settings/dns` با `{"l7_failover": {"enabled": false}}` (فوراً به موتور محلی و نودها اعمال می‌شود).

---

## مرحله ۴: L4 Isolation (`strict` پیش‌فرض + نگاشت دوبعدی `nftables`)

### ۱. تست‌های خودکار و بیلد
- `go test -count=1 -v ./internal/...` — **PASS** (کل ۱۱ پکیج دارای تست)
  - `TestL4StrictIsolationMultiPoolAndSingleIPConflict`: رد استخر غیرقابل‌مسیریابی، تخصیص دو Pool IP مستقل (`p1`, `p2`) به دو بازی همزمان برای یک کلاینت (یا دو بازیکن پشت یک CGNAT)، اشتراک ایمن `p1` بین دو کلاینت متفاوت، پایداری Sticky روی پاسخ Round-Robin، بازگرداندن صریح `ErrL4IsolationConflict` به‌جای بازنویسی بی‌صدا هنگام اشباع، و محافظت قطعی توسط `conntrack` فعال حتی پس از انقضای TTL.
  - `TestL4RulesetStrict2DAndLegacy1D`: تایید تولید دقیق `set g5_k` + `map g5_m` (`ipv4_addr . ipv4_addr : ipv4_addr`) در حالت `strict` و حفظ دقیق `map g2` در حالت `legacy` (Rollback).
  - `TestDNSL4StrictIsolationPerDomainRecentAndPolicyRebuildPreservation`: کلید `(group, client, name)` در `dnssrv.recent`، عدم تخلیه `recent` لایه ۴ هنگام `SetPolicy` نامرتبط (رفع یافته ۶ ممیزی)، و بازگشت صریح `SERVFAIL` با برچسب `l4 isolation conflict`.
  - `TestDetectOverlapsReadOnlyDiagnostics`: تشخیص خواندنی همپوشانی اولویت گروه‌ها (`geosite:anthropic` و دامنه‌های پوشانده‌شده) بدون تغییر ترتیب گروه‌ها (`GET /api/v1/groups/overlaps`).
  - `TestBaselineMigrationsFreshAndUpgrade`: ارتقای کامل دیتابیس از `v2 -> v3 (l7_ingress_ipv4) -> v4 (cdn_profile) -> v5 (l4_isolation, l4_overflow, l4_pools)` با حفظ `l4_isolation='legacy'` برای گروه‌های موجود و ذخیره `strict` برای گروه‌های جدید.
- `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./... && go build ./...` — **PASS**
- `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build ./...` — **PASS**
- `cd web && npm run check && npm run build` — **PASS** (`8 pages`)

### ۲. سازگاری با سرویس‌های فعلی
- گروه‌های L4 موجود در دیتابیس (`Supercell - TCP 9339`, `game`, `Riot Friends`) در Migration `#5` به‌صورت ایمن با `l4_isolation='legacy'` مهاجرت می‌کنند تا روی سرور تک-IP فعلی (`144.31.139.228`) هیچ قطعی ناخواسته‌ای رخ ندهد؛ در عین حال هر بازنویسی مقصد در شمارنده `L4Overwrites` ثبت و در `POST /api/v1/groups/check` ظرفیت واقعی ایزوله‌سازی (`isolation_capacity=1`) همراه با هشدار صریح گزارش می‌شود.
- گروه‌های L4 جدید به‌صورت پیش‌فرض با `l4_isolation='strict'` و `l4_overflow='fail'` ایجاد می‌شوند.
- قرارداد mTLS `POST /v1/map` کاملاً با نودهای قدیمی سازگار است (در نبود فیلد `pool` در پاسخ نود قدیمی، پنل از `g.Pool` استفاده می‌کند).

### ۳. عملکرد (Performance)
- افزودن `singleflight` روی `dnssrv.mapL4` مانع ارسال RPCهای موازی تکراری به نود هنگام پرس‌وجوی همزمان یک بازی می‌شود.
- `SetPolicy` دیگر کل کش `recent` لایه ۴ را روی تغییرات نامرتبط L7/کلاینت پاک نمی‌کند.

### ۴. امنیت و حریم خصوصی
- اعتبارسنجی قابل‌مسیریابی بودن استخر (`RoutablePools`): تنها IPv4های عمومی واقعاً تخصیص‌یافته روی اینترفیس نود پذیرفته می‌شوند.
- تفکیک `ct mark` با کلید ست همراه `@g<ID>_k` تضمین می‌کند ترافیک یک گروه هرگز به گروه دیگر سرایت نکند.
- اندپوینت `GET /api/v1/groups/overlaps` صرفاً خواندنی است و هرگز اولویت گروه‌ها را خودکار تغییر نمی‌دهد.

### ۵. مسیر Rollback
- تغییر `l4_isolation` هر گروه از `"strict"` به `"legacy"` از طریق `PUT /api/v1/groups/{id}` (یا پنل) فوراً ruleset گروه را بدون ری‌استارت به نگاشت تک‌بعدی سابق بازمی‌گرداند.

---

## دستورات اجرای آزمایش در محیط Staging لینوکس (پیش از هرگونه تصمیم Production)

```bash
# ۱. تست Race Detector کامل روی لینوکس (شامل تست‌های nft و سوکت‌های Unix):
go test -race -count=1 ./...

# ۲. بررسی سینتکس واقعی کرنل nftables روی ruleset تولیدی (نیاز به nft >= 0.9.4 و NET_ADMIN در محیط ایزوله):
# nft -c -f /path/to/staging-ruleset.nft

# ۳. بیلد باینری لینوکس Staging:
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/dns-ui-staging-linux-amd64 ./cmd/dns-ui

```



