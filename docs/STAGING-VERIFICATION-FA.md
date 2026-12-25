# گزارش راستی‌آزمایی و ارزیابی مراحل ۴گانه (شاخه `staging/cache-cdn-v1`)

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
- پاک‌سازی انتخابی اتمیک بدون ری‌استارت: `POST /api/v1/dns/cache/flush` با بدنه `{"partition": "direct|direct_cdn|engine|negative|error|all"}`.

---

## مرحله ۲: Direct CDN (بدون پروکسی دانلود — Shadow ← پایلوت Xbox)

### ۱. تست‌های خودکار و بیلد
- `go test -count=1 -v ./internal/cdn/... ./internal/resolver/... ./internal/dnssrv/... ./internal/panel/... ./internal/store/... ./internal/engine/... ./internal/config/...` — **PASS**
  - `TestXboxPilotAvoidsBadIPUsesOnlyLegitimateRRsetAndRespectsShadow`: شبیه‌سازی کامل سناریوی واقعی Xbox (`92.223.97.79` Timeout در برابر `20.112.52.29` با `58.5 Mbps` و `0% stall`)، رد قطعی IP نامرتبط خارج از RRset، رد قطعی شواهد با `vantage="germany"`، حفظ زنجیره `CNAME`، حفظ `TTL <= 25s` (عدم افزایش اجباری)، عملکرد دقیق حالت `shadow` و حفظ `AAAA`/`HTTPS`/`SVCB` در پیش‌فرض.
  - `TestDNSSECSignedAnswerNeverMutatedAndEvidenceExpiryFallback`: عبور ۱۰۰٪ دست‌نخورده پاسخ امضاشده DNSSEC (`AD=true`, `RRSIG`) و بازگشت خودکار به DNS عادی پس از انقضای `EvidenceTTL`.
  - `TestBaselineMigrationsFreshAndUpgrade`: ارتقای سالم دیتابیس از `v2 -> v3 -> v4` (`cdn_profile`) بدون آسیب به گروه‌های موجود.
  - `TestRoutesAreDocumented` و `TestPanelCallsExist`: تایید کامل اندپوینت‌های جدید (`PUT /settings/cdn`, `GET /cdn/health`, `POST /cdn/probes/report`) و سازگاری فرانت‌اند.
- `cd web && npm run check && npm run build` — **PASS** (`8 pages`).
- `go build ./cmd/cdn-probe` (Windows) و `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./... && go build ./...` — **PASS**.

### ۲. سازگاری با سرویس‌های فعلی
- پروفایل نمونه `xbox-pilot` به‌صورت پیش‌فرض روی `rollout_mode: "off"` قرار دارد تا هیچ ترافیک موجودی تغییر نکند.
- گروه‌های `DIRECT_CDN` به‌صورت قطعی وارد `engine.Config.Groups` نمی‌شوند (`0 بایت` ترافیک روی پروکسی L7/L4) و در `api_overview.go` و `logs/query.go` به‌عنوان ترافیک `Direct` (غیرپروکسی) شمارش می‌شوند.
- کلید `groups.layer` با هر دو حالت قبلی `L7` (شامل `l7_ingress_ipv4`) و `L4` سازگاری کامل دارد.

### ۳. عملکرد (Performance)
- مسیر پاسخ DNS در `cdn.Selector.Resolve` کاملاً غیرمسدودشونده است (پروب واقعی دانلود و درصد توقف در ابزار جداگانه `cmd/cdn-probe` داخل شبکه مشتری اجرا و گزارش می‌شود).
- استفاده از `SafeCache` پارتیشن `direct_cdn` با `DisallowStale=true` و هیسترزیس ۲۰٪ مانع نوسان انتخاب IP بین درخواست‌های متوالی می‌شود.

### ۴. امنیت و حریم خصوصی
- **رد شواهد سرور خارج:** `IsForeignEgressVantage` هر گزارشی با `vantage` آلمان/خروجی پروکسی را با HTTP `400` رد می‌کند.
- **Strict RRset Provenance:** هیچ IP دستی یا خارج از RRset واقعی و منقضی‌نشده همان دامنه هرگز برگردانده نمی‌شود؛ IPهای خصوصی/Bogon حذف می‌شوند.
- **یکپارچگی DNSSEC و رکوردها:** پاسخ‌های دارای `RRSIG`/`AD` هرگز تغییر داده نمی‌شوند و `AAAA`/`HTTPS`/`SVCB` در پیش‌فرض حذف نمی‌گردند.
- **بدون داده شخصی:** گزارش‌های پروب و تصمیم‌های Shadow فاقد IP مشتری، URL خصوصی یا Credential هستند.

### ۵. مسیر Rollback
- تغییر فوری `rollout_mode` پروفایل به `"shadow"` یا `"off"` از طریق `PUT /api/v1/settings/cdn` (باعث Flush خودکار پارتیشن `direct_cdn` و بازگشت آنی به DNS عادی بدون ری‌استارت می‌شود).
- یا غیرفعال کردن فقط گروه `DIRECT_CDN` در پنل بدون اثر بر سایر گروه‌ها یا حذف فایل دانلود مشتری.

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
- **جداسازی کامل از Direct CDN:** جدول سلامت L7 منحصراً داخل موتور پروکسی است و هرگز با سلامت شبکه مشتری در Direct CDN ادغام نمی‌شود؛ در لاگ‌های فنی هیچ URL خصوصی یا Credential ثبت نمی‌گردد.

### ۵. مسیر Rollback
- بازگشت آنی بدون ری‌استارت به رفتار تک-IP سابق از طریق `PUT /api/v1/settings/dns` با `{"l7_failover": {"enabled": false}}` (فوراً به موتور محلی و نودها اعمال می‌شود).


