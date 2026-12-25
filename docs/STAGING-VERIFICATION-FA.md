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
