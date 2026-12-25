# راهنمای Riot Client و VALORANT در DNSUI

## ۱. وضعیت فعلی (مرجع رسمی)

| مشخصه | مقدار |
|---|---|
| **آخرین بازبینی** | 2026-12-24 21:13 UTC (`DNSUI v0.2.0-l7.1`) |
| **وضعیت کلی** | **گروه ۱۱ دائمی و فعال** (ویدیوی لانچر تأیید شد)؛ **گروه ۶ و ۷ پایلوت فعال** (ورود لانچر و Chat تأیید شدند؛ خطای `PAS HTTP 404` محصول VALORANT و پینگ داخل مچ هنوز باز هستند) |
| **گروه `6` (`Riot Auth`)** | فعال — `L7` مستقیم آلمان (`node_id=1`, `l7_ingress_ipv4=""`) — ۲ دامنه دقیق |
| **گروه `7` (`Riot Friends`)** | فعال — `L4` روی `node_id=2`, Pool `144.31.139.228`, `TCP 5223` — ۱ دامنه دقیق |
| **گروه `11` (`Riot Launcher CDN`)** | **دائمی و فعال** — `L7` مستقیم آلمان (`node_id=1`, `l7_ingress_ipv4=""`) — ۱ دامنه دقیق |
| **Whitelist / امنیت** | فعال؛ بدون تغییر Vanguard، بدون VPN و بدون تضعیف TLS |
| **Snapshot مرجع** | [RIOT-PANEL-SNAPSHOT.json](../snapshots/RIOT-PANEL-SNAPSHOT.json) |

---

## ۲. ساختار قواعد فعال و تفکیک مسیرها

| بخش / گروه | Layer و مسیر | دامنه‌های دقیق | پورت | وضعیت تأیید |
|---|---|---|---|---|
| **Riot Auth (`ID 6`)** | `L7` مستقیم آلمان (`node=1`، ingress خالی) | `auth.riotgames.com` | `HTTPS:443` | **تأیید شده** (ورود به لانچر) |
| **Riot Auth (`ID 6`)** | `L7` مستقیم آلمان (`node=1`، ingress خالی) | `riot-geo.pas.si.riotgames.com` | `HTTPS:443` | **تست فنی** (TLS معتبر؛ `/pas/v1/product/valorant` همچنان HTTP 404 دارد) |
| **Riot Friends (`ID 7`)** | `L4` (`node=2`, Pool `144.31.139.228`) | `euw1.chat.si.riotgames.com` | `TCP:5223` | **تأیید شده** (Chat `CONNECTED`) |
| **Riot Launcher CDN (`ID 11`)** | `L7` مستقیم آلمان (`node=1`، ingress خالی) | `valorant.secure.dyn.riotcdn.net` | `HTTPS:443` | **تأیید شده (دائمی)** — ویدیوی پس‌زمینه لانچر (`val-rc-hero.webm`) |
| **Account Recovery** | مستقیم (DNS عادی، بدون گروه) | `recovery.riotgames.com`, `lolstatic-a.akamaihd.net`, `cmp.osano.com` | `HTTPS:443` | **تأیید شده** (صفحه بازیابی با Hard Refresh کامل لود شد) |
| **Launcher API / CDN آپدیت بازی** | مستقیم (DNS عادی، بدون گروه) | `authenticate.riotgames.com`, `entitlements.auth.riotgames.com`, `clientconfig.rpg.riotgames.com`, `eu.edge.rms.si.riotgames.com`, `riot-client.secure.dyn.riotcdn.net`, `content.publishing.riotgames.com` | `HTTPS:443` | **تست فنی** (عملکرد دانلود حجیم بازی هنوز سنجیده نشده) |
| **Gameplay / Voice** | مستقیم (بدون Rule حدسی) | دیتاسنترهای shard حساب | مطابق پروتکل | **انجام نشده** (تست داخل مچ انجام نشده) |

> پورت `TCP 5223` با پورت‌های `9339` و `2080` سوپرسل برخورد ندارد. دامنه Chat فقط `euw1` به‌صورت exact است و مناطق دیگر بدون مشاهده در لاگ اضافه نمی‌شوند.

---

## ۳. شواهد فنی و نکات مرتبط با مرحله ۳ (`L7 Failover`)

- **Auth (`auth.riotgames.com`):** از دو IP اصلی (`104.16.119.50` و `104.16.120.50`) روی اتصال مشتری اولی ۳/۳ موفق و دومی ۰/۳ (TLS Timeout) بود؛ از آلمان هر دو سالم بودند. این نمونه یکی از سرویس‌های کلیدی برای آزمون بازگشت مرحله ۳ ([L7 Failover](../ARCHITECTURE-ROADMAP-FA.md#۵-قرارداد-فنی-مرحله-۳-l7-failover-فقط-پیش-از-ارسال-داده)) است.
- **Chat (`TCP 5223`):** مستقیم از ویندوز ۰/۳ TLS؛ از آلمان ۳/۳ TLS1.2 معتبر؛ از مسیر L4 ویندوز ۳/۳ TLS (`304–501ms`) و لاگ کلاینت `CONNECTED`.
- **Launch (`VALORANT failed to launch`):** تمام درخواست‌های PAS به‌جز `/pas/v1/product/valorant` (HTTP 404) موفق بودند؛ علت محصول/حساب سمت Riot هنوز قطعی نشده و به Vanguard دست زده نشده است.
- **Launcher Video (`valorant.secure.dyn.riotcdn.net`):** در تست مستقیم ویندوز TTFB `0.331–0.367s` و از آلمان `0.024–0.041s` بود. پس از آزمون ۳۰ دقیقه‌ای گروه ۱۱ (21:10 UTC) و تأیید کاربر، در `21:13 UTC` دائمی شد (`HEAD 3/3 HTTP 200`، TTFB `0.287–0.480s`).

---

## ۴. بازسازی و بازگشت امن (Rollback)

1. در پنل، گروه `6` (`L7` مستقیم آلمان)، گروه `7` (`L4`, `TCP 5223`, Pool `144.31.139.228` پس از تایید `No collisions`) و گروه `11` (`L7` مستقیم آلمان، فقط `valorant.secure.dyn.riotcdn.net`) را دقیقاً مطابق جدول بخش ۲ تنظیم کنید (`Whitelist` فعال).
2. **بازگشت مستقل هر بخش:**
   - برای بازگشت ویدیوی لانچر: فقط گروه `11` را Disable کنید.
   - برای بازگشت Friends: فقط گروه `7` را Disable کنید.
   - برای بازگشت PAS: فقط `riot-geo.pas.si.riotgames.com` را از گروه `6` حذف کنید.
3. برای مرحله بعدی تست مچ: در `Custom Game` دو دیتاسنتر کم‌پینگ را هرکدام ۲ دقیقه تست کرده و `Network RTT`، `RTT Jitter` و `Packet Loss` را ثبت کنید.

---

## ۵. منابع رسمی

- https://support.riotgames.com/en-us/valorant/support-tools/server-select
- https://support.riotgames.com/en-us/valorant/support-tools/how-to-set-up-port-forwarding/
- https://playvalorant.com/en-gb/news/game-updates/valorant-game-and-network-instability-basics/
- https://support.riotgames.com/en-us/riot/account/error-failed-to-launch-something-unusual-happened
- https://support.riotgames.com/en-us/riot/performance/gathering-logs-riot-repair-tool-rrt
- https://support.riotgames.com/en-us/riot/account/update-region-of-residence-on-a-riot-account
