# راهنمای Supercell در DNSUI

## ۱. وضعیت فعلی (مرجع رسمی)

| مشخصه | مقدار |
|---|---|
| **آخرین بازبینی** | 2026-12-23 (`DNSUI v0.2.0-l7.1`) |
| **وضعیت** | **دائمی و فعال** (اجرای کلی ۳ بازی اصلی توسط کاربر تأیید شده؛ پینگ UDP خام مچ تابع مسیر ISP است) |
| **گروه ورود دقیق** | گروه `5` (`Supercell - TCP 9339`) — **قبل از گروه `2`** — `L4`، Pool `144.31.139.228`، `TCP 9339` |
| **گروه سازگاری** | گروه `2` (`game`) — **بعد از گروه `5`** — `L4`، Pool `144.31.139.228`، `TCP+UDP 2080` |
| **VPN / Kariz** | ندارد (تماماً با IPv4 آلمان و Smart DNS + L4) |
| **Snapshot مرجع** | [SUPERCELL-PANEL-SNAPSHOT.json](../snapshots/SUPERCELL-PANEL-SNAPSHOT.json) و [SUPERCELL-GAME-DOMAIN-RULES.txt](../snapshots/SUPERCELL-GAME-DOMAIN-RULES.txt) |

---

## ۲. قواعد، دامنه‌ها و استثناهای مستقیم

### ۲.۱ گروه `5` (`Supercell - TCP 9339`) — ۳ دامنه دقیق ورود
```text
game.brawlstarsgame.com
gamea.clashofclans.com
game.clashroyaleapp.com
```

### ۲.۲ گروه `2` (`game`) — ۲۳ قانون سازگاری
از فایل [SUPERCELL-GAME-DOMAIN-RULES.txt](../snapshots/SUPERCELL-GAME-DOMAIN-RULES.txt) استفاده شود (`geosite` خالی بماند). هرگز `geosite:supercell` یا `domain:supercell.com` اضافه نشود، زیرا ۱۷ استثنای مستقیم زیر را خراب می‌کند.

### ۲.۳ ۱۷ استثنای مستقیم (خارج از L4، پاسخ واقعی Upstream)
پاسخ اشتباه Pool به دامنه‌های HTTPS (روی پورت `2080`) باعث خطای ورود حساب، Friends خالی و توقف دانلود محتوا می‌شود:
- **Friends و Social:** `assets.social.supercell.com`, `sdk.social.supercell.com`
- **حساب و CDN حساب:** `id.supercell.com`, `cdn.id.supercell.com`
- **امنیت حساب:** `security.id.supercell.com`, `security-apac.id.supercell.com`, `security-eu.id.supercell.com`, `security-us.id.supercell.com`
- **Inbox:** `clashofclans.inbox.supercell.com`, `clash-static.inbox.supercell.com`
- **نسخه و محتوا:** `manifests.supercell.com`, `ingame-webviews.supercell.com`, `inventory.mtech.supercell.com`
- **فایل‌های Clash of Clans:** `game-assets.clashofclans.com`, `game-assets-2.clashofclans.com`
- **فایل‌ها و رویداد Clash Royale:** `event-assets.clashroyale.com`, `game-assets.clashroyaleapp.com`

---

## ۳. سطح تأیید بازی‌ها و مرز فنی

| بازی | دامنه ورود | وضعیت تأیید |
|---|---|---|
| **Brawl Stars** | `game.brawlstarsgame.com` | **تأیید شده** (ورود، اجرا، Friends؛ برخی مچ‌های UDP مستقیم پینگ بالاتر داشته‌اند) |
| **Clash of Clans** | `gamea.clashofclans.com` | **تأیید شده** (ورود، لودینگ، فایل‌ها، Inbox و manifests) |
| **Clash Royale** | `game.clashroyaleapp.com` | **تأیید شده** (ورود، حساب، Season، مچ؛ لگ کوتاه ابتدای بعضی مچ‌ها گزارش شده) |
| **Hay Day / Boom Beach / mo.co** | `game.haydaygame.com` / `game.boombeachgame.com` / `game.mocogame.com` | **تست فنی** (پاسخ TCP سرور؛ تست مستقل روی گوشی ثبت نشده است) |
| **Squad Busters** | `squadbusters.com` | متوقف‌شده (از 2026-12-14 قابل بازی نیست؛ قانون تاریخی) |
| **Merge Mansion** | نامشخص | **انجام نشده** (نیازمند بررسی مستقل) |

### محدودیت L4 فعلی (تک IPv4 عمومی)
با یک IPv4 عمومی مشترک (`144.31.139.228`) و پورت `9339` مشترک، نگاشت فعلی برای هر `(group, client)` فقط یک مقصد نگه می‌دارد؛ در لاگ مشاهده شد درخواست رویال و کلش با ۷ ثانیه فاصله `map` را بازنویسی کردند. تا پیش از پیاده‌سازی مرحله ۴ ([L4 Isolation در حالت `strict`](../ARCHITECTURE-ROADMAP-FA.md#۶-قرارداد-فنی-مرحله-۴-l4-isolation-strict-پیشفرض)) روی استخر چند-IP قابل‌مسیریابی، تست بازی‌ها باید به‌صورت ترتیبی و بدون اجرای همزمان چند بازی پشت یک IP انجام شود.

---

## ۴. بازسازی و بازگشت امن (Rollback)

1. پشتیبان از DB پنل بگیرید.
2. گروه `5` (`Supercell - TCP 9339`) را با ۳ دامنه دقیق و `TCP 9339` **بالاتر از گروه `2`** و گروه `2` (`game`) را با ۲۳ قانون [SUPERCELL-GAME-DOMAIN-RULES.txt](../snapshots/SUPERCELL-GAME-DOMAIN-RULES.txt) و `TCP+UDP 2080` روی `144.31.139.228` تنظیم کنید (`Whitelist` فعال).
3. بررسی خواندنی سرور:
   ```sh
   nft list chain ip dns-ui l4_pre
   nft list map ip dns-ui g5
   systemctl is-active dns-ui dns-ui-pilot
   ```
4. **بازگشت:** در صورت خرابی مشترک سه بازی، گروه `5` را موقتاً به دامنه تکی Brawl Stars برگردانید و به ۱۷ استثنای مستقیم تأییدشده دست نزنید. قانون MSS 1000 که در آزمایش موقت تست شده بود در پیکربندی نهایی وجود ندارد و نباید سراسری اعمال شود.

---

## ۵. تاریخچه عیب‌یابی و اندازه‌گیری‌ها

| علامت | علت شناسایی‌شده | راه‌حل ثبت‌شده |
|---|---|---|
| Brawl Try Again | پورت `2080` اشتباه بود؛ ورود روی `TCP 9339` | ایجاد گروه دقیق `9339` روی آلمان |
| Friends باز نمی‌شد | Social/ID به Pool `2080` می‌رفت | خروج ۴ دامنه Social/ID به مسیر مستقیم |
| CoC Loading / Update / Royale Season | `manifests`, `security.*`, `ingame-webviews`, `inventory`, فایل‌های بازی به `2080` می‌رفتند | افزودن مجموع ۱۷ استثنای مستقیم (تأییدشده بدون تطبیق در گروه ۲) |
| پینگ متغیر مچ Brawl/Royale | ترافیک مچ روی UDP/IP مستقیم (خارج از DNS) یا RTT مسیر ورود (`~163ms` به `us-west-2`) | حفظ `9339` و اندازه‌گیری واقعی مچ با PCAPdroid (فقط متادیتا، بدون TLS decrypt) پیش از هر تغییر جدید |

- جزئیات مقایسه DNS و Unbound در [گزارش کش گیمینگ](../GAMING-CACHE-FA.md) ثبت شده است.
- منابع رسمی: https://supercell.com/en/games/ · https://supercell.com/en/our-domains/ · https://github.com/v2fly/domain-list-community/blob/master/data/supercell
