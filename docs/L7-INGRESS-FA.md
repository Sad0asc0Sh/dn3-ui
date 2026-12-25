# راهنمای یکپارچه DNSUI L7 Ingress (مسیر ایران به آلمان)

**آخرین یکپارچه‌سازی:** 2026-12-25 | **نسخه مستقر:** `v0.2.0-l7.1` (کامیت `2a3158d` + `dnsui-l7-ingress.patch`)  
**وضعیت مستقر:** **فعال در تولید روی IP مشترک ایران (`87.107.128.233`)** با HAProxy + Kariz (reverse TCPMux) برای گروه‌های دائمی YouTube (۳)، X (۸)، Telegram Web (۹) و Instagram (۱۰) — مجموع **`251` قانون allowlist** در HAProxy.

> این سند جایگزین یکپارچه و به‌روز دو فایل قبلی `README-L7-SHARED-IP-FA.md` (معماری مستقر فعلی) و `README-L7-FA.md` (طرح پایه و الگوی IP اختصاصی) است.

---

## ۱. معماری مستقر فعلی (IP مشترک ایران با HAProxy + Nginx)

```text
مشتری (DoT/DoH -> dns.dgkkala1.ir در آلمان)
  ├── دامنه عضو گروه L7 ایران => پاسخ A = 87.107.128.233 (AAAA/HTTPS/SVCB خالی)
  └── اتصال HTTP/80 یا HTTPS/443 به 87.107.128.233 (eth0 ایران)
        └── nftables (dnsui_l7_edge_route) -> HAProxy (18080 HTTP / 18444 TLS SNI، بدون MITM)
              ├── منطبق با 251 قانون /etc/haproxy/dnsui-l7-domains.regex:
              │     HAProxy هدر PROXY v2 می‌سازد -> Kariz entry (18480 / 18443، proxy_protocol خاموش!)
              │       ==[ reverse TCPMux، Balanced، 4 اتصال Mux، پورت 31800 ]==>
              │     Kariz exit آلمان -> DNSUI loopback (127.0.0.1:19480 / 19443)
              │     DNSUI IP واقعی مشتری را از PROXY v2 می‌خواند، Whitelist/گروه/سهمیه را چک می‌کند -> مقصد واقعی
              └── سایر دامنه‌ها (سایت‌های محلی):
                    Nginx محلی ایران روی 127.0.0.1:14080 / 14443 (با حفظ IP واقعی بازدیدکنندگان)
```

### نکات حیاتی پیکربندی مستقر
- **جلوگیری از درج دوباره هدر PROXY v2:** در معماری IP مشترک ایران، **HAProxy** هدر `PROXY protocol v2` را تولید می‌کند؛ بنابراین در تنظیمات `/etc/kariz/dnsui-l7.toml` گزینه `proxy_protocol` روی هر دو forward (`18443 -> 19443` و `18480 -> 19480`) باید **خاموش** باشد.
- **پیکربندی Kariz مستقر:** تونل `dnsui-l7` به‌صورت `reverse TCPMux`، پروفایل `Balanced`، **`4` اتصال Mux**، پورت `31800`. محافظ پورت فقط اجازه اتصال به `31800` از آلمان (`144.31.139.228`) و پورت‌های forward از loopback را می‌دهد.
- **امنیت DNSUI (`proxy_v2.go`):** شنونده‌های `19443/19480` فقط روی `127.0.0.1` گوش می‌دهند؛ پورت‌های عمومی `80/443` هرگز PROXY v2 را نمی‌پذیرند. فعال بودن `Whitelist` برای گروه‌های Ingress اجباری است و مجوز مشتری هم هنگام اتصال و هم در حین انتقال داده (`pipe`) بررسی می‌شود.
- **گروه‌های دائمی فعال روی `87.107.128.233` (مجموع `251` قانون در `/etc/haproxy/dnsui-l7-domains.regex`):**
  - گروه `3` (`YouTube via Iran`): `180` قانون (`179` قاعده `geosite:youtube` + `googleads.g.doubleclick.net`)
  - گروه `8` (`X Twitter via Iran`): `16` دامنه دقیق (شامل ۳ دامنه Live)
  - گروه `9` (`Telegram Web - L7 Germany Pilot`، دائمی): `33` دامنه دقیق (Web A/K و WebSocket)
  - گروه `10` (`Instagram via Iran`): `22` قانون (`21` دامنه دقیق + `1` regex محدود `scontent-*`)
- **مسیرهای کلیدی سرور ایران:**
  - `/etc/haproxy/haproxy.cfg` و `/etc/haproxy/dnsui-l7-domains.regex`
  - `/etc/haproxy/dnsui-l7-edge-guard.nft` و `/etc/haproxy/dnsui-l7-edge-route.nft`
  - سرویس‌ها: `nginx`, `haproxy`, `kariz@dnsui-l7`, `dnsui-l7-edge-route`, `dnsui-l7-edge-guard`, `dnsui-l7-port-guard`
  - پشتیبان اولیه پیش از استقرار: `/root/dnsui-l7-edge-20261223`

---

## ۲. بررسی سلامت، افزودن گروه جدید و بازگشت امن

### دستورات بررسی سلامت (فقط خواندنی)
```bash
# روی سرور ایران:
systemctl is-active nginx haproxy kariz@dnsui-l7 dnsui-l7-edge-route dnsui-l7-edge-guard dnsui-l7-port-guard
nginx -t
haproxy -c -f /etc/haproxy/haproxy.cfg
nft list table ip dnsui_l7_edge_route
wc -l /etc/haproxy/dnsui-l7-domains.regex   # انتظار: 251 قانون دائمی

# روی سرور آلمان:
systemctl is-active dns-ui-pilot kariz@dnsui-l7
ss -lnt | grep -E ':(19443|19480)\b'
```

### افزودن گروه L7 جدید روی IP مشترک ایران
1. ابتدا در پنل DNSUI گروه L7 با `Forward to: Direct (this server)` و `L7 ingress IPv4: 87.107.128.233` و فقط دامنه‌های دقیق ساخته شود (ابتدا در حالت پایلوت محدود به اشتراک تست).
2. در سرور ایران، از `/etc/haproxy/dnsui-l7-domains.regex` و `haproxy.cfg` پشتیبان تاریخ‌دار تهیه شود؛ دامنه‌های دقیق را اضافه کرده، با `haproxy -c -f /etc/haproxy/haproxy.cfg` اعتبارسنجی و سپس فقط `systemctl reload haproxy` اجرا شود (نه restart).
3. پس از هر به‌روزرسانی `geosite.dat`، تطابق قواعد HAProxy با دامنه‌های گروه بررسی شود (همگام‌سازی خودکار فعلاً پیاده‌سازی نشده است).

### بازگشت امن (Rollback)
- **بازگشت یک سرویس خاص:** ابتدا فقط همان گروه را در پنل DNSUI غیرفعال کرده (یا `L7 ingress IPv4` را خالی کنید)؛ سپس **تنها خطوط همان سرویس** را پس از بررسی `diff` از `/etc/haproxy/dnsui-l7-domains.regex` حذف، با `haproxy -c` اعتبارسنجی و `reload` کنید (کل فایل پشتیبان قدیمی را بدون بررسی تغییرات بعدی بازنویسی نکنید).
- **توقف اضطراری کل مسیر ورودی ایران بدون قطع Nginx:**
  ```bash
  systemctl stop dnsui-l7-edge-route.service
  ```
  با توقف این سرویس، پورت‌های عمومی `80/443` مستقیماً به Nginx تحویل داده می‌شوند و به جدول‌های دیگر nftables یا تونل `iran-german` دست زده نمی‌شود.

---

## ۳. الگوی جایگزین: IP اختصاصی بدون HAProxy (مرجع فایل‌های `deployment-l7/`)

اگر در آینده یک IPv4 عمومی اختصاصی برای ورودی ایران تخصیص داده شود (جدا از IP سرور Nginx)، می‌توان بدون HAProxy ترافیک `80/443` آن IP اختصاصی را مستقیماً به Kariz هدایت کرد:
- فایل‌های نمونه در پوشه [deployment-l7/](../deployment-l7/):
  - [50-l7-ingress.conf.example](../deployment-l7/50-l7-ingress.conf.example) — متغیرهای محیطی systemd روی سرور آلمان (`DNS_UI_L7_PROXY_INGRESS_IPV4`, `19443`, `19480`).
  - [kariz-entry.toml.example](../deployment-l7/kariz-entry.toml.example) و [kariz-exit.toml.example](../deployment-l7/kariz-exit.toml.example) — **توجه:** در این نمونه، `proxy_protocol = "v2"` در Kariz روشن است چون HAProxy در میان نیست؛ در معماری IP مشترک با HAProxy این گزینه باید خاموش بماند.
  - [dnsui-l7-ingress.nft.example](../deployment-l7/dnsui-l7-ingress.nft.example) — الگوی فایروال و DNAT صرفاً برای IP اختصاصی.

---

## ۴. اطلاعات خط مبنای باینری `v0.2.0-l7.1` و بازتولید

| مشخصه | مقدار |
|---|---|
| کامیت مبنا (`Sir-MmD/dns-ui`) | `2a3158daadc24a73cad305d4838ecd2f6ae2edc0` (`v0.2.0`) |
| نسخه سفارشی مستقر | `v0.2.0-l7.1` (Linux `amd64`، Go `1.27.4`، Geo `202612222203`) |
| سرور آلمان | `144.31.139.228` (`dns-ui-pilot`) |
| سرور ورودی ایران | `87.107.128.233` (مشترک با Nginx + HAProxy) |
| سرور تست ایران (غیرقابل اتکا در بررسی ۲۳ دسامبر) | `194.62.43.145` (SSH handshake timeout داشت) |
| SHA-256 باینری `v0.2.0-l7.1` | `17cc1eb79dccb4c6d1b904e4a9b51d88466c301147d7c98e579d46f020c1c509` |
| SHA-256 آرشیو کاندید | `c528ad46e609a18fd56c007b52318bfb556dff735f692cbff2724135774e6fab` |

> **هشدار آپدیت خودکار:** از به‌روزرسانی خودکار باینری به انتشار خام Upstream که پچ `l7_ingress_ipv4` را حذف می‌کند خودداری شود.

### دستور بازتولید روی لینوکس (در محیط Staging)
```bash
git checkout staging/cache-cdn-v1
(cd web && npm ci && npm run check && npm run build)
go test -race -p 4 ./...
bash build.sh
```
