# راهنمای انتشار نسخه و آپدیت از داخل پنل DNS-UI (`v0.2.0-l7.1` -> `v0.3.0`+)

> **اصلاحیه v0.4.3 (2026-12-25):** مرحله آزمایشی Direct CDN به‌دلیل عدم اثبات بهبود دانلود از سورس، API، پنل و ابزار پروب حذف شد. مسیر عادی DNS و گروه‌های L4/L7 مستقل حفظ شدند. [گزارش بازگردانی](ROLLBACK-DIRECT-CDN-FA.md).


## ۱. چرا نسخه فعلی `v0.2.0-l7.1` فعلاً آپدیت `Sad0asc0Sh/dn3-ui` را در پنل نمی‌بیند؟

در باینری مستقر `v0.2.0-l7.1` (کامیت `2a3158d` به‌همراه پچ L7)، آدرس مخزن آپدیت به‌صورت ثابت داخل کد کامپایل شده است:

```go
const releasesAPI = "https://api.github.com/repos/Sir-MmD/dns-ui/releases/latest"
```

بنابراین:
1. پنل فعلی `v0.2.0-l7.1` هر بار که دکمه **Check for updates** را می‌زنید فقط مخزن بالادستی `Sir-MmD/dns-ui` را چک می‌کند و اصلاً مخزن `Sad0asc0Sh/dn3-ui` را نمی‌بیند.
2. **هشدار:** اگر مخزن بالادستی `Sir-MmD/dns-ui` نسخه جدید بدهد و روی `v0.2.0-l7.1` آپدیت را بزنید، پچ L7 Ingress (`l7_ingress_ipv4`) و هر ۴ مرحله توسعه جدید پاک می‌شوند.
3. در نسخه **`v0.3.0`** (شاخه `staging/cache-cdn-v1`)، خودآپدیتر پنل، اسکریپت‌های نود، `install.sh` و `build.sh` به مخزن **`Sad0asc0Sh/dn3-ui`** متصل شده‌اند (با امکان تغییر اختیاری از طریق متغیر محیطی `DNS_UI_UPDATE_REPO`) و مقایسه نسخه‌های پسونددار (`v0.3.0 > v0.2.0-l7.1`، `v0.3.0-l7.2 > v0.3.0-l7.1`) اصلاح شده است.

> **نتیجه:** تنها **یک بار** نیاز به انتقال دستی/بوت‌استرپ از `v0.2.0-l7.1` به `v0.3.0` است (ابتدا در محیط Staging و سپس پس از تأیید در Production). از `v0.3.0` به بعد، تمام نسخه‌های بعدی (`v0.3.1`، `v0.3.0-l7.2` و ...) **مستقیماً از داخل پنل (`Settings > Update`)** دانلود، با `sha256sums.txt` راستی‌آزمایی، بکاپ‌گیری و نصب می‌شوند.

---

## ۲. انتشار Release `v0.3.0` روی GitHub (`Sad0asc0Sh/dn3-ui`)

تگ `v0.3.0` روی شاخه `staging/cache-cdn-v1` (بدون دست زدن به `main`) به مخزن پوش شده است و فایل‌های آماده بیلدشده در پوشه `dist/` قرار دارند:
- `dist/dns-ui-linux-amd64`
- `dist/dns-ui-linux-arm64`
- `dist/cdn-probe-linux-amd64`
- `dist/cdn-probe-windows-amd64.exe`
- `dist/sha256sums.txt`

### روش فوری (در رابط وب GitHub — کمتر از ۱ دقیقه)
1. وارد آدرس `https://github.com/Sad0asc0Sh/dn3-ui/releases/new` شوید.
2. در قسمت **Choose a tag** تگ **`v0.3.0`** را انتخاب کنید.
3. عنوان را `DNS-UI v0.3.0` بگذارید و هر فایل مطابق نسخه موردنظر از پوشه `dist/` را ضمیمه (Attach) کنید.
4. تیک **Set as the latest release** فعال باشد (تیک `pre-release` خاموش باشد تا API `/releases/latest` پنل آن را ببیند) و روی **Publish release** کلیک کنید.

### روش خودکار برای نسخه‌های آینده (GitHub Actions)
توکن فعلی گیت فقط دسترسی `repo` داشت (بدون دسترسی `workflow`)، بنابراین فایل workflow به‌صورت الگو در [release-workflow.yml.example](release-workflow.yml.example) ذخیره شده است. اگر یک‌بار محتوای آن را از طریق رابط وب GitHub در مسیر `.github/workflows/release.yml` ذخیره کنید، از آن به بعد با هر `git tag v0.3.1 && git push origin v0.3.1` فایل‌های باینری و `sha256sums.txt` به‌صورت خودکار ساخته و در GitHub Releases منتشر می‌شوند و پنل شما آن‌ها را در **Settings > Update** می‌بیند.

---

## ۳. انتقال یک‌باره از `v0.2.0-l7.1` به `v0.3.0` (ایمن و قابل بازگشت)

> **توصیه اکید:** ابتدا روی سرور **Staging** اجرا و تست کنید؛ سپس در صورت رضایت روی سرور اصلی انجام دهید. از اجرای مستقیم `install.sh` روی سروری که سرویس آن `dns-ui-pilot` است خودداری کنید (چون `install.sh` همیشه سرویس `dns-ui.service` و مسیر `/usr/local/bin/dns-ui` را هدف می‌گیرد).

### گام ۱: بررسی مسیر دقیق باینری و دیتابیس سرویس فعال (فقط خواندنی)
```bash
# نام سرویس فعال را جایگزین کنید (مثلاً dns-ui-pilot یا dns-ui)
SVC=dns-ui-pilot
systemctl show -p ExecStart -p Environment -p EnvironmentFiles "$SVC"
```
فرض می‌کنیم مسیر باینری در `ExecStart` مقدار `BIN` (مثلاً `/opt/dns-ui-pilot/dns-ui` یا `/usr/local/bin/dns-ui`) و پوشه داده `DIR` (مثلاً `/etc/dns-ui` یا مسیر `-dir`) باشد.

### گام ۲: تهیه بکاپ کامل پیش از جایگزینی
```bash
TS=$(date +%Y%m%d-%H%M%S)
SVC=dns-ui-pilot
BIN=/usr/local/bin/dns-ui   # مطابق خروجی ExecStart گام ۱ اصلاح شود
DIR=/etc/dns-ui             # مطابق مسیر دیتابیس واقعی اصلاح شود

cp -a "$BIN" "${BIN}.v0.2.0-l7.1.bak.${TS}"
cp -a "${DIR}/dns-ui.db" "${DIR}/dns-ui.db.bak.${TS}"
```

### گام ۳: دانلود (یا کپی از `dist/`)، راستی‌آزمایی SHA-256 و جایگزینی اتمیک
اگر Release `v0.3.0` روی GitHub منتشر شده است:
```bash
ARCH=amd64   # یا arm64
BASE="https://github.com/Sad0asc0Sh/dn3-ui/releases/download/v0.3.0"
curl -fsSL "$BASE/dns-ui-linux-${ARCH}" -o "${BIN}.new"
curl -fsSL "$BASE/sha256sums.txt" -o /tmp/dns-ui-sha256sums.txt
WANT=$(awk -v f="dns-ui-linux-${ARCH}" '$2 == f || $2 == "*" f { print $1 }' /tmp/dns-ui-sha256sums.txt)
GOT=$(sha256sum "${BIN}.new" | awk '{ print $1 }')
test -n "$WANT" && test "$WANT" = "$GOT"
chmod 755 "${BIN}.new"
"${BIN}.new" version   # باید v0.3.0 را چاپ کند

systemctl stop "$SVC"
mv -f "${BIN}.new" "$BIN"
systemctl start "$SVC"
systemctl is-active "$SVC"
"$BIN" version
```
*(اگر می‌خواهید فایل محلی `dist/dns-ui-linux-amd64` را مستقیماً با `scp` منتقل کنید، کافی است آن را در `${BIN}.new` کپی کرده، SHA-256 آن را با `dist/sha256sums.txt` تطبیق دهید و ۳ خط آخر را اجرا کنید.)*

### گام ۴: تأیید آپدیت از داخل پنل برای نسخه‌های بعدی
پس از بالا آمدن `v0.3.0`:
1. در پنل وارد **Settings > Update** شوید و روی **Check** کلیک کنید.
2. نسخه نصب‌شده **`v0.3.0`** نمایش داده می‌شود و پنل مستقیماً به `Sad0asc0Sh/dn3-ui` متصل است.
3. از این لحظه، هر نسخه جدیدی که در `Sad0asc0Sh/dn3-ui/releases` منتشر شود (مثلاً `v0.3.1` یا `v0.3.0-l7.2`)، بلافاصله در **Settings > Update** ظاهر می‌شود و دکمه **Update now** خودکار بکاپ می‌گیرد، SHA-256 را چک می‌کند، همان باینری `SVC` را تعویض می‌کند و سرویس (و نودها در صورت فعال بودن `nodes_too`) را ری‌استارت می‌کند.

### بازگشت فوری (Rollback در کمتر از ۱۰ ثانیه)
```bash
systemctl stop "$SVC"
cp -a "${BIN}.v0.2.0-l7.1.bak.${TS}" "$BIN"
cp -a "${DIR}/dns-ui.db.bak.${TS}" "${DIR}/dns-ui.db"
systemctl start "$SVC"
```
