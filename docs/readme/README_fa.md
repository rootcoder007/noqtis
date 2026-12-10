# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="نشان شش‌ضلعی NOQTIS" />

<div align="center">

[![Website](https://img.shields.io/badge/website-noqtis.dev-12706b)](https://noqtis.dev/)
[![ci](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/ci.yml)
[![coverage](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/cov.yml)
[![R-CMD-check](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/r.yml)
[![fuzz](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/fuzz.yml)
[![docs](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml/badge.svg)](https://github.com/rootcoder007/noqtis/actions/workflows/docs.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16049/badge)](https://www.bestpractices.dev/projects/16049)
[![Release](https://img.shields.io/github/v/release/rootcoder007/noqtis?label=release&color=2ea44f)](https://github.com/rootcoder007/noqtis/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/noqtis?label=PyPI&color=3775a9)](https://pypi.org/project/noqtis/)
[![npm](https://img.shields.io/npm/v/noqtis?label=npm&color=cb3837)](https://www.npmjs.com/package/noqtis)
[![crates.io](https://img.shields.io/crates/v/noqtis?label=crates.io&color=f0b400)](https://crates.io/crates/noqtis)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.rootcoder007/noqtis?label=Maven%20Central&color=6f42c1)](https://central.sonatype.com/artifact/io.github.rootcoder007/noqtis)
[![Go Reference](https://pkg.go.dev/badge/github.com/rootcoder007/noqtis/bindings/go.svg)](https://pkg.go.dev/github.com/rootcoder007/noqtis/bindings/go)
[![r-universe](https://rootcoder007.r-universe.dev/badges/noqtis)](https://rootcoder007.r-universe.dev/noqtis)
[![COPR](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fcopr.fedorainfracloud.org%2Fapi_3%2Fpackage%2F%3Fownername%3Drootcoder007%26projectname%3Dnoqtis%26packagename%3Dnoqtis%26with_latest_build%3Dtrue&query=%24.builds.latest.state&label=COPR%20build&color=2ea44f)](https://copr.fedorainfracloud.org/coprs/rootcoder007/noqtis/)
[![OBS](https://build.opensuse.org/projects/home:rootcoder007/packages/noqtis/badge.svg?type=default)](https://build.opensuse.org/package/show/home:rootcoder007/noqtis)

<div align="center">

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · **فارسی** · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>ممکن است این ترجمه از README انگلیسی عقب باشد؛ نسخهٔ انگلیسی معتبر است.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) دقیقاً همان فایل‌هایی را که پشت یک نتیجه‌اند با امضایی
پساکوانتومی مهر می‌کند تا هر کسی بتواند بعداً، به‌صورت آفلاین، بررسی کند که
چیزی تغییر نکرده است — یا دقیقاً ببیند چه چیزی تغییر کرده است.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS در یک دقیقه و نیم: ساختن کلید، ثابت کردن طرحوارهٔ یک جدول، مهر کردن یک پوشه، بررسی آن، تغییر یک فایل، شکست بررسی، سپس جدولی که دیگر با طرحواره‌اش جور نیست؛ سپس گزارشی که برای دو نفر مهر و امضا شده، کلیدی که در انبار کلیدها نگه داشته شده، نامهٔ امضاشده و یک امضای OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

یک پوشهٔ مهرشده (کپسول، به انگلیسی capsule) فهرستی (manifest) از همهٔ
فایل‌ها و امضایی روی آن را با خود دارد، بنابراین بررسی هر فایلی را که
تغییر کرده، اضافه یا حذف شده باشد پیدا می‌کند و نشان می‌دهد کدام کلید آن را
مهر کرده است. NOQTIS یک کتابخانهٔ C11 بدون هیچ وابستگی، به‌همراه یک ابزار
خط فرمان است. ML-DSA (FIPS 204)، SLH-DSA (FIPS 205)، ML-KEM (FIPS 203)،
SHA-2 و SHA-3 را پیاده‌سازی می‌کند که بایت‌به‌بایت با بردارهای آزمون NIST
یکسان‌اند، و نیز HQC (آزمایشی، منطبق با فایل‌های پاسخ معلوم مرجع آن). برای
کپسوله‌سازی کلید روی مشبکه‌های (lattice) ساده و بی‌ساختار، FrodoKEM را دارد
(ISO/IEC 18033-2 Amd 2، هر دوازده مجموعهٔ پارامتر، همهٔ پاسخ‌های معلوم
مرجع)، و نیز ترکیبی‌های X-Wing (X25519 با ML-KEM-768) و X25519 یا X448 با
FrodoKEM. [راهنمای KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) می‌گوید کدام را انتخاب
کنید. برای Python، JavaScript، R، Rust، Go و Java اتصال (binding) دارد.

## چه ادعا، آزموده و ممیزی شده است

رمزنگاری در NOQTIS کد C خود آن است که برای همین پروژه نوشته شده است. کار را
به OpenSSL، liboqs یا هیچ کتابخانهٔ دیگری نمی‌سپارد.

هر push بردارهای ACVP مؤسسهٔ NIST و بردارهای Project Wycheproof را روی هر
الگوریتم اجرا می‌کند؛ شمارش‌ها در
[صفحهٔ امنیت](https://noqtis.dev/security/#test-vectors) آمده است و
`ctest --test-dir build` همان آزمون‌ها را روی رایانهٔ شما اجرا می‌کند (ببینید
[ساخت](#build)). انطباق با بردارها اعتبارسنجی FIPS نیست: NOQTIS گواهی
CAVP یا CMVP ندارد. همان CI، NOQTIS را با OpenSSL 3.5 روی ورودی‌های یکسان
مقایسه می‌کند، خودِ apt و dnf را روی مخزن‌هایی که NOQTIS امضا کرده اجرا
می‌کند (Ubuntu 24.04، Debian 12، 13 و sid، و rpm فدورا روی rpm-sequoia؛
نتایج در
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)
است)، commitها و tagهای git را از طریق `noqtis gpg` امضا و تأیید می‌کند، و
بایگانی‌های انتشار لینوکس را بار دوم روی یک runner تازه می‌سازد و اگر دو
ساخت حتی در یک بایت متفاوت باشند شکست می‌خورد.

دو نوع اثبات بخش‌هایی از کد را پوشش می‌دهند.
[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) نشان می‌دهد که تجزیه‌گرهای بایت‌های غیرقابل‌اعتماد
(DER، base64، JSON) برای هر ورودی تا اندازه‌ای اعلام‌شده در محدوده می‌مانند و
هرگز سرریز نمی‌کنند. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) حسابی را که کد C به آن
تکیه دارد اثبات می‌کند: کاهش‌ها، گردکردن‌ها، NTT و رمزگذاری‌ها. هیچ‌کدام اثبات
کل برنامهٔ C نیست و README هر کدام می‌گوید اثبات‌هایش کجا متوقف می‌شوند.

هنوز هیچ‌کس خارج از پروژه کد را ممیزی نکرده است.
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) نخستین دامنهٔ محدود را برای یک
ممیزی مستقل تعیین می‌کند: تجزیهٔ فایل‌های کلید و رکوردهای مهرشده، هویت
الگوریتم و ورودی نادرست‌شکل، با روشی منتشرشده و نمونهٔ بازتولید برای هر
یافته.

برای گزارش محرمانهٔ یک آسیب‌پذیری، [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md) را ببینید.

## حفاظت‌ها

آنچه NOQTIS به‌طور پیش‌فرض انجام می‌دهد و OpenSSL 4.1.1، wolfSSL 5.9.4 و
liboqs 0.16.0 انجام نمی‌دهند، که هر مورد در کد منبع آن‌ها بررسی شده است
([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) کل جدول و منبع هر خانه را دارد؛
هیچ‌کس خارج از پروژه آن را بازبینی نکرده است):

| به‌طور پیش‌فرض | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| کپسول‌گشایی ML-KEM و امضای ML-DSA با پوشاندن (masking، مرتبهٔ اول) | بله | خیر | خیر | خیر |
| تأیید هر امضا پیش از بازگرداندن آن (بررسی خطا، fault check) | بله | خیر | اختیاری، جزئی | خیر |
| بررسی زمان ثابت (valgrind) و dudect در CI | هر push | valgrind روزانه | یافت نشد | valgrind هفتگی |
| KEMها و امضاهای ترکیبی و پروفایل سه‌بخشی | بله | KEM ترکیبی برای TLS | KEM ترکیبی برای TLS | خیر |

این حفاظت‌ها هزینهٔ زمانی دارند: روی یک دستگاه x86-64، پیش از پوشاندن
سریع‌تر و کد برداری نسخهٔ 0.3.0، کپسول‌گشایی ML-KEM-768 با پوشاندن حدود 18
برابر کندتر از بدون پوشاندن اجرا می‌شد، و امضای ML-DSA-44 با پوشاندن و بررسی
حدود 10 برابر کندتر از بدون هیچ‌کدام.
[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) می‌گوید چرا، از آن زمان چه تغییر کرده، و چگونه
جدول را در کنار کتابخانه‌های دیگر به دست آورید، و `noqtis speed` سرعت noqtis
را روی رایانهٔ شما اندازه می‌گیرد. کد ML-KEM و ML-DSA که liboqs عرضه می‌کند
اثبات‌های ماشینی‌وارسی‌شده دارد (CBMC روی تمام کد C آن، HOL Light برای کد
اسمبلی آن) که NOQTIS ندارد.

## پایداری API و ABI

0.3.0 نخستین انتشاری است که رابط C آن برای ماندگاری طراحی شده است. از آن به
بعد، توابع، نوع‌ها و ثابت‌های `include/noqtis.h` و `include/nqd.h` معنای خود
را حفظ می‌کنند، و کتابخانهٔ اشتراکی soname `libnoqtis.so.0` و نسخهٔ نمادهای
`NOQTIS_0` را نگه می‌دارد. برنامه‌ای که با 0.3.0 ساخته شده با هر انتشار 0.x
بعدی اجرا می‌شود: انتشارهای بعدی به رابط اضافه می‌کنند و آنچه را هست حذف یا
تغییر نمی‌دهند. CI، ABI هر ساخت را با آخرین انتشار مقایسه می‌کند (abidiff از
libabigail، `packaging/abi.sh`) و با هر تغییر ناسازگار شکست می‌خورد.
فایل‌هایی که 0.3.0 می‌نویسد (کپسول‌ها، فایل‌های کلید، امضاها) برای انتشارهای
بعدی خوانا می‌مانند.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## تضمین‌های امنیتی

- هر فایلی که مهر فهرست کرده، بایت‌به‌بایت در پوشه است: همان اندازه، همان
  SHA-256 و همان SHA3-256 (تغییر یک فایل بدون تغییر هر دو چکیده به یک
  برخورد در SHA-256 و در SHA3-256 نیاز دارد).
- هیچ فایلی اضافه، حذف یا تغییرنام داده نشده، و هیچ پیوند یا فایل ویژه‌ای
  پنهانی وارد نشده است.
- خودِ فهرست دقیقاً همان چیزی است که دارندهٔ کلید مخفی امضا کرده، با امضایی
  (ML-DSA یا SLH-DSA) که برای مقاومت در برابر حملات رایانه‌های کوانتومی
  طراحی شده است؛ رایانه‌هایی که امضاهای RSA و خم بیضوی را می‌شکنند.
- با `-p key.pub`، همان کلید آن را مهر کرده است؛ بدون `-p`، فقط این‌که
  *کسی* این کار را کرده (هر کسی می‌تواند کپسولی بسازد که بدون `-p` از
  بررسی بگذرد)، و گزارش همین را می‌گوید.
- هر چیزی که NOQTIS نتواند بررسی کند، بررسیِ ناموفق است، هرگز قبولیِ بی‌صدا
  نیست.

این ابزار ثابت **نمی‌کند** که یک نتیجه درست است، چه زمانی مهر شده (مگر آن‌که
مُهر زمانی داشته باشد)، یا مالک یک کلید کیست: ببینید
[یک بررسی چه چیزی را ثابت می‌کند](https://noqtis.dev/guides/others/)
و [مدل تهدید](https://noqtis.dev/security/).

## اصول طراحی

- **شواهدی که از گواهی‌هایشان بیشتر عمر می‌کنند**: `noqtis ers` یک رکورد
  شواهد RFC 4998 را کنار مهر نگه می‌دارد که پیش از انقضای گواهی مرجع
  مُهر زمانی یا تضعیف یک تابع درهم‌ساز تمدید می‌شود، تا زمانِ مهر شدن یک
  پوشه برای دهه‌ها قابل اثبات بماند.
- **پوشاندن مرتبهٔ اول**: امضای ML-DSA، کپسول‌گشایی ML-KEM و HQC (کپسول‌گشایی
  FrodoKEM زمان‌ثابت است، نه پوشانده)، درهم‌سازی کلیددار مخفی SLH-DSA و امضای
  Ed25519 روی دو سهم (share) تصادفی از کلید کار می‌کنند و با یک تحلیل توان
  مرتبهٔ اول شبیه‌سازی‌شده (TVLA) در CI بررسی می‌شوند؛ هیچ اندازه‌گیری روی
  سخت‌افزار انجام نشده است.
- **بررسی امضاها پیش از انتشار**: با یک فایل کلید نسخهٔ 2 (`noqtis keygen` و
  `noqtis passwd` از 0.3.0 آن را می‌نویسند)، یک خطای منفرد در هر بایت
  ذخیره‌شدهٔ کلید امضا، یا یک بررسی جاافتاده در حین امضا، به NQEFLT ختم
  می‌شود و هیچ امضایی منتشر نمی‌شود. خارج از این بررسی: دو خطای هماهنگ،
  کلیدهای روی توکن، کلیدهای KEM، و کلیدهای نسخهٔ 1 که فیلدهای صرفاً تصادفی
  آن‌ها هنوز ممکن است امضای معتبری بدهند.
- **یک خودآزمون**: `noqtis selftest` (و `nqselftest()` در هر اتصال) پاسخ‌های
  معلوم را برای هر خانوادهٔ الگوریتم اجرا می‌کند (SLH-DSA فقط از راه تولید
  کلیدش؛ `nqselftest(3)` آزمون‌ها را فهرست می‌کند) در حدود یک‌دهم ثانیه.
- **HTTPS بدون هیچ چیز دیگر**: `noqtis get` و `nqhreq` (در هر اتصال به جز
  JavaScript) از طریق TLS 1.3، یا TLS 1.2 برای سروری که آن را ندارد، با
  کلاینت TLS خود کتابخانه و لنگرهای اعتماد سیستم (در macOS تنظیمات اعتماد
  Keychain) دریافت می‌کنند: بدون OpenSSL، بدون libcurl، یک مهلت برای کل
  درخواست، و پراکسی http:// در صورت درخواست
  ([چه چیزی را بررسی می‌کند](https://noqtis.dev/security/)).
- **رمزها و درهم‌سازها برای پروتکل‌های دیگر**: AES-SIV (RFC 5297) و
  AES-GCM-SIV (RFC 8452) که هنگام تکرار یک nonce امن می‌مانند، رمز جریانی
  ChaCha20 (RFC 8439، بدون احراز اصالت) و KangarooTwelve (RFC 9861)، هر کدام
  در هر اتصال و بررسی‌شده در برابر RFC خود.
- **کد برداری که در زمان اجرا انتخاب می‌شود**: روی x86-64، مسیرهای AVX2
  (تبدیل‌های ML-KEM و ML-DSA، Keccak، SHA-256، FrodoKEM، پوشاندن) و افزونه‌های
  SHA در هر ساخت هستند و وقتی پردازنده آن‌ها را دارد به کار می‌روند؛ روی
  arm64، دستورالعمل‌های SHA-256. همان بایت‌های کد C قابل‌حمل را می‌دهند که
  آزمون‌ها آن را در هر دو جهت بررسی می‌کنند؛ `NOQTIS_NOSIMD=1` آن‌ها را خاموش
  می‌کند.
- **سامانه‌های نهفته**: `-DNQFREE=ON` فقط الگوریتم‌ها را برای سفت‌افزار و
  هسته‌ها می‌سازد: بدون سیستم‌عامل، با تصادفی بودن از سوی فراخواننده و بدون
  تخصیص‌دهنده، به جز برای Argon2id که یکی از فراخواننده می‌گیرد (`nqsetal`).

## نامه، مدیریت کلید و توکن‌های سخت‌افزاری

همین کلیدها برای افراد نیز امضا و رمزگذاری می‌کنند، در قالب‌هایی که
ابزارهای نامه و کلید از پیش می‌خوانند:

- **چند گیرنده، و امضاشده**: `noqtis box -p ann.pub -p bob.pub -s me`
  یک فایل را هم‌زمان برای چند نفر مهر می‌کند، با امضای فرستنده‌اش؛ هر یک از
  آن‌ها می‌تواند بازش کند.
- **انبار کلید**: `noqtis keys` کلیدهای عمومی دیگران را با نامشان نگه
  می‌دارد، آن‌ها را گواهی می‌کند و کلید را از روی نشانی ایمیلش پیدا می‌کند.
- **S/MIME و CMS**: `noqtis cert` گواهی‌های X.509 برای کلیدهای noqtis
  می‌نویسد، و `noqtis smime` نامه را با ML-DSA، SLH-DSA و ML-KEM امضا و
  رمزگذاری می‌کند.
- **OpenPGP**: `noqtis pgp` کلیدهای نسخهٔ 6 (RFC 9580) را با الگوریتم‌های
  پساکوانتومی RFC 9980 می‌سازد و
  با آن‌ها امضا، تأیید، رمزگذاری و رمزگشایی می‌کند.
- **مخزن‌ها، commitها و انتشارهای امضاشده**: `noqtis gpg` و `noqtis gpgv`
  خطوط فرمانی را که git، apt و rpm به gpg می‌دهند، با این کلیدها می‌پذیرند؛
  `noqtis apt sign` و `noqtis rpm sign` یک مخزن را با دو کلید از دو خانوادهٔ
  متفاوت (ML-DSA-87+Ed448 و SLH-DSA) امضا می‌کنند، و
  `noqtis apt hook install` باعث می‌شود apt آن‌ها را بررسی کند
  ([راهنما](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **کلیدهای روی توکن**: `noqtis token` با کلیدهایی که روی یک توکن PKCS #11
  (کارت هوشمند یا ماژول امنیتی سخت‌افزاری، HSM) می‌مانند امضا و کپسول‌گشایی
  می‌کند، و `noqtis seal --token` یک پوشه را با یکی از آن‌ها مهر می‌کند.
- **دیسک‌ها و گاوصندوق‌ها بدون شمارندهٔ سخت‌افزاری قابل‌بازنشانی**:
  `noqtis vault` پوشه‌ها را در یک فایل رمزگذاری‌شده نگه می‌دارد که هر سیستمی
  بدون درایور بازش می‌کند، و `noqtis luks` حجم‌های LUKS2 را از طریق افزونهٔ
  توکن cryptsetup باز می‌کند. هر دو با یک عبارت عبور از طریق Argon2id با
  1 GiB و با هر عامل ثبت‌شده (FIDO2 hmac-secret، کلید PKCS #11، فایل کلید)
  باز می‌شوند، هرگز فقط از طریق یک شمارندهٔ قفل، با یک کلید بازیابی
  پساکوانتومی (`noqtis recovery`)؛ قدرت عبارت‌های عبور جدید برآورد می‌شود و
  عبارت‌های ضعیف رد می‌شوند ([راهنما](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **کلیدهای محافظت‌شده با عبارت عبور**: به‌طور پیش‌فرض Argon2id، یا
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) هر جا که مقررات آن را لازم بداند؛
  `noqtis passwd` عبارت عبور را تغییر می‌دهد.
- **زره متنی (armor)**: `sign -a` و `box -a` یک امضا یا فایل مهرشده را به
  صورت متن (RFC 7468) می‌نویسند تا در یک پیام جای‌گذاری شود.

## منشأ داده‌ها

یک کپسول همچنین می‌تواند بگوید داده‌هایش از کجا آمده‌اند و چه شکلی دارند، در
یک رکورد داده (`noqtis.data.json`) که مهر مانند هر فایل دیگری آن را پوشش
می‌دهد:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

لایهٔ داده (`nqd.h`، `-lnqd`) کتابخانه‌ای جداگانه روی API عمومی و خارج از
هسته است؛ `noqtis-data(1)` و
`noqtis-data(5)` را ببینید.

`noqtis seal --env` همچنین دستگاهی را که نتایج روی آن تولید شده‌اند (نسخهٔ
سیستم‌عامل، بسته‌ها، تنظیمات هسته، چکیدهٔ فایل‌های انتخاب‌شده) به صورت
`noqtis.env.json` ثبت می‌کند، و `noqtis check --env-diff` تفاوت‌های دستگاه
بررسی‌کننده را فهرست می‌کند؛ `noqtis-env(1)` و
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md) را ببینید.

## GitHub Action

این مخزن یک GitHub Action (`action.yml`) نیز هست: `noqtis` را از منبع خودش
می‌سازد (با کش)، آن را در `PATH` قرار می‌دهد، و یک پوشهٔ کپسول را مهر، بررسی
یا گزارش می‌کند، یا داده‌هایش را از نظر رانش (drift) و منابعش را از نظر
تغییر بررسی می‌کند، روی runnerهای Linux، macOS و Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

همهٔ ورودی‌ها و خروجی‌ها (`ok`، `status`، `verified`، `changed`، `failed`،
`report`، `json`، ...) در [راهنمای CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md) آمده‌اند.

## نصب

از یک بسته:

```sh
brew install rootcoder007/noqtis/noqtis          # macOS and Linux
scoop bucket add noqtis https://github.com/rootcoder007/scoop-noqtis
scoop install noqtis/noqtis                      # Windows
docker pull ghcr.io/rootcoder007/noqtis          # container
pip install noqtis                               # Python
npm install noqtis                               # Node, Deno, Bun, browsers
cargo add noqtis                                 # Rust
go get github.com/rootcoder007/noqtis/bindings/go@latest   # Go (cgo)
```

```r
install.packages("noqtis", repos = c("https://rootcoder007.r-universe.dev",
                                     "https://cloud.r-project.org"))
```

Java (JDK 22 یا جدیدتر) `io.github.rootcoder007:noqtis` را از Maven Central
می‌گیرد؛ کتابخانه درون jar است. هر انتشار همچنین بایگانی‌هایی برای Linux،
macOS و Windows دارد، با `install.sh` و `install.ps1` به صورت فایل‌های
جداگانه در کنارشان: اسکریپت‌ها بایگانی درست را دانلود، بررسی و نصب می‌کنند.
برای نصب از بایگانی‌ای که از قبل دارید، `bin/`، `include/`، `lib/` و `share/`
آن را در پیشوندی مانند `/usr/local` کپی کنید. بسته‌های RPM و deb روی Fedora
COPR و openSUSE Build Service موجودند.

برای به‌روزرسانی بعدی فرمان، `noqtis update` را اجرا کنید: نسخهٔ Homebrew را
با brew ارتقا می‌دهد، مدیر بسته‌ای را که مالک هر نسخهٔ بسته‌بندی‌شدهٔ دیگری است
نام می‌برد، و نسخه‌ای را که اسکریپت‌های نصب ساخته‌اند با جدیدترین انتشار
جایگزین می‌کند که در برابر `SHA256SUMS` امضاشده‌اش بررسی شده است. وقتی به
GitHub دسترسی نباشد، فایل‌های انتشار در `https://noqtis.dev/rel` نیز ارائه
می‌شوند (رونوشت روزانه‌ای از آخرین انتشار)؛
`NOQTIS_BASE=https://noqtis.dev/rel`
اسکریپت‌های نصب را به آن‌جا هدایت می‌کند.

از همین مخزن:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

دستورالعمل‌های ساخت بسته برای Alpine، Arch، Debian، Fedora، Gentoo،
Homebrew، Void و Wolfi در `packaging/` هستند، و آن‌هایی که برای مجموعه‌های
دیگرند (Nixpkgs، conda-forge، Conan، vcpkg، winget و غیره) در
`packaging/community/`. بسته در AUR هست.
[صفحهٔ نصب](https://noqtis.dev/start/install/) هر کانال را با وضعیتش فهرست
می‌کند.

<a id="build"></a>
## ساخت

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` آزمون‌ها را رد می‌کند؛ `-DNQFREE=ON` کتابخانهٔ مستقل
(freestanding) و فقط-الگوریتم را می‌سازد (حداکثر به `memcpy`، `memmove`،
`memset` و `strcmp` نیاز دارد، در هر سطح بهینه‌سازی، که CI آن را با GCC و
clang روی x86-64 و arm64 بررسی می‌کند؛ clang اپل برای یک kext در macOS
`bzero` را اضافه می‌کند؛ با `nqsetrng` به آن منبع تصادفی بدهید و برای
Argon2id با `nqsetal` یک تخصیص‌دهنده). نصب، ابزار `noqtis`، `libnoqtis`،
`noqtis.h`، `noqtis.pc`، یک بستهٔ CMake و صفحه‌های راهنما (`-DNQMAN=OFF`
آن‌ها را رد می‌کند) و لایهٔ داده `libnqd` و `nqd.h` (`-DNQDATA=OFF` آن‌ها را
رد می‌کند) را فراهم می‌کند. پروژه‌های دیگر با
`pkg-config --cflags --libs noqtis` یا
`find_package(noqtis CONFIG)` و `target_link_libraries(... noqtis::noqtis)`
در برابر آن ساخته می‌شوند.

همان مهر کردن و بررسی از C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

```c
#include <noqtis.h>
static uint8_t pk[1952], sk[4032];   /* ML-DSA-65 key sizes, see nqssize() */
nqrep *rep = NULL;
int rc = nqskg(NQMLDSA65, pk, sizeof pk, sk, sizeof sk);
if (rc == NQOK)
  rc = nqseal3("results", NQMLDSA65, sk, sizeof sk, pk, sizeof pk, NULL,
               NULL, 0, NULL, 0);   /* format 3, as noqtis seal writes */
nqwipe(sk, sizeof sk);
if (rc == NQOK)
  rc = nqchk("results", pk, sizeof pk, &rep);   /* NQOK, or NQEVRFY + report */
nqrepfree(rep);
```

## مستندات

- وب‌سایت: <https://noqtis.dev/>: شروع کار، راهنماها، آموزشی برای
  [C](https://noqtis.dev/guides/c/)،
  [Python](https://noqtis.dev/guides/py/)،
  [JavaScript](https://noqtis.dev/guides/js/)،
  [R](https://noqtis.dev/guides/r/)،
  [Rust](https://noqtis.dev/guides/rust/)،
  [Go](https://noqtis.dev/guides/go/) و
  [Java](https://noqtis.dev/guides/java/)، قالب کپسول،
  مرجع‌های API برای C، Python، JavaScript، R، Rust، Go و Java، خط فرمان، و
  [چرا منشأیابی پساکوانتومی همین حالا](https://noqtis.dev/explain/why/).
- صفحه‌های راهنما که همراه کتابخانه نصب می‌شوند: `man noqtis`،
  `man noqtis-seal`، `man noqtis-inspect`، `man noqtis-timestamp`،
  `man nqsign`، `man noqtis-capsule` (منابع در [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- مشخصات قالب کپسول:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md)؛ قالب رکورد داده:
  [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- کدام کپسوله‌سازی کلید را انتخاب کنید (مشبکه‌های ساختاریافته یا بی‌ساختار،
  کدها، ترکیبی‌ها) و چگونه بعداً آن را تغییر دهید:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- مخزن‌های apt و rpm با امضای پساکوانتومی، برای نگه‌دارندگان و کاربران، با
  آنچه هر انتشار apt، rpm و dnf با آن‌ها می‌کند:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- رمزگذاری دیسک و گاوصندوق، مدل تهدید (evil maid، بوت‌کیت‌ها، بازگشت به
  نسخهٔ قدیمی/rollback) و تفاوت آن با BitLocker مبتنی بر TPM تنها:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- نمونه‌های اجراشدنی: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/)، که در CI کامپایل و
  اجرا می‌شوند.

## مشارکت، امنیت، ارجاع

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): ساخت، آزمون‌ها، سبک commit و قواعد
  کد. همه از [آیین‌نامهٔ رفتاری](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md) پیروی می‌کنند.
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): یک آسیب‌پذیری را محرمانه گزارش کنید.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): چگونه به NOQTIS ارجاع دهید.

## سپاسگزاری

NOQTIS استانداردهای منتشرشده را پیاده‌سازی می‌کند و در برابر کار دیگران
بررسی می‌شود.

- الگوریتم‌ها همان‌های FIPS 203 (ML-KEM)، FIPS 204 (ML-DSA) و FIPS 205
  (SLH-DSA) مؤسسهٔ NIST هستند که طرح‌های تیم‌های CRYSTALS-Kyber،
  CRYSTALS-Dilithium و SPHINCS+ را استاندارد می‌کنند؛ HQC، از ارائه‌دهندگانش
  به فرایند NIST؛ FrodoKEM، از تیم FrodoKEM که noqtis با پاسخ‌های معلوم
  پیاده‌سازی مرجع آن منطبق است؛ X-Wing، از Connolly، Schwabe و Westerbaan؛
  SHA-2 و SHA-3 (FIPS 180-4، FIPS 202)؛ و Ed25519 (RFC 8032؛ Bernstein،
  Duif، Lange، Schwabe و Yang).
- بردارهای آزمون از NIST، از Automated Cryptographic Validation Protocol، و
  از Project Wycheproof هستند.
- بررسی‌ها روی CBMC (اثبات‌های کران‌دار)، Lean 4 و Mathlib (اثبات‌های حساب)،
  dudect و Valgrind (زمان‌بندی)، libFuzzer و ClusterFuzzLite (فازینگ) و
  OpenSSL 3.5 (توافق روی ورودی‌های یکسان) اجرا می‌شوند.
- مُهرهای زمانی و رکوردهای شواهد از RFC 3161 و RFC 4998 پیروی می‌کنند.

همچنین از کسانی که وقت خود را گذاشتند سپاسگزاریم: Uwe Ligges و همکارانش در
CRAN؛ Jeroen Ooms، برای R-universe؛ Mark Padgham و Mauro Lepore، در بازبینی
rOpenSci، که بازبینی‌ها و ابزارهایشان بررسی‌های این‌جا را شکل داد؛ جامعهٔ
Fedora، و به‌ویژه مدیران سیستم آن، برای کمکشان با COPR؛ نگه‌دارندگان CRAN
Task Views و مجموعه‌های بستهٔ توزیع‌ها که به درخواست‌ها پاسخ دادند و آن‌ها را
بازبینی کردند؛ و همهٔ کسانی که این کار را بازبینی کردند.

## مجوز

تحت هر یک از این دو مجوز

- Apache License, Version 2.0، با استثنای LLVM (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE))، یا
- مجوز MIT ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) یا
  <https://opensource.org/licenses/MIT>)،

به انتخاب شما (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

گزینهٔ MIT باعث می‌شود noqtis جایی قابل استفاده باشد که Apache License به
تنهایی نیست: هستهٔ لینوکس کد را تحت مجوزهای سازگار با GPL نسخهٔ 2، از جمله
MIT، می‌پذیرد و تحت Apache-2.0 به تنهایی نمی‌پذیرد. محصولات بسته، هسته‌های
دیگر و درایورها می‌توانند از هر یک از دو مجوز استفاده کنند. ساخت هسته
(`-DNQKERN=ON`) هر قاب پشته را در حد 1 KiB نگه می‌دارد و حافظهٔ کاری‌اش را از
تخصیص‌دهندهٔ فراخواننده می‌گیرد؛ [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) یک ماژول لینوکس، یک
کتابخانه برای درایورهای ویندوز و یک kext برای macOS دارد که بر پایهٔ آن
ساخته شده‌اند. ماژول Linux امضاهای خود (ML-DSA، SLH-DSA، Ed25519) و X25519/X448 را در API رمزنگاری هسته ثبت می‌کند.

مگر آن‌که صریحاً خلاف آن را اعلام کنید، هر مشارکتی که عمداً برای گنجاندن در
اثر ارسال می‌کنید، به تعریف مجوز Apache-2.0، بدون هیچ شرط یا ضابطهٔ اضافی،
مانند بالا دارای مجوز دوگانه خواهد بود.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
