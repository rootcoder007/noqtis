# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="شعار NOQTIS السداسي" />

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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · **العربية** · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>قد تتأخر هذه الترجمة عن ملف README الإنجليزي؛ والنسخة الإنجليزية هي المرجع المعتمد.</sub>

</div>

</div>

**يختم NOQTIS (nɑːktɪs) الملفات نفسها التي تقف وراء نتيجةٍ ما بتوقيعٍ ما بعد
كمومي، كي يستطيع أي شخص لاحقًا، ودون اتصال بالإنترنت، أن يتحقق من أن شيئًا
لم يتغير — أو أن يرى بالضبط ما الذي تغيّر.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS في دقيقة ونصف: إنشاء مفتاح، وتثبيت مخطط جدول، وختم مجلد، والتحقق منه، وتعديل ملف واحد فيفشل التحقق، ثم جدول لم يعد يطابق مخططه؛ ثم التقرير مختومًا لشخصين وموقّعًا، ومفتاح محفوظ في مخزن المفاتيح، وبريد موقّع، وتوقيع OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

يحمل المجلد المختوم (الكبسولة، بالإنجليزية capsule) بيانًا (manifest) بكل
ملف وتوقيعًا عليه، فيكشف التحقق أي ملف عُدّل أو أُضيف أو حُذف، ويبيّن أي
مفتاح ختمه. NOQTIS مكتبة واحدة بلغة C11 بلا أي اعتماديات، ومعها أداة سطر
أوامر. وهي تنفّذ ML-DSA (FIPS 204) وSLH-DSA (FIPS 205) وML-KEM
(FIPS 203) وSHA-2 وSHA-3، مطابقةً بايتًا ببايت لمتجهات اختبار NIST، وكذلك
HQC (تجريبيًا، مطابقًا لملفات الإجابات المعروفة المرجعية الخاصة به).
ولتغليف المفاتيح على شبكات (lattices) بسيطة غير مهيكلة فيها FrodoKEM
(ISO/IEC 18033-2 Amd 2، بجميع مجموعات المعاملات الاثنتي عشرة، وكل إجابة
معروفة مرجعية)، والأنظمة الهجينة X-Wing (X25519 مع ML-KEM-768) وX25519 أو
X448 مع FrodoKEM. ويبيّن [دليل KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) أيها
تختار. ولها واجهات ربط (bindings) للغات Python وJavaScript وR وRust وGo
وJava.

## ما الذي يُدّعى ويُختبر ويُدقَّق

التشفير في NOQTIS هو شيفرة C خاصة به، كُتبت لهذا المشروع. ولا يُحيل العمل
إلى OpenSSL أو liboqs أو أي مكتبة أخرى.

كل عملية push تشغّل متجهات ACVP من NIST ومتجهات Project Wycheproof على كل
خوارزمية؛ والأعداد موجودة في
[صفحة الأمان](https://noqtis.dev/security/#test-vectors)، ويشغّل
`ctest --test-dir build` الاختبارات نفسها على جهازك (انظر
[البناء](#build)). مطابقة المتجهات ليست اعتمادًا وفق FIPS: لا يملك NOQTIS
شهادة CAVP أو CMVP. ونظام CI نفسه يقارن NOQTIS بـ OpenSSL 3.5 على
المدخلات نفسها، ويشغّل apt وdnf نفسيهما على مستودعات وقّعها NOQTIS
(Ubuntu 24.04، وDebian 12 و13 وsid، وrpm الخاص بـ Fedora فوق rpm-sequoia؛
والنتائج في
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did))،
ويوقّع إيداعات git ووسومه ويتحقق منها عبر `noqtis gpg`، ويبني أرشيفات
الإصدار لنظام Linux مرة ثانية على مشغّل (runner) جديد، ويفشل إذا اختلف
البناءان ولو ببايت واحد.

نوعان من البراهين يغطيان أجزاءً من الشيفرة.
يبيّن [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) أن محللات البايتات غير الموثوقة (DER
وbase64 وJSON) تبقى ضمن الحدود ولا تتجاوزها أبدًا، لكل مدخل حتى حجم
مُعلن. ويبرهن [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) على الحساب الذي تعتمد عليه
شيفرة C: الاختزالات والتقريبات وNTT والترميزات. ولا يُعد أيٌّ منهما
برهانًا على برنامج C بأكمله، ويذكر كل ملف README أين تتوقف براهينه.

لم يدقّق أحد من خارج المشروع الشيفرة بعد.
يحدد [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) نطاقًا أوليًا محدودًا
لتدقيق مستقل: تحليل ملفات المفاتيح والسجلات المختومة، وهوية الخوارزميات،
والمدخلات المشوّهة، مع منهجية منشورة ومثال لإعادة الإنتاج لكل نتيجة.

للإبلاغ عن ثغرة بشكل خاص، انظر [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## الحمايات

ما يفعله NOQTIS افتراضيًا ولا تفعله OpenSSL 4.1.1 وwolfSSL 5.9.4 وliboqs
0.16.0، وقد تُحقّق من كلٍّ منها في شيفرتها المصدرية
(يحتوي [docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) على الجدول كاملًا ومصدر
كل خلية؛ ولم يراجعه أحد من خارج المشروع):

| افتراضيًا | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| فك تغليف ML-KEM والتوقيع بـ ML-DSA مع الإخفاء (masking) من الرتبة الأولى | نعم | لا | لا | لا |
| التحقق من كل توقيع قبل إرجاعه (فحص الأعطال، fault check) | نعم | لا | اختياري، جزئي | لا |
| فحص الزمن الثابت (valgrind) وdudect في CI | كل push | valgrind يوميًا | لم يُعثر عليه | valgrind أسبوعيًا |
| KEM وتوقيعات هجينة وبملفات تعريف ثلاثية الأجزاء | نعم | KEM هجينة لـ TLS | KEM هجينة لـ TLS | لا |

للحمايات كلفة زمنية: على جهاز x86-64 واحد، وقبل الإخفاء الأسرع والشيفرة
المتجهية في 0.3.0، كان فك تغليف ML-KEM-768 المُخفى أبطأ بنحو 18 مرة من غير
المُخفى، وكان التوقيع بـ ML-DSA-44 المُخفى والمُتحقَّق منه أبطأ بنحو 10
مرات منه دون أيٍّ منهما.
يشرح [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) السبب، وما تغيّر منذ ذلك الحين، وكيف
تحصل على الجدول إلى جانب مكتبات أخرى، ويقيس `noqtis speed` أداء noqtis على
جهازك. ولشيفرة ML-KEM وML-DSA التي تشحنها liboqs براهين مُتحقَّق منها
آليًا (CBMC على كامل شيفرة C الخاصة بها، وHOL Light لشيفرة التجميع
الخاصة بها) لا يملكها NOQTIS.

## استقرار API وABI

الإصدار 0.3.0 هو أول إصدار صُممت واجهة C فيه لتدوم. ابتداءً منه، تحتفظ
الدوال والأنواع والثوابت في `include/noqtis.h` و`include/nqd.h` بمعانيها،
وتحتفظ المكتبة المشتركة بالاسم soname `libnoqtis.so.0` وبإصدار الرموز
`NOQTIS_0`. والبرنامج المبني على 0.3.0 يعمل مع كل إصدار 0.x لاحق:
فالإصدارات اللاحقة تضيف إلى الواجهة ولا تحذف ما فيها ولا تغيّره. ويقارن
CI واجهة ABI لكل بناء بآخر إصدار (abidiff من libabigail،
`packaging/abi.sh`) ويفشل عند أي تغيير غير متوافق. والملفات التي يكتبها
0.3.0 (الكبسولات وملفات المفاتيح والتوقيعات) تبقى قابلة للقراءة في
الإصدارات اللاحقة.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## ضمانات الأمان

- كل ملف يذكره الختم موجود في المجلد، بايتًا ببايت: الحجم نفسه، وSHA-256
  نفسه، وSHA3-256 نفسه (وتغيير ملف دون تغيير البصمتين كلتيهما يتطلب تصادمًا
  في SHA-256 وفي SHA3-256).
- لم يُضف أي ملف أو يُحذف أو يُعد تسميته، ولم يُدسّ أي رابط أو ملف خاص.
- القائمة نفسها هي بالضبط ما وقّعه حامل المفتاح السري، بتوقيع (ML-DSA أو
  SLH-DSA) صُمم لمقاومة هجمات الحواسيب الكمومية، التي من شأنها كسر توقيعات
  RSA والمنحنيات الإهليلجية.
- مع `-p key.pub`، يكون ذلك المفتاح هو الذي ختمها؛ ومن دون `-p`، يُعرف فقط
  أن *شخصًا ما* ختمها (يستطيع أي شخص صنع كبسولة تنجح في التحقق دون `-p`)،
  ويذكر التقرير ذلك.
- كل ما لا يستطيع NOQTIS التحقق منه يُعد تحققًا فاشلًا، لا نجاحًا صامتًا
  أبدًا.

وهو **لا** يُثبت أن النتيجة صحيحة، ولا متى خُتمت (ما لم تحمل طابعًا
زمنيًا)، ولا من يملك المفتاح: انظر
[ما الذي يثبته التحقق](https://noqtis.dev/guides/others/)
و[نموذج التهديدات](https://noqtis.dev/security/).

## مبادئ التصميم

- **أدلة تعيش أطول من شهاداتها**: يحتفظ `noqtis ers` بسجل أدلة وفق
  RFC 4998 بجانب الختم، يُجدَّد قبل انتهاء صلاحية شهادة جهة الختم الزمني
  أو ضعف دالة التجزئة، فيبقى وقت ختم المجلد قابلًا للإثبات لعقود.
- **إخفاء من الرتبة الأولى**: يعمل التوقيع بـ ML-DSA، وفك تغليف ML-KEM
  وHQC (فك تغليف FrodoKEM ثابت الزمن، غير مُخفى)، والتجزئة ذات المفتاح
  السري في SLH-DSA، والتوقيع بـ Ed25519 على حصتين (shares) عشوائيتين من
  المفتاح، ويُتحقق من ذلك في CI بتحليل قدرة محاكى من الرتبة الأولى
  (TVLA)؛ ولم يُجرَ أي قياس على العتاد.
- **التحقق من التوقيعات قبل إطلاقها**: مع ملف مفتاح من الإصدار 2 (يكتبه
  `noqtis keygen` و`noqtis passwd` منذ 0.3.0)، ينتهي عطل واحد في أي بايت
  مخزّن من مفتاح التوقيع، أو تخطي فحص واحد أثناء التوقيع، بالخطأ NQEFLT
  ولا يُطلق أي توقيع. وخارج هذا الفحص: عطلان منسّقان، والمفاتيح على رمز
  مادي (token)، ومفاتيح KEM، ومفاتيح الإصدار 1 التي قد تعطي حقولها
  العشوائية فقط توقيعًا صالحًا.
- **اختبار ذاتي**: يشغّل `noqtis selftest` (و`nqselftest()` في كل واجهة
  ربط) إجابات معروفة لكل عائلة خوارزميات (SLH-DSA عبر توليد مفاتيحه فقط؛
  ويسرد `nqselftest(3)` الاختبارات) في نحو عُشر ثانية.
- **HTTPS دون أي شيء آخر**: يجلب `noqtis get` و`nqhreq` (في كل واجهة ربط
  ما عدا JavaScript) عبر TLS 1.3، أو TLS 1.2 للخادم الذي لا يدعمه، بعميل
  TLS الخاص بالمكتبة نفسها ومراسي الثقة في النظام (على macOS إعدادات الثقة
  في سلسلة المفاتيح Keychain): بلا OpenSSL، وبلا libcurl، ومهلة واحدة
  للطلب كله، ووكيل http:// عند الطلب
  ([ما الذي يتحقق منه](https://noqtis.dev/security/)).
- **شيفرات ودوال تجزئة لبروتوكولات أخرى**: AES-SIV (RFC 5297) وAES-GCM-SIV
  (RFC 8452)، اللتان تبقيان آمنتين عند تكرار nonce، وشيفرة التدفق ChaCha20
  (RFC 8439، دون مصادقة)، وKangarooTwelve (RFC 9861)، كلٌّ منها في كل واجهة
  ربط ومُتحقَّق منه مقابل RFC الخاص به.
- **شيفرة متجهية تُختار وقت التشغيل**: على x86-64، توجد مسارات AVX2
  (تحويلات ML-KEM وML-DSA، وKeccak، وSHA-256، وFrodoKEM، والإخفاء) وامتدادات
  SHA في كل بناء وتُستخدم حين يدعمها المعالج؛ وعلى arm64 تعليمات SHA-256.
  وتعطي البايتات نفسها التي تعطيها شيفرة C المحمولة، وتتحقق الاختبارات من
  ذلك في الاتجاهين؛ ويعطّلها `NOQTIS_NOSIMD=1`.
- **الأنظمة المدمجة**: يبني `-DNQFREE=ON` الخوارزميات وحدها، للبرامج الثابتة
  (firmware) والنوى: بلا نظام تشغيل، والعشوائية من المستدعي، وبلا مخصّص
  ذاكرة إلا لـ Argon2id، الذي يأخذ مخصّصًا من المستدعي (`nqsetal`).

## البريد وإدارة المفاتيح والرموز المادية

المفاتيح نفسها توقّع وتشفّر للأشخاص أيضًا، بالصيغ التي تقرؤها أدوات البريد
والمفاتيح أصلًا:

- **عدة مستلمين، وموقَّع**: `noqtis box -p ann.pub -p bob.pub -s me`
  يختم ملفًا لعدة أشخاص دفعة واحدة، موقّعًا من مرسله؛ ويستطيع أيٌّ منهم
  فتحه.
- **مخزن مفاتيح**: يحفظ `noqtis keys` المفاتيح العامة للآخرين بأسمائهم،
  ويصادق عليها، ويعثر على المفتاح من عنوان بريده الإلكتروني.
- **S/MIME وCMS**: يكتب `noqtis cert` شهادات X.509 لمفاتيح noqtis، ويوقّع
  `noqtis smime` البريد ويشفّره باستخدام ML-DSA وSLH-DSA وML-KEM.
- **OpenPGP**: ينشئ `noqtis pgp` مفاتيح من الإصدار 6 (RFC 9580)
  بالخوارزميات ما بعد الكمومية في RFC 9980، و
  يوقّع بها ويتحقق ويشفّر ويفك التشفير.
- **مستودعات وإيداعات وإصدارات موقّعة**: يقبل `noqtis gpg` و`noqtis gpgv`
  أسطر الأوامر التي يمررها git وapt وrpm إلى gpg، بتلك المفاتيح؛ ويوقّع
  `noqtis apt sign` و`noqtis rpm sign` المستودع بمفتاحين من عائلتين
  مختلفتين (ML-DSA-87+Ed448 وSLH-DSA)، ويجعل `noqtis apt hook install`
  أداة apt تتحقق منهما ([الدليل](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **مفاتيح على رمز مادي**: يوقّع `noqtis token` ويفك التغليف بمفاتيح تبقى
  على رمز PKCS #11 (بطاقة ذكية أو وحدة أمان عتادية HSM)، ويختم
  `noqtis seal --token` مجلدًا بأحدها.
- **أقراص وخزائن دون عدّاد عتادي يمكن تصفيره**:
  يحفظ `noqtis vault` المجلدات في ملف مشفّر واحد يفتحه كل نظام دون برنامج
  تشغيل، ويفتح `noqtis luks` وحدات تخزين LUKS2 عبر إضافة رمز لـ cryptsetup.
  ويُفتح كلاهما بعبارة مرور عبر Argon2id بذاكرة 1 GiB وبكل عامل مُسجَّل
  (FIDO2 hmac-secret، ومفتاح PKCS #11، وملف مفتاح)، ولا يُعتمد أبدًا على
  عدّاد قفل وحده، مع مفتاح استرداد ما بعد كمومي (`noqtis recovery`)؛ وتُقدَّر
  قوة عبارات المرور الجديدة وتُرفض الضعيفة منها
  ([الدليل](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **مفاتيح محمية بعبارة مرور**: Argon2id افتراضيًا، أو
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) حيث تتطلبه القواعد؛ ويغيّر
  `noqtis passwd` عبارة المرور.
- **تدريع نصي (armor)**: يكتب `sign -a` و`box -a` التوقيع أو الملف المختوم
  نصًا (RFC 7468)، للصقه في رسالة.

## مصدر البيانات

يمكن للكبسولة أيضًا أن تذكر مصدر بياناتها وشكلها، في سجل بيانات
(`noqtis.data.json`) يشمله الختم كأي ملف آخر:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

طبقة البيانات (`nqd.h`، `-lnqd`) مكتبة منفصلة فوق الواجهة العامة، خارج
النواة؛ انظر `noqtis-data(1)` و
`noqtis-data(5)`.

ويسجّل `noqtis seal --env` أيضًا الجهاز الذي أُنتجت عليه النتائج (إصدار
نظام التشغيل، والحزم، وإعدادات النواة، وبصمات ملفات مختارة) في
`noqtis.env.json`، ويسرد `noqtis check --env-diff` أوجه اختلاف الجهاز الذي
يجري التحقق؛ انظر `noqtis-env(1)` و
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

المستودع هو أيضًا GitHub Action (`action.yml`): يبني `noqtis` من مصدره
الخاص (مع التخزين المؤقت)، ويضعه في `PATH`، ثم يختم مجلد كبسولة أو يتحقق
منه أو يُعِد تقريرًا عنه، أو يفحص بياناته بحثًا عن الانحراف (drift)
ومصادره بحثًا عن التغييرات، على مشغّلات Linux وmacOS وWindows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

كل المدخلات والمخرجات (`ok`، `status`، `verified`، `changed`، `failed`،
`report`، `json`، ...) موجودة في [دليل CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## التثبيت

من حزمة:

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

تأخذ Java (JDK 22 أو أحدث) الحزمة `io.github.rootcoder007:noqtis` من Maven
Central؛ والمكتبة داخل ملف jar. ولكل إصدار أيضًا أرشيفات لأنظمة Linux
وmacOS وWindows، مع `install.sh` و`install.ps1` كملفين منفصلين بجانبها:
تنزّل السكربتات الأرشيف الصحيح وتتحقق منه وتثبّته. وللتثبيت من أرشيف لديك
بالفعل، انسخ مجلداته `bin/` و`include/` و`lib/` و`share/` إلى بادئة مثل
`/usr/local`. وتتوفر حزم RPM وdeb على Fedora COPR وopenSUSE Build Service.

ولتحديث الأمر لاحقًا، شغّل `noqtis update`: فهو يرقّي نسخة Homebrew
باستخدام brew، ويسمّي مدير الحزم الذي يملك أي نسخة محزومة أخرى، ويستبدل
النسخة التي أنشأتها سكربتات التثبيت بأحدث إصدار، بعد التحقق منه مقابل ملف
`SHA256SUMS` الموقّع الخاص به. وحين يتعذر الوصول إلى GitHub، تُقدَّم ملفات
الإصدار أيضًا على `https://noqtis.dev/rel` (نسخة يومية من أحدث إصدار)؛
ويوجّه `NOQTIS_BASE=https://noqtis.dev/rel`
سكربتات التثبيت إلى هناك.

من هذا المستودع:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

وصفات Alpine وArch وDebian وFedora وGentoo وHomebrew وVoid وWolfi موجودة
في `packaging/`، ووصفات المجموعات الأخرى (Nixpkgs وconda-forge وConan
وvcpkg وwinget وغيرها) في `packaging/community/`. والحزمة موجودة في AUR.
وتسرد [صفحة التثبيت](https://noqtis.dev/start/install/) كل قناة مع
حالتها.

<a id="build"></a>
## البناء

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

يتخطى `-DNQTESTS=OFF` الاختبارات؛ ويبني `-DNQFREE=ON` المكتبة المستقلة
(freestanding) التي تقتصر على الخوارزميات (لا تحتاج إلا إلى `memcpy`
و`memmove` و`memset` و`strcmp` على الأكثر، في كل مستوى تحسين، وهو ما
يتحقق منه CI باستخدام GCC وclang على x86-64 وarm64؛ ويضيف clang من Apple
الدالة `bzero` لامتداد نواة kext على macOS؛ زوّدها بمصدر عشوائية عبر
`nqsetrng`، ولـ Argon2id بمخصّص ذاكرة عبر `nqsetal`). ويوفّر التثبيت أداة
`noqtis` و`libnoqtis` و`noqtis.h` و`noqtis.pc` وحزمة CMake وصفحات الدليل
(يتخطاها `-DNQMAN=OFF`)، وطبقة البيانات `libnqd` و`nqd.h` (يتخطاهما
`-DNQDATA=OFF`). وتُبنى المشاريع الأخرى عليها باستخدام
`pkg-config --cflags --libs noqtis` أو
`find_package(noqtis CONFIG)` و`target_link_libraries(... noqtis::noqtis)`.

الختم والتحقق نفساهما من C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## التوثيق

- الموقع: <https://noqtis.dev/>: البدء، والأدلة، ودرس تعليمي لـ
  [C](https://noqtis.dev/guides/c/)،
  [Python](https://noqtis.dev/guides/py/)،
  [JavaScript](https://noqtis.dev/guides/js/)،
  [R](https://noqtis.dev/guides/r/)،
  [Rust](https://noqtis.dev/guides/rust/)،
  [Go](https://noqtis.dev/guides/go/) و
  [Java](https://noqtis.dev/guides/java/)، وصيغة الكبسولة،
  ومراجع API للغات C وPython وJavaScript وR وRust وGo وJava، وسطر الأوامر،
  و[لماذا مصدر البيانات ما بعد الكمومي الآن](https://noqtis.dev/explain/why/).
- صفحات الدليل، المثبّتة مع المكتبة: `man noqtis`، `man noqtis-seal`،
  `man noqtis-inspect`، `man noqtis-timestamp`،
  `man nqsign`، `man noqtis-capsule` (المصادر في [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- مواصفة صيغة الكبسولة:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md)؛ وصيغة سجل البيانات:
  [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- أي تغليف للمفاتيح تختار (شبكات مهيكلة أو غير مهيكلة، أو شيفرات تصحيح،
  أو أنظمة هجينة)، وكيف تغيّره لاحقًا:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- مستودعات apt وrpm موقّعة بتوقيعات ما بعد كمومية، للمشرفين والمستخدمين،
  مع ما يفعله كل إصدار من apt وrpm وdnf بها:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- تشفير الأقراص والخزائن، ونموذج التهديدات (evil maid، وbootkits،
  والرجوع إلى إصدار أقدم rollback)، وكيف يختلف عن BitLocker المعتمد على
  TPM وحده:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- أمثلة قابلة للتشغيل: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/)، تُترجم وتُشغَّل
  في CI.

## المساهمة والأمان والاستشهاد

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): البناء، والاختبارات، وأسلوب
  الإيداعات، وقواعد الشيفرة. ويلتزم الجميع بـ
  [مدونة السلوك](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): أبلغ عن ثغرة بشكل خاص.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): كيف تستشهد بـ NOQTIS.

## شكر وتقدير

ينفّذ NOQTIS معايير منشورة، ويُتحقق منه مقابل أعمال آخرين.

- الخوارزميات هي خوارزميات FIPS 203 (ML-KEM) وFIPS 204 (ML-DSA) وFIPS 205
  (SLH-DSA) الصادرة عن NIST، التي توحّد تصاميم فرق CRYSTALS-Kyber
  وCRYSTALS-Dilithium وSPHINCS+؛ وHQC من مقدّميه إلى عملية NIST؛ وFrodoKEM
  من فريق FrodoKEM، الذي يطابق noqtis الإجابات المعروفة لتنفيذه المرجعي؛
  وX-Wing من Connolly وSchwabe وWesterbaan؛ وSHA-2 وSHA-3 (FIPS 180-4،
  FIPS 202)؛ وEd25519 (RFC 8032؛ Bernstein وDuif وLange وSchwabe وYang).
- متجهات الاختبار هي متجهات NIST، من Automated Cryptographic Validation
  Protocol، ومتجهات Project Wycheproof.
- تعمل الفحوص على CBMC (براهين محدودة)، وLean 4 وMathlib (براهين الحساب)،
  وdudect وValgrind (التوقيت)، وlibFuzzer وClusterFuzzLite (اختبار
  التشويش fuzzing)، وOpenSSL 3.5 (التطابق على المدخلات نفسها).
- تتبع الطوابع الزمنية وسجلات الأدلة RFC 3161 وRFC 4998.

والشكر أيضًا لمن منحوا من وقتهم: Uwe Ligges وزملاؤه في CRAN؛ وJeroen
Ooms على R-universe؛ وMark Padgham وMauro Lepore في مراجعة rOpenSci،
اللذان شكّلت مراجعاتهما وأدواتهما الفحوص هنا؛ ومجتمع Fedora، ولا سيما
مديرو أنظمته، على مساعدتهم في COPR؛ ومشرفو CRAN Task Views ومجموعات حزم
التوزيعات الذين ردّوا على الطلبات وراجعوها؛ وكل من راجع هذا العمل.

## الترخيص

مرخّص بموجب أيٍّ من الترخيصين التاليين

- رخصة Apache License, Version 2.0، مع استثناء LLVM (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE))، أو
- رخصة MIT ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) أو
  <https://opensource.org/licenses/MIT>)،

حسب اختيارك (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

يجعل خيار MIT مكتبة noqtis قابلة للاستخدام حيث لا تكفي رخصة Apache
وحدها: فنواة Linux تقبل الشيفرة بتراخيص متوافقة مع GPL الإصدار 2، ومنها
MIT، ولا تقبلها بموجب Apache-2.0 وحدها. ويمكن للمنتجات المغلقة والنوى
الأخرى وبرامج التشغيل استخدام أيٍّ من الترخيصين. ويُبقي بناء النواة
(`-DNQKERN=ON`) كل إطار مكدس ضمن 1 KiB ويأخذ ذاكرة العمل من مخصّص ذاكرة
المستدعي؛ ويحتوي [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) على وحدة Linux ومكتبة لبرامج تشغيل
Windows وامتداد kext لنظام macOS مبنية عليه. وتسجّل وحدة Linux توقيعاتها (ML-DSA وSLH-DSA وEd25519) وX25519/X448 في واجهة التشفير البرمجية للنواة (kernel crypto API).

ما لم تصرّح صراحةً بخلاف ذلك، فإن أي مساهمة تقدّمها عمدًا لإدراجها في
العمل، على النحو المعرّف في رخصة Apache-2.0، تكون مرخّصة ترخيصًا مزدوجًا
كما ورد أعلاه، دون أي شروط أو أحكام إضافية.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
