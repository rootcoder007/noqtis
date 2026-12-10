# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="NOQTIS hex logo" />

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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · **Українська** · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Цей переклад може відставати від англійського README; чинною є англійська версія.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) запечатує саме ті файли, на яких ґрунтується результат, постквантовим підписом, щоб будь-хто міг пізніше, без доступу до мережі, переконатися, що нічого не змінилося, — або побачити, що саме змінилося.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS за півтори хвилини: створити ключ, закріпити схему таблиці, запечатати теку, перевірити її, змінити один файл — перевірка не проходить, потім таблиця, що більше не відповідає своїй схемі; далі звіт, запечатаний для двох осіб і підписаний, ключ у сховищі ключів, підписаний лист і підпис OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Запечатана тека (капсула, capsule) містить маніфест усіх файлів і підпис над ним, тож перевірка знаходить будь-який файл, який було змінено, додано чи вилучено, і показує, яким ключем теку запечатано. NOQTIS — це одна бібліотека на C11 без залежностей та утиліта командного рядка. Вона реалізує ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 та SHA-3, побайтово тотожні тестовим векторам NIST, а також HQC (експериментально, відповідно до його еталонних файлів відомих відповідей). Для інкапсуляції ключів на простих, неструктурованих ґратках у ній є FrodoKEM (ISO/IEC 18033-2 Amd 2, усі дванадцять наборів параметрів, кожна еталонна відома відповідь), а також гібриди X-Wing (X25519 з ML-KEM-768) і X25519 або X448 з FrodoKEM. [Посібник із KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) пояснює, що обрати. Є прив’язки (bindings) для Python, JavaScript, R, Rust, Go і Java.

## Що заявлено, протестовано й пройшло аудит

Криптографія в NOQTIS — власний код на C, написаний для цього проєкту. Вона не перекладає роботу на OpenSSL, liboqs чи будь-яку іншу бібліотеку.

Під час кожного push для кожного алгоритму проганяються вектори ACVP від NIST і вектори Project Wycheproof; їхню кількість наведено на [сторінці безпеки](https://noqtis.dev/security/#test-vectors), а `ctest --test-dir build` запускає ті самі тести на вашій машині (див. [Збирання](#build)). Збіг із векторами не є валідацією FIPS: NOQTIS не має сертифіката CAVP чи CMVP. Та сама CI порівнює NOQTIS з OpenSSL 3.5 на однакових вхідних даних, запускає самі apt і dnf на репозиторіях, підписаних NOQTIS (Ubuntu 24.04, Debian 12, 13 і sid, а також rpm із Fedora на rpm-sequoia; результати — у [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)), підписує й перевіряє коміти та теги git через `noqtis gpg` і збирає архіви релізу для Linux удруге на чистому раннері, завершуючись помилкою, якщо дві збірки різняться хоча б на байт.

Два види доведень охоплюють частини коду. [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) показує, що розбирачі недовірених байтів (DER, base64, JSON) не виходять за межі й ніколи не переповнюються для будь-яких вхідних даних до заданого розміру. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) доводить арифметику, на яку спирається код на C: редукції, округлення, NTT і кодування. Жодне з них не є доведенням усієї програми на C, і кожен README вказує, де закінчуються його доведення.

Ніхто поза проєктом ще не проводив аудиту коду. [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) визначає перший, обмежений обсяг незалежного аудиту: розбір файлів ключів і запечатаних записів, ідентифікація алгоритмів і некоректні вхідні дані, з опублікованою методикою та відтворювальним прикладом для кожної знахідки.

Щоб конфіденційно повідомити про вразливість, див. [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Захисні заходи

Що NOQTIS робить за замовчуванням, а OpenSSL 4.1.1, wolfSSL 5.9.4 і liboqs 0.16.0 — ні; кожен пункт перевірено за їхнім вихідним кодом ([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) містить повну таблицю й джерело кожної клітинки; ніхто поза проєктом її не перевіряв):

| За замовчуванням | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Маскування (першого порядку) декапсуляції ML-KEM і підпису ML-DSA | так | ні | ні | ні |
| Кожен підпис перевіряється перед видачею (контроль збоїв) | так | ні | за вибором, частково | ні |
| Перевірка сталого часу (valgrind) і dudect у CI | під час кожного push | valgrind щодня | не знайдено | valgrind щотижня |
| Гібридні й тричастинні профільні KEM і підписи | так | гібридні KEM для TLS | гібридні KEM для TLS | ні |

Захисні заходи коштують часу: на одній машині x86-64, до швидшого маскування й векторного коду версії 0.3.0, маскована декапсуляція ML-KEM-768 працювала приблизно в 18 разів повільніше за немасковану, а маскований підпис ML-DSA-44 з перевіркою — приблизно в 10 разів повільніше, ніж без того й іншого. [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) пояснює чому, що змінилося відтоді й як отримати таблицю порівняно з іншими бібліотеками, а `noqtis speed` вимірює noqtis на вашій машині. Код ML-KEM і ML-DSA, який постачає liboqs, має машинно перевірені доведення (CBMC для всього його коду на C, HOL Light для його асемблера), яких NOQTIS не має.

## Стабільність API та ABI

0.3.0 — перший реліз, C-інтерфейс якого задумано як довговічний. Починаючи з нього функції, типи й константи `include/noqtis.h` і `include/nqd.h` зберігають своє значення, а спільна бібліотека зберігає soname `libnoqtis.so.0` і версію символів `NOQTIS_0`. Програма, зібрана з 0.3.0, працює з усіма наступними релізами 0.x: наступні релізи доповнюють інтерфейс і не вилучають та не змінюють те, що вже є. CI порівнює ABI кожної збірки з останнім релізом (abidiff із libabigail, `packaging/abi.sh`) і завершується помилкою за несумісної зміни. Файли, які записує 0.3.0 (капсули, файли ключів, підписи), залишаються читабельними для наступних релізів.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Гарантії безпеки

- Кожен файл, перелічений у печатці, є в теці байт у байт: той самий розмір, той самий SHA-256 і той самий SHA3-256 (щоб змінити файл, не змінивши обох дайджестів, знадобилася б колізія і в SHA-256, і в SHA3-256).
- Жоден файл не було додано, вилучено чи перейменовано, і не було підкинуто ні посилання, ні спеціального файлу.
- Сам список — точно те, що підписав власник секретного ключа, підписом (ML-DSA або SLH-DSA), розробленим так, щоб протистояти атакам квантових комп’ютерів, які зламали б підписи RSA і на еліптичних кривих.
- З `-p key.pub` — що запечатав саме цей ключ; без `-p` — лише те, що це зробив *хтось* (будь-хто може створити капсулу, яка проходить перевірку без `-p`), і звіт про це повідомляє.
- Усе, чого NOQTIS не може перевірити, вважається неуспішною перевіркою і ніколи — мовчазним успіхом.

Це **не** доводить, що результат правильний, коли його запечатано (якщо тільки він не має позначки часу) чи кому належить ключ: див. [що доводить перевірка](https://noqtis.dev/guides/others/) і [модель загроз](https://noqtis.dev/security/).

## Принципи побудови

- **Докази, що переживають свої сертифікати**: `noqtis ers` зберігає поруч із печаткою запис доказів (evidence record) за RFC 4998, який оновлюється до спливання сертифіката служби позначок часу чи послаблення геш-функції, тож момент запечатування теки залишається доказовим десятиліттями.
- **Маскування першого порядку**: підпис ML-DSA, декапсуляція ML-KEM і HQC (у FrodoKEM вона сталого часу, без маскування), геш SLH-DSA із секретним ключем і підпис Ed25519 працюють із двома випадковими частками ключа; це перевіряється в CI змодельованим аналізом енергоспоживання першого порядку (TVLA); вимірювань на реальному обладнанні не проводилося.
- **Підписи перевіряються до видачі**: із файлом ключа версії 2 (`noqtis keygen` і `noqtis passwd` записують його починаючи з 0.3.0) один збій у будь-якому збереженому байті ключа підпису або одна пропущена перевірка під час підписування призводять до NQEFLT, і підпис не видається. Поза цією перевіркою залишаються два узгоджені збої, ключі на токені, ключі KEM і ключі версії 1, чиї поля, що складаються лише з випадкових даних, усе ще можуть дати дійсний підпис.
- **Самоперевірка**: `noqtis selftest` (і `nqselftest()` у кожній прив’язці) проганяє відомі відповіді для кожного сімейства алгоритмів (SLH-DSA — лише через генерацію ключів; `nqselftest(3)` перелічує тести) приблизно за десяту частку секунди.
- **HTTPS без нічого зайвого**: `noqtis get` і `nqhreq` (у кожній прив’язці, крім JavaScript) завантажують дані через TLS 1.3 або через TLS 1.2 для сервера без нього, власним TLS-клієнтом бібліотеки й із системними якорями довіри (у macOS — з налаштуваннями довіри Зв’язки ключів): без OpenSSL, без libcurl, з одним терміном на весь запит і з проксі http:// на вимогу ([що він перевіряє](https://noqtis.dev/security/)).
- **Шифри й геші для інших протоколів**: AES-SIV (RFC 5297) і AES-GCM-SIV (RFC 8452), які залишаються безпечними за повторення nonce, потоковий шифр ChaCha20 (RFC 8439, без автентифікації) і KangarooTwelve (RFC 9861), кожен — у кожній прив’язці й перевірений за своїм RFC.
- **Векторний код обирається під час виконання**: на x86-64 шляхи AVX2 (перетворення ML-KEM і ML-DSA, Keccak, SHA-256, FrodoKEM, маскування) і розширення SHA є в кожній збірці й використовуються, якщо вони є в процесора; на arm64 — інструкції SHA-256. Вони дають ті самі байти, що й переносний C, що тести перевіряють в обидва боки; `NOQTIS_NOSIMD=1` вимикає їх.
- **Вбудовані системи**: `-DNQFREE=ON` збирає лише алгоритми — для мікропрограм і ядер: без операційної системи, з випадковістю від сторони, що викликає, і без розподілювача пам’яті, окрім як для Argon2id, що отримує його від сторони, що викликає (`nqsetal`).

## Пошта, керування ключами й апаратні токени

Ті самі ключі підписують і шифрують також для людей — у форматах, які вже читають поштові програми й інструменти для роботи з ключами:

- **Кілька одержувачів, із підписом**: `noqtis box -p ann.pub -p bob.pub -s me` запечатує файл одразу для кількох осіб, із підписом відправника; відкрити його може будь-хто з них.
- **Сховище ключів**: `noqtis keys` зберігає відкриті ключі інших людей під їхніми іменами, сертифікує їх і знаходить ключ за адресою електронної пошти.
- **S/MIME і CMS**: `noqtis cert` створює сертифікати X.509 для ключів noqtis, а `noqtis smime` підписує й шифрує пошту з ML-DSA, SLH-DSA і ML-KEM.
- **OpenPGP**: `noqtis pgp` створює ключі версії 6 (RFC 9580) з постквантовими алгоритмами з RFC 9980 і підписує, перевіряє, шифрує й розшифровує ними.
- **Підписані репозиторії, коміти й релізи**: `noqtis gpg` і `noqtis gpgv` приймають командні рядки, які git, apt і rpm передають gpg, із цими ключами; `noqtis apt sign` і `noqtis rpm sign` підписують репозиторій двома ключами різних сімейств (ML-DSA-87+Ed448 і SLH-DSA), а `noqtis apt hook install` змушує apt їх перевіряти ([посібник](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Ключі на токені**: `noqtis token` підписує й декапсулює ключами, що залишаються на токені PKCS #11 (смарт-картці чи апаратному модулі безпеки), а `noqtis seal --token` запечатує теку таким ключем.
- **Диски й сховища без апаратного лічильника, який можна скинути**: `noqtis vault` зберігає теки в одному зашифрованому файлі, який відкривається в будь-якій системі без драйвера, а `noqtis luks` розблоковує томи LUKS2 через плагін токенів cryptsetup. Обидва відкриваються парольною фразою через Argon2id з 1 GiB і кожним зареєстрованим фактором (FIDO2 hmac-secret, ключ PKCS #11, файл ключа), ніколи — лише через лічильник блокування, і з постквантовим ключем відновлення (`noqtis recovery`); нові парольні фрази оцінюються, а слабкі відхиляються ([посібник](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Ключі, захищені парольною фразою**: за замовчуванням Argon2id або PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`), де цього вимагають правила; `noqtis passwd` змінює парольну фразу.
- **Текстова броня (armor)**: `sign -a` і `box -a` записують підпис або запечатаний файл у вигляді тексту (RFC 7468), щоб вставити його в повідомлення.

## Походження даних

Капсула може також зазначити, звідки взято її дані та яка їхня структура, у записі даних (`noqtis.data.json`), який печатка охоплює, як і будь-який інший файл:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Шар даних (`nqd.h`, `-lnqd`) — окрема бібліотека поверх публічного API, поза ядром; див. `noqtis-data(1)` і `noqtis-data(5)`.

`noqtis seal --env` також записує відомості про машину, на якій отримано результати (випуск ОС, пакети, налаштування ядра, геші вибраних файлів), у `noqtis.env.json`, а `noqtis check --env-diff` перелічує, чим відрізняється машина, що перевіряє; див. `noqtis-env(1)` і [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Репозиторій також є GitHub Action (`action.yml`): він збирає `noqtis` із власних вихідних кодів (із кешуванням), додає його до `PATH` і запечатує, перевіряє капсулу чи складає за нею звіт, або перевіряє її дані на дрейф, а джерела — на зміни, на раннерах Linux, macOS і Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Усі входи й виходи (`ok`, `status`, `verified`, `changed`, `failed`, `report`, `json`, ...) описано в [посібнику з CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Встановлення

З пакета:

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

Java (JDK 22 або новіша) бере `io.github.rootcoder007:noqtis` із Maven Central; бібліотека міститься всередині jar. Для кожного релізу також є архіви для Linux, macOS і Windows, а поруч — `install.sh` і `install.ps1` окремими файлами: скрипти завантажують потрібний архів, перевіряють і встановлюють його. Щоб установити з наявного архіву, скопіюйте його `bin/`, `include/`, `lib/` і `share/` у префікс, наприклад `/usr/local`. Пакети RPM і deb є у Fedora COPR та в openSUSE Build Service.

Щоб пізніше оновити команду, запустіть `noqtis update`: вона оновлює копію з Homebrew через brew, називає пакетний менеджер, якому належить будь-яка інша пакетна копія, і замінює копію, встановлену скриптами встановлення, найновішим релізом, перевіреним за його підписаним `SHA256SUMS`. Коли GitHub недоступний, файли релізу також роздаються за адресою `https://noqtis.dev/rel` (щоденна копія останнього релізу); `NOQTIS_BASE=https://noqtis.dev/rel` спрямовує туди скрипти встановлення.

З цього репозиторію:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Рецепти для Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void і Wolfi лежать у `packaging/`, а для інших колекцій (Nixpkgs, conda-forge, Conan, vcpkg, winget та інших) — у `packaging/community/`. Пакет є в AUR. [Сторінка встановлення](https://noqtis.dev/start/install/) перелічує кожен канал із його станом.

<a id="build"></a>
## Збирання

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` пропускає тести; `-DNQFREE=ON` збирає автономну (freestanding) бібліотеку лише з алгоритмами (їй потрібні щонайбільше `memcpy`, `memmove`, `memset` і `strcmp` на будь-якому рівні оптимізації, що CI перевіряє з GCC і clang на x86-64 та arm64; clang від Apple додає `bzero` для kext macOS; дайте їй джерело випадковості через `nqsetrng` і, для Argon2id, розподілювач пам’яті через `nqsetal`). Встановлення дає утиліту `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, пакет CMake і сторінки довідки (`-DNQMAN=OFF` їх пропускає), а також шар даних `libnqd` і `nqd.h` (`-DNQDATA=OFF` їх пропускає). Інші проєкти збираються з нею через `pkg-config --cflags --libs noqtis` або `find_package(noqtis CONFIG)` і `target_link_libraries(... noqtis::noqtis)`.

Те саме запечатування й та сама перевірка на C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Документація

- Сайт: <https://noqtis.dev/>: початок роботи, посібники, навчальний посібник для [C](https://noqtis.dev/guides/c/), [Python](https://noqtis.dev/guides/py/), [JavaScript](https://noqtis.dev/guides/js/), [R](https://noqtis.dev/guides/r/), [Rust](https://noqtis.dev/guides/rust/), [Go](https://noqtis.dev/guides/go/) і [Java](https://noqtis.dev/guides/java/), формат капсули, довідники з API для C, Python, JavaScript, R, Rust, Go і Java, командний рядок і [чому постквантове підтвердження походження потрібне вже зараз](https://noqtis.dev/explain/why/).
- Сторінки довідки, що встановлюються разом із бібліотекою: `man noqtis`, `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`, `man nqsign`, `man noqtis-capsule` (вихідні файли в [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- Специфікація формату капсули: [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); формат запису даних: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Яку інкапсуляцію ключів обрати (структуровані чи неструктуровані ґратки, коди, гібриди) і як змінити її пізніше: [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Репозиторії apt і rpm із постквантовим підписом, для супровідників і користувачів, із тим, що робить із ними кожен випуск apt, rpm і dnf: [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Шифрування дисків і сховищ, модель загроз (evil maid, буткіти, відкат) і її відмінність від BitLocker лише з TPM: [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Приклади, які можна запустити: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), компілюються й запускаються в CI.

## Участь, безпека, цитування

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): збирання, тести, стиль комітів і правила для коду. Усі дотримуються [Кодексу поведінки](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): конфіденційно повідомити про вразливість.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): як цитувати NOQTIS.

## Подяки

NOQTIS реалізує опубліковані стандарти й перевіряється за роботою інших людей.

- Алгоритми — з FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) і FIPS 205 (SLH-DSA) від NIST, які стандартизують розробки команд CRYSTALS-Kyber, CRYSTALS-Dilithium і SPHINCS+; HQC — від його авторів, що подали його до процесу NIST; FrodoKEM — від команди FrodoKEM, з відомими відповідями еталонної реалізації якої збігається noqtis; X-Wing — від Connolly, Schwabe і Westerbaan; SHA-2 і SHA-3 (FIPS 180-4, FIPS 202); та Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe і Yang).
- Тестові вектори — від NIST, з Automated Cryptographic Validation Protocol, і від Project Wycheproof.
- Перевірки виконуються за допомогою CBMC (обмежені доведення), Lean 4 і Mathlib (доведення арифметики), dudect і Valgrind (час виконання), libFuzzer і ClusterFuzzLite (фазинг) та OpenSSL 3.5 (збіг на однакових вхідних даних).
- Позначки часу й записи доказів відповідають RFC 3161 і RFC 4998.

Дякуємо також людям, які приділили свій час: Uwe Ligges і його колегам із CRAN; Jeroen Ooms — за R-universe; Mark Padgham і Mauro Lepore з рев’ю rOpenSci, чиї рецензії та інструменти сформували тутешні перевірки; спільноті Fedora, і особливо її системним адміністраторам, за допомогу з COPR; супровідникам CRAN Task Views і колекцій пакетів дистрибутивів, які відповіли на запити й розглянули їх; і всім, хто рецензував цю роботу.

<a id="licence"></a>
## Ліцензія

Поширюється на умовах однієї з таких ліцензій:

- Apache License, Version 2.0, з LLVM exception ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), або
- MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) або <https://opensource.org/licenses/MIT>),

на ваш вибір (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Варіант MIT дає змогу використовувати noqtis там, де однієї лише Apache License недостатньо: ядро Linux приймає код під ліцензіями, сумісними з GPL версії 2, зокрема MIT, але не під однією лише Apache-2.0. Закриті продукти, інші ядра й драйвери можуть використовувати будь-яку з двох ліцензій. Збірка для ядра (`-DNQKERN=ON`) утримує кожен кадр стека в межах 1 KiB і бере робочу пам’ять у розподілювача сторони, що викликає; у [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) є модуль Linux, бібліотека для драйверів Windows і kext для macOS, побудовані на ній. Модуль для Linux реєструє свої підписи (ML-DSA, SLH-DSA, Ed25519) та X25519/X448 у криптографічному API ядра.

Якщо ви явно не зазначили інше, будь-який внесок, навмисно поданий вами для включення до твору, як визначено в ліцензії Apache-2.0, ліцензується на подвійній основі, як зазначено вище, без будь-яких додаткових умов.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
