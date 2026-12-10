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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · **Русский** · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Этот перевод может отставать от английского README; основной является английская версия.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) запечатывает именно те файлы, на которых основан результат, постквантовой подписью, чтобы любой мог позже, без подключения к сети, убедиться, что ничего не изменилось, — или увидеть, что именно изменилось.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS за полторы минуты: создать ключ, закрепить схему таблицы, запечатать папку, проверить её, изменить один файл — проверка не проходит, затем таблица, которая больше не соответствует своей схеме; после этого отчёт, запечатанный для двух человек и подписанный, ключ в хранилище ключей, подписанное письмо и подпись OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Запечатанная папка (капсула, capsule) содержит манифест всех файлов и подпись над ним, поэтому проверка находит любой файл, который был изменён, добавлен или удалён, и показывает, каким ключом папка запечатана. NOQTIS — это одна библиотека на C11 без зависимостей и утилита командной строки. Она реализует ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 и SHA-3, побайтно совпадающие с тестовыми векторами NIST, а также HQC (экспериментально, в соответствии с его эталонными файлами известных ответов). Для инкапсуляции ключей на простых, неструктурированных решётках в ней есть FrodoKEM (ISO/IEC 18033-2 Amd 2, все двенадцать наборов параметров, каждый эталонный известный ответ), а также гибриды X-Wing (X25519 с ML-KEM-768) и X25519 или X448 с FrodoKEM. [Руководство по KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) объясняет, что выбрать. Есть привязки (bindings) для Python, JavaScript, R, Rust, Go и Java.

## Что заявлено, проверено и прошло аудит

Криптография в NOQTIS — собственный код на C, написанный для этого проекта. Она не перекладывает работу на OpenSSL, liboqs или любую другую библиотеку.

При каждом push для каждого алгоритма прогоняются векторы ACVP от NIST и векторы Project Wycheproof; их количество указано на [странице безопасности](https://noqtis.dev/security/#test-vectors), а `ctest --test-dir build` запускает те же тесты на вашей машине (см. [Сборка](#build)). Совпадение с векторами — это не валидация FIPS: у NOQTIS нет сертификата CAVP или CMVP. Та же CI сравнивает NOQTIS с OpenSSL 3.5 на одних и тех же входных данных, запускает сами apt и dnf на репозиториях, подписанных NOQTIS (Ubuntu 24.04, Debian 12, 13 и sid, а также rpm из Fedora на rpm-sequoia; результаты — в [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)), подписывает и проверяет коммиты и теги git через `noqtis gpg` и собирает архивы релиза для Linux второй раз на чистом раннере, завершаясь ошибкой, если две сборки различаются хотя бы на байт.

Два вида доказательств покрывают части кода. [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) показывает, что разборщики недоверенных байтов (DER, base64, JSON) не выходят за границы и никогда не переполняются для любых входных данных до заданного размера. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) доказывает арифметику, на которую опирается код на C: редукции, округления, NTT и кодирования. Ни то, ни другое не является доказательством всей программы на C, и каждый README указывает, где заканчиваются его доказательства.

Никто вне проекта пока не проводил аудит кода. [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) задаёт первый, ограниченный объём независимого аудита: разбор файлов ключей и запечатанных записей, идентификация алгоритмов и некорректные входные данные, с опубликованной методикой и воспроизводящим примером для каждой находки.

Чтобы конфиденциально сообщить об уязвимости, см. [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Защитные меры

Что NOQTIS делает по умолчанию, а OpenSSL 4.1.1, wolfSSL 5.9.4 и liboqs 0.16.0 — нет; каждый пункт проверен по их исходному коду ([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) содержит полную таблицу и источник каждой ячейки; никто вне проекта её не проверял):

| По умолчанию | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Маскирование (первого порядка) декапсуляции ML-KEM и подписи ML-DSA | да | нет | нет | нет |
| Каждая подпись проверяется перед выдачей (контроль сбоев) | да | нет | по выбору, частично | нет |
| Проверка постоянного времени (valgrind) и dudect в CI | при каждом push | valgrind ежедневно | не найдено | valgrind еженедельно |
| Гибридные и трёхчастные профильные KEM и подписи | да | гибридные KEM для TLS | гибридные KEM для TLS | нет |

Защитные меры стоят времени: на одной машине x86-64, до более быстрого маскирования и векторного кода версии 0.3.0, маскированная декапсуляция ML-KEM-768 работала примерно в 18 раз медленнее немаскированной, а маскированная подпись ML-DSA-44 с проверкой — примерно в 10 раз медленнее, чем без того и другого. [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) объясняет почему, что изменилось с тех пор и как получить таблицу в сравнении с другими библиотеками, а `noqtis speed` измеряет noqtis на вашей машине. Код ML-KEM и ML-DSA, поставляемый с liboqs, имеет машинно проверенные доказательства (CBMC для всего его кода на C, HOL Light для его ассемблера), которых у NOQTIS нет.

## Стабильность API и ABI

0.3.0 — первый релиз, C-интерфейс которого задуман как долговечный. Начиная с него функции, типы и константы `include/noqtis.h` и `include/nqd.h` сохраняют своё значение, а разделяемая библиотека сохраняет soname `libnoqtis.so.0` и версию символов `NOQTIS_0`. Программа, собранная с 0.3.0, работает со всеми последующими релизами 0.x: последующие релизы дополняют интерфейс и не удаляют и не меняют то, что в нём уже есть. CI сравнивает ABI каждой сборки с последним релизом (abidiff из libabigail, `packaging/abi.sh`) и завершается ошибкой при несовместимом изменении. Файлы, которые записывает 0.3.0 (капсулы, файлы ключей, подписи), остаются читаемыми для последующих релизов.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Гарантии безопасности

- Каждый файл, перечисленный в печати, находится в папке байт в байт: тот же размер, тот же SHA-256 и тот же SHA3-256 (чтобы изменить файл, не изменив оба дайджеста, потребовалась бы коллизия и в SHA-256, и в SHA3-256).
- Ни один файл не был добавлен, удалён или переименован, и не была подброшена ни ссылка, ни специальный файл.
- Сам список — ровно то, что подписал владелец секретного ключа, подписью (ML-DSA или SLH-DSA), разработанной так, чтобы противостоять атакам квантовых компьютеров, которые взломали бы подписи RSA и на эллиптических кривых.
- С `-p key.pub` — что запечатал именно этот ключ; без `-p` — лишь то, что это сделал *кто-то* (любой может создать капсулу, которая проходит проверку без `-p`), и отчёт об этом сообщает.
- Всё, что NOQTIS не может проверить, считается непройденной проверкой и никогда — молчаливым успехом.

Это **не** доказывает, что результат верен, когда он был запечатан (если только у него нет метки времени) или кому принадлежит ключ: см. [что доказывает проверка](https://noqtis.dev/guides/others/) и [модель угроз](https://noqtis.dev/security/).

## Принципы устройства

- **Доказательства, которые переживают свои сертификаты**: `noqtis ers` хранит рядом с печатью запись доказательств (evidence record) по RFC 4998, которая обновляется до истечения сертификата службы меток времени или ослабления хеш-функции, поэтому момент запечатывания папки остаётся доказуемым десятилетиями.
- **Маскирование первого порядка**: подпись ML-DSA, декапсуляция ML-KEM и HQC (у FrodoKEM она постоянного времени, без маскирования), хеш SLH-DSA с секретным ключом и подпись Ed25519 работают с двумя случайными долями ключа; это проверяется в CI смоделированным анализом энергопотребления первого порядка (TVLA); измерений на реальном оборудовании не проводилось.
- **Подписи проверяются до выдачи**: с файлом ключа версии 2 (`noqtis keygen` и `noqtis passwd` записывают его начиная с 0.3.0) один сбой в любом сохранённом байте ключа подписи или одна пропущенная проверка во время подписи приводят к NQEFLT, и подпись не выдаётся. За пределами этой проверки остаются два согласованных сбоя, ключи на токене, ключи KEM и ключи версии 1, чьи поля, состоящие только из случайных данных, всё ещё могут дать действительную подпись.
- **Самопроверка**: `noqtis selftest` (и `nqselftest()` в каждой привязке) прогоняет известные ответы для каждого семейства алгоритмов (SLH-DSA — только через генерацию ключей; `nqselftest(3)` перечисляет тесты) примерно за десятую долю секунды.
- **HTTPS без ничего лишнего**: `noqtis get` и `nqhreq` (в каждой привязке, кроме JavaScript) загружают данные по TLS 1.3 или по TLS 1.2 для сервера без него, собственным TLS-клиентом библиотеки и с системными якорями доверия (в macOS — с настройками доверия Связки ключей): без OpenSSL, без libcurl, с одним сроком на весь запрос и с прокси http:// по запросу ([что он проверяет](https://noqtis.dev/security/)).
- **Шифры и хеши для других протоколов**: AES-SIV (RFC 5297) и AES-GCM-SIV (RFC 8452), которые остаются безопасными при повторе nonce, потоковый шифр ChaCha20 (RFC 8439, без аутентификации) и KangarooTwelve (RFC 9861), каждый — в каждой привязке и проверен по своему RFC.
- **Векторный код выбирается во время выполнения**: на x86-64 пути AVX2 (преобразования ML-KEM и ML-DSA, Keccak, SHA-256, FrodoKEM, маскирование) и расширения SHA есть в каждой сборке и используются, если они есть у процессора; на arm64 — инструкции SHA-256. Они дают те же байты, что и переносимый C, что тесты проверяют в обе стороны; `NOQTIS_NOSIMD=1` отключает их.
- **Встраиваемые системы**: `-DNQFREE=ON` собирает только алгоритмы — для прошивок и ядер: без операционной системы, со случайностью от вызывающей стороны и без распределителя памяти, кроме как для Argon2id, который получает его от вызывающей стороны (`nqsetal`).

## Почта, управление ключами и аппаратные токены

Те же ключи подписывают и шифруют и для людей — в форматах, которые уже читают почтовые программы и инструменты для работы с ключами:

- **Несколько получателей, с подписью**: `noqtis box -p ann.pub -p bob.pub -s me` запечатывает файл сразу для нескольких человек, с подписью отправителя; открыть его может любой из них.
- **Хранилище ключей**: `noqtis keys` хранит открытые ключи других людей под их именами, сертифицирует их и находит ключ по адресу электронной почты.
- **S/MIME и CMS**: `noqtis cert` создаёт сертификаты X.509 для ключей noqtis, а `noqtis smime` подписывает и шифрует почту с ML-DSA, SLH-DSA и ML-KEM.
- **OpenPGP**: `noqtis pgp` создаёт ключи версии 6 (RFC 9580) с постквантовыми алгоритмами из RFC 9980 и подписывает, проверяет, шифрует и расшифровывает ими.
- **Подписанные репозитории, коммиты и релизы**: `noqtis gpg` и `noqtis gpgv` принимают командные строки, которые git, apt и rpm передают gpg, с этими ключами; `noqtis apt sign` и `noqtis rpm sign` подписывают репозиторий двумя ключами разных семейств (ML-DSA-87+Ed448 и SLH-DSA), а `noqtis apt hook install` заставляет apt их проверять ([руководство](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Ключи на токене**: `noqtis token` подписывает и декапсулирует ключами, которые остаются на токене PKCS #11 (смарт-карте или аппаратном модуле безопасности), а `noqtis seal --token` запечатывает папку таким ключом.
- **Диски и хранилища без аппаратного счётчика, который можно сбросить**: `noqtis vault` хранит папки в одном зашифрованном файле, который открывается в любой системе без драйвера, а `noqtis luks` разблокирует тома LUKS2 через плагин токенов cryptsetup. Оба открываются парольной фразой через Argon2id с 1 GiB и каждым зарегистрированным фактором (FIDO2 hmac-secret, ключ PKCS #11, файл ключа), никогда — только через счётчик блокировки, и с постквантовым ключом восстановления (`noqtis recovery`); новые парольные фразы оцениваются, а слабые отклоняются ([руководство](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Ключи, защищённые парольной фразой**: по умолчанию Argon2id или PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`), где этого требуют правила; `noqtis passwd` меняет парольную фразу.
- **Текстовая броня (armor)**: `sign -a` и `box -a` записывают подпись или запечатанный файл в виде текста (RFC 7468), чтобы вставить его в сообщение.

## Происхождение данных

Капсула может также указать, откуда взяты её данные и какова их структура, в записи данных (`noqtis.data.json`), которую печать охватывает, как и любой другой файл:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Слой данных (`nqd.h`, `-lnqd`) — отдельная библиотека поверх публичного API, вне ядра; см. `noqtis-data(1)` и `noqtis-data(5)`.

`noqtis seal --env` также записывает сведения о машине, на которой получены результаты (выпуск ОС, пакеты, настройки ядра, хеши выбранных файлов), в `noqtis.env.json`, а `noqtis check --env-diff` перечисляет, чем отличается проверяющая машина; см. `noqtis-env(1)` и [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Репозиторий также является GitHub Action (`action.yml`): он собирает `noqtis` из собственных исходников (с кешированием), добавляет его в `PATH` и запечатывает, проверяет капсулу или составляет по ней отчёт, либо проверяет её данные на дрейф, а источники — на изменения, на раннерах Linux, macOS и Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Все входы и выходы (`ok`, `status`, `verified`, `changed`, `failed`, `report`, `json`, ...) описаны в [руководстве по CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Установка

Из пакета:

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

Java (JDK 22 или новее) берёт `io.github.rootcoder007:noqtis` из Maven Central; библиотека находится внутри jar. Для каждого релиза также есть архивы для Linux, macOS и Windows, а рядом — `install.sh` и `install.ps1` отдельными файлами: скрипты скачивают нужный архив, проверяют и устанавливают его. Чтобы установить из уже имеющегося архива, скопируйте его `bin/`, `include/`, `lib/` и `share/` в префикс, например `/usr/local`. Пакеты RPM и deb есть в Fedora COPR и в openSUSE Build Service.

Чтобы позже обновить команду, запустите `noqtis update`: она обновляет копию из Homebrew через brew, называет пакетный менеджер, которому принадлежит любая другая пакетная копия, и заменяет копию, установленную скриптами установки, новейшим релизом, проверенным по его подписанному `SHA256SUMS`. Когда GitHub недоступен, файлы релиза также раздаются по адресу `https://noqtis.dev/rel` (ежедневная копия последнего релиза); `NOQTIS_BASE=https://noqtis.dev/rel` направляет туда скрипты установки.

Из этого репозитория:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Рецепты для Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void и Wolfi находятся в `packaging/`, а для других коллекций (Nixpkgs, conda-forge, Conan, vcpkg, winget и других) — в `packaging/community/`. Пакет есть в AUR. [Страница установки](https://noqtis.dev/start/install/) перечисляет каждый канал с его состоянием.

<a id="build"></a>
## Сборка

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` пропускает тесты; `-DNQFREE=ON` собирает автономную (freestanding) библиотеку только с алгоритмами (ей нужны самое большее `memcpy`, `memmove`, `memset` и `strcmp` на любом уровне оптимизации, что CI проверяет с GCC и clang на x86-64 и arm64; clang от Apple добавляет `bzero` для kext macOS; дайте ей источник случайности через `nqsetrng` и, для Argon2id, распределитель памяти через `nqsetal`). Установка даёт утилиту `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, пакет CMake и страницы руководства (`-DNQMAN=OFF` их пропускает), а также слой данных `libnqd` и `nqd.h` (`-DNQDATA=OFF` их пропускает). Другие проекты собираются с ней через `pkg-config --cflags --libs noqtis` или `find_package(noqtis CONFIG)` и `target_link_libraries(... noqtis::noqtis)`.

То же запечатывание и та же проверка на C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Документация

- Сайт: <https://noqtis.dev/>: начало работы, руководства, учебник для [C](https://noqtis.dev/guides/c/), [Python](https://noqtis.dev/guides/py/), [JavaScript](https://noqtis.dev/guides/js/), [R](https://noqtis.dev/guides/r/), [Rust](https://noqtis.dev/guides/rust/), [Go](https://noqtis.dev/guides/go/) и [Java](https://noqtis.dev/guides/java/), формат капсулы, справочники по API для C, Python, JavaScript, R, Rust, Go и Java, командная строка и [почему постквантовое подтверждение происхождения нужно сейчас](https://noqtis.dev/explain/why/).
- Страницы руководства, устанавливаемые вместе с библиотекой: `man noqtis`, `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`, `man nqsign`, `man noqtis-capsule` (исходники в [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- Спецификация формата капсулы: [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); формат записи данных: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Какую инкапсуляцию ключей выбрать (структурированные или неструктурированные решётки, коды, гибриды) и как сменить её позже: [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Репозитории apt и rpm с постквантовой подписью, для сопровождающих и пользователей, с тем, что делает с ними каждый выпуск apt, rpm и dnf: [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Шифрование дисков и хранилищ, модель угроз (evil maid, буткиты, откат) и её отличие от BitLocker только с TPM: [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Запускаемые примеры: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), компилируются и запускаются в CI.

## Участие, безопасность, цитирование

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): сборка, тесты, стиль коммитов и правила для кода. Все следуют [Кодексу поведения](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): конфиденциально сообщить об уязвимости.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): как цитировать NOQTIS.

## Благодарности

NOQTIS реализует опубликованные стандарты и проверяется по работе других людей.

- Алгоритмы — из FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) и FIPS 205 (SLH-DSA) от NIST, которые стандартизируют разработки команд CRYSTALS-Kyber, CRYSTALS-Dilithium и SPHINCS+; HQC — от его авторов, подавших его в процесс NIST; FrodoKEM — от команды FrodoKEM, с известными ответами эталонной реализации которой совпадает noqtis; X-Wing — от Connolly, Schwabe и Westerbaan; SHA-2 и SHA-3 (FIPS 180-4, FIPS 202); и Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe и Yang).
- Тестовые векторы — от NIST, из Automated Cryptographic Validation Protocol, и от Project Wycheproof.
- Проверки выполняются с помощью CBMC (ограниченные доказательства), Lean 4 и Mathlib (доказательства арифметики), dudect и Valgrind (время выполнения), libFuzzer и ClusterFuzzLite (фаззинг) и OpenSSL 3.5 (совпадение на одних и тех же входных данных).
- Метки времени и записи доказательств следуют RFC 3161 и RFC 4998.

Спасибо также людям, которые уделили своё время: Uwe Ligges и его коллегам из CRAN; Jeroen Ooms — за R-universe; Mark Padgham и Mauro Lepore из ревью rOpenSci, чьи рецензии и инструменты сформировали здешние проверки; сообществу Fedora, и особенно его системным администраторам, за помощь с COPR; сопровождающим CRAN Task Views и коллекций пакетов дистрибутивов, которые ответили на запросы и рассмотрели их; и всем, кто рецензировал эту работу.

<a id="licence"></a>
## Лицензия

Распространяется на условиях одной из следующих лицензий:

- Apache License, Version 2.0, с LLVM exception ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), или
- MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) или <https://opensource.org/licenses/MIT>),

по вашему выбору (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Вариант MIT позволяет использовать noqtis там, где одной лишь Apache License недостаточно: ядро Linux принимает код под лицензиями, совместимыми с GPL версии 2, в том числе MIT, но не под одной лишь Apache-2.0. Закрытые продукты, другие ядра и драйверы могут использовать любую из двух лицензий. Сборка для ядра (`-DNQKERN=ON`) удерживает каждый кадр стека в пределах 1 KiB и берёт рабочую память у распределителя вызывающей стороны; в [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) есть модуль Linux, библиотека для драйверов Windows и kext для macOS, построенные на ней. Модуль для Linux регистрирует свои подписи (ML-DSA, SLH-DSA, Ed25519) и X25519/X448 в криптографическом API ядра.

Если вы явно не указали иное, любой вклад, намеренно представленный вами для включения в произведение, как определено в лицензии Apache-2.0, лицензируется на двойной основе, как указано выше, без каких-либо дополнительных условий.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
