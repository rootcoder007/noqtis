# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="Шестоъгълното лого на NOQTIS" />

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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · **Български**

<sub>Този превод може да изостава от английския README; меродавна е английската версия.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) запечатва точно файловете зад даден резултат с
постквантов подпис, така че всеки да може по-късно, офлайн, да провери, че
нищо не се е променило — или да види какво точно се е променило.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS за минута и половина: създаване на ключ, фиксиране на схемата на таблица, запечатване на папка, проверка, промяна на един файл, проверката се проваля, после таблица, която вече не отговаря на схемата си; след това отчетът, запечатан за двама души и подписан, ключ, пазен в хранилището за ключове, подписана поща и OpenPGP подпис](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Запечатаната папка (капсула, на английски capsule) съдържа манифест на
всеки файл и подпис върху него, така че проверката открива всеки файл,
който е бил променен, добавен или премахнат, и показва кой ключ я е
запечатал. NOQTIS е една библиотека на C11 без зависимости, плюс инструмент
за команден ред. Тя реализира ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM
(FIPS 203), SHA-2 и SHA-3, байт по байт идентични с тестовите вектори на
NIST, както и HQC (експериментално, в съответствие с референтните му
файлове с известни отговори). За капсулиране на ключове върху обикновени,
неструктурирани решетки има FrodoKEM (ISO/IEC 18033-2 Amd 2, всички
дванадесет набора параметри, всеки референтен известен отговор), както и
хибридите X-Wing (X25519 с ML-KEM-768) и X25519 или X448 с FrodoKEM.
[Ръководството за KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) казва кой да изберете.
Има обвивки (bindings) за Python, JavaScript, R, Rust, Go и Java.

## Какво се твърди, тества и одитира

Криптографията в NOQTIS е собствен код на C, написан за този проект. Тя не
прехвърля работата на OpenSSL, liboqs или друга библиотека.

Всеки push изпълнява ACVP векторите на NIST и тези на Project Wycheproof
срещу всеки алгоритъм; броят им е на
[страницата за сигурност](https://noqtis.dev/security/#test-vectors), а
`ctest --test-dir build` изпълнява същите тестове на вашата машина (вижте
[Компилиране](#build)). Съвпадението с векторите не е FIPS валидиране:
NOQTIS няма сертификат CAVP или CMVP. Същият CI сравнява NOQTIS с OpenSSL
3.5 върху едни и същи входни данни, пуска самите apt и dnf срещу хранилища,
подписани от NOQTIS (Ubuntu 24.04, Debian 12, 13 и sid, както и rpm на
Fedora върху rpm-sequoia; резултатите са в
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)),
подписва и проверява git commit-и и тагове чрез `noqtis gpg` и компилира
архивите за издание за Linux втори път на нов runner, като се проваля, ако
двете компилации се различават дори с един байт.

Два вида доказателства покриват части от кода.
[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) показва, че парсерите на ненадеждни байтове
(DER, base64, JSON) остават в границите и никога не препълват, за всеки
вход до посочен размер. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) доказва аритметиката,
на която разчита кодът на C: редукциите, закръгляванията, NTT и
кодиранията. Нито едното не е доказателство за цялата програма на C и
всеки README казва къде спират доказателствата му.

Никой извън проекта все още не е одитирал кода.
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) определя първи, ограничен
обхват за независим одит: парсване на файлове с ключове и запечатани
записи, идентичност на алгоритмите и неправилно форматирани входни данни, с
публикуван метод и възпроизвеждащ пример за всяка находка.

За да съобщите поверително за уязвимост, вижте [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Защити

Какво прави NOQTIS по подразбиране, което OpenSSL 4.1.1, wolfSSL 5.9.4 и
liboqs 0.16.0 не правят, като всяко е проверено в техния изходен код
([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) съдържа цялата таблица и
откъде идва всяка клетка; никой извън проекта не я е преглеждал):

| По подразбиране | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Декапсулиране с ML-KEM и подписване с ML-DSA с маскиране (първи ред) | да | не | не | не |
| Всеки подпис се проверява, преди да бъде върнат (проверка за грешки, fault check) | да | не | по избор, частично | не |
| Проверка за постоянно време (valgrind) и dudect в CI | при всеки push | valgrind ежедневно | не е открито | valgrind ежеседмично |
| Хибридни и трикомпонентни профилни KEM и подписи | да | хибридни KEM за TLS | хибридни KEM за TLS | не |

Защитите струват време: на една x86-64 машина, преди по-бързото маскиране
и векторния код на 0.3.0, маскираното декапсулиране с ML-KEM-768 работеше
около 18 пъти по-бавно от немаскираното, а маскираното и проверявано
подписване с ML-DSA-44 — около 10 пъти по-бавно от това без двете.
[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) обяснява защо, какво се е променило оттогава и
как да получите таблицата редом с други библиотеки, а `noqtis speed` измерва
noqtis на вашата машина. Кодът за ML-KEM и ML-DSA, който liboqs
разпространява, има машинно проверени доказателства (CBMC върху целия му C
код, HOL Light за асемблера му), каквито NOQTIS няма.

## Стабилност на API и ABI

0.3.0 е първото издание, чийто C интерфейс е предназначен да остане
траен. От него нататък функциите, типовете и константите на
`include/noqtis.h` и `include/nqd.h` запазват значението си, а споделената
библиотека запазва soname `libnoqtis.so.0` и версията на символите
`NOQTIS_0`. Програма, компилирана срещу 0.3.0, работи с всяко следващо
издание 0.x: следващите издания добавят към интерфейса и не премахват и не
променят това, което вече е там. CI сравнява ABI на всяка компилация с
последното издание (abidiff от libabigail, `packaging/abi.sh`) и се проваля
при несъвместима промяна. Файловете, които 0.3.0 записва (капсули, файлове
с ключове, подписи), остават четими за следващите издания.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Гаранции за сигурност

- Всеки файл, посочен в печата, е в папката, байт по байт: същият размер,
  същият SHA-256 и същият SHA3-256 (за да се промени файл, без да се
  променят и двата хеша, би била нужна колизия в SHA-256 и в SHA3-256).
- Нито един файл не е добавен, премахнат или преименуван и не е подхвърлена
  връзка или специален файл.
- Самият списък е точно това, което притежателят на тайния ключ е подписал,
  с подпис (ML-DSA или SLH-DSA), проектиран да устоява на атаки от квантови
  компютри, които биха разбили RSA подписите и подписите върху елиптични
  криви.
- С `-p key.pub` именно този ключ я е запечатал; без `-p` — само че
  *някой* го е направил (всеки може да създаде капсула, която минава
  проверката без `-p`), и отчетът го казва.
- Всичко, което NOQTIS не може да провери, е неуспешна проверка, никога
  мълчаливо преминаване.

Той **не** доказва, че даден резултат е верен, кога е бил запечатан (освен
ако не носи времеви печат) или кой притежава даден ключ: вижте
[какво доказва проверката](https://noqtis.dev/guides/others/)
и [модела на заплахите](https://noqtis.dev/security/).

## Принципи на дизайна

- **Доказателства, които надживяват сертификатите си**: `noqtis ers` пази
  до печата запис за доказателства по RFC 4998, подновяван преди да изтече
  сертификатът на орган за времеви печати или да отслабне хеш функция, така
  че моментът на запечатване на папката остава доказуем десетилетия наред.
- **Маскиране от първи ред**: подписването с ML-DSA, декапсулирането с
  ML-KEM и HQC (това на FrodoKEM е с постоянно време, не маскирано),
  хешът с таен ключ на SLH-DSA и подписването с Ed25519 работят върху два
  случайни дяла (shares) на ключа, проверени в CI чрез симулиран анализ на
  консумацията от първи ред (TVLA); не е правено измерване върху хардуер.
- **Подписите се проверяват преди освобождаване**: с файл с ключ версия 2
  (`noqtis keygen` и `noqtis passwd` го записват от 0.3.0) единична грешка
  в който и да е съхранен байт на ключ за подписване или единична пропусната
  проверка по време на подписването завършва с NQEFLT и не се освобождава
  подпис. Извън тази проверка остават две координирани грешки, ключове
  върху токен, KEM ключове и ключове версия 1, чиито полета, съдържащи само
  случайност, все още могат да дадат валиден подпис.
- **Самотест**: `noqtis selftest` (и `nqselftest()` във всяка обвивка)
  изпълнява известни отговори за всяко семейство алгоритми (SLH-DSA само
  чрез генерирането на ключове; `nqselftest(3)` изброява тестовете) за около
  една десета от секундата.
- **HTTPS без нищо друго**: `noqtis get` и `nqhreq` (във всяка обвивка
  освен JavaScript) изтеглят през TLS 1.3, или TLS 1.2 за сървър без него,
  със собствения TLS клиент на библиотеката и системните котви на доверие
  (на macOS — настройките за доверие на Keychain): без OpenSSL, без
  libcurl, един краен срок за цялата заявка, http:// прокси при поискване
  ([какво проверява](https://noqtis.dev/security/)).
- **Шифри и хешове за други протоколи**: AES-SIV (RFC 5297) и AES-GCM-SIV
  (RFC 8452), които остават сигурни при повторение на nonce, поточният шифър
  ChaCha20 (RFC 8439, без автентикация) и KangarooTwelve (RFC 9861), всеки
  във всяка обвивка и проверен спрямо своя RFC.
- **Векторен код, избиран по време на изпълнение**: на x86-64 AVX2
  пътищата (трансформациите на ML-KEM и ML-DSA, Keccak, SHA-256, FrodoKEM,
  маскирането) и SHA разширенията са във всяка компилация и се използват,
  когато процесорът ги има; на arm64 — инструкциите за SHA-256. Те дават
  същите байтове като преносимия C код, което тестовете проверяват в двете
  посоки; `NOQTIS_NOSIMD=1` ги изключва.
- **Вградени системи**: `-DNQFREE=ON` компилира само алгоритмите, за
  фърмуер и ядра: без операционна система, със случайност от извикващия и
  без алокатор, освен за Argon2id, който получава такъв от извикващия
  (`nqsetal`).

## Поща, управление на ключове и хардуерни токени

Същите ключове подписват и шифрират и за хора, във форматите, които
инструментите за поща и ключове вече четат:

- **Няколко получатели, и с подпис**: `noqtis box -p ann.pub -p bob.pub -s me`
  запечатва файл за няколко души наведнъж, подписан от изпращача; всеки от
  тях може да го отвори.
- **Хранилище за ключове**: `noqtis keys` пази публичните ключове на други
  хора под имената им, сертифицира ги и намира ключ по имейл адреса му.
- **S/MIME и CMS**: `noqtis cert` записва X.509 сертификати за ключове на
  noqtis, а `noqtis smime` подписва и шифрира поща с ML-DSA, SLH-DSA и
  ML-KEM.
- **OpenPGP**: `noqtis pgp` създава ключове версия 6 (RFC 9580) с
  постквантовите алгоритми на RFC 9980 и
  подписва, проверява, шифрира и дешифрира с тях.
- **Подписани хранилища, commit-и и издания**: `noqtis gpg` и `noqtis gpgv`
  приемат командните редове, които git, apt и rpm подават на gpg, с тези
  ключове; `noqtis apt sign` и `noqtis rpm sign` подписват хранилище с два
  ключа от различни семейства (ML-DSA-87+Ed448 и SLH-DSA), а
  `noqtis apt hook install` кара apt да ги проверява
  ([ръководство](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Ключове върху токен**: `noqtis token` подписва и декапсулира с ключове,
  които остават върху PKCS #11 токен (смарт карта или хардуерен модул за
  сигурност, HSM), а `noqtis seal --token` запечатва папка с такъв ключ.
- **Дискове и сейфове без хардуерен брояч, който да се нулира**:
  `noqtis vault` пази папки в един шифриран файл, който всяка система отваря
  без драйвер, а `noqtis luks` отключва LUKS2 томове чрез приставка за
  токени на cryptsetup. И двете се отварят с парола чрез Argon2id при 1 GiB
  и с всеки регистриран фактор (FIDO2 hmac-secret, PKCS #11 ключ, файл с
  ключ), никога само чрез брояч за заключване, с постквантов ключ за
  възстановяване (`noqtis recovery`); силата на новите пароли се оценява, а
  слабите се отхвърлят ([ръководство](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Ключове, защитени с парола**: Argon2id по подразбиране или
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`), където правилата го изискват;
  `noqtis passwd` сменя паролата.
- **Текстова броня (armor)**: `sign -a` и `box -a` записват подпис или
  запечатан файл като текст (RFC 7468), за поставяне в съобщение.

## Произход на данните

Капсулата може да казва и откъде идват данните ѝ и каква форма имат, в
запис за данните (`noqtis.data.json`), който печатът покрива като всеки
друг файл:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Слоят за данни (`nqd.h`, `-lnqd`) е отделна библиотека върху публичния API,
извън ядрото; вижте `noqtis-data(1)` и
`noqtis-data(5)`.

`noqtis seal --env` записва и машината, на която са получени резултатите
(версия на ОС, пакети, настройки на ядрото, хешове на избрани файлове),
като `noqtis.env.json`, а `noqtis check --env-diff` изброява по какво се
различава проверяващата машина; вижте `noqtis-env(1)` и
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Хранилището е и GitHub Action (`action.yml`): компилира `noqtis` от
собствения си изходен код (с кеш), поставя го в `PATH` и запечатва,
проверява или прави отчет за папка с капсула, или проверява данните ѝ за
отклонение (drift) и източниците ѝ за промени, на runner-и с Linux, macOS и
Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Всички входове и изходи (`ok`, `status`, `verified`, `changed`, `failed`,
`report`, `json`, ...) са в [ръководството за CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Инсталиране

От пакет:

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

Java (JDK 22 или по-нова) взема `io.github.rootcoder007:noqtis` от Maven
Central; библиотеката е вътре в jar файла. Всяко издание има и архиви за
Linux, macOS и Windows, с `install.sh` и `install.ps1` като отделни файлове
до тях: скриптовете изтеглят правилния архив, проверяват го и го
инсталират. За да инсталирате от архив, който вече имате, копирайте неговите
`bin/`, `include/`, `lib/` и `share/` в префикс като `/usr/local`. Има RPM и
deb пакети във Fedora COPR и openSUSE Build Service.

За да обновите командата по-късно, изпълнете `noqtis update`: той обновява
копие от Homebrew чрез brew, посочва пакетния мениджър, на когото принадлежи
всяко друго пакетирано копие, и заменя копие, направено от инсталационните
скриптове, с най-новото издание, проверено спрямо подписания му
`SHA256SUMS`. Когато GitHub е недостъпен, файловете на изданието се
предоставят и на `https://noqtis.dev/rel` (ежедневно копие на последното
издание); `NOQTIS_BASE=https://noqtis.dev/rel`
насочва инсталационните скриптове натам.

От това хранилище:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Рецептите за Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void и Wolfi
са в `packaging/`, а тези за други колекции (Nixpkgs, conda-forge, Conan,
vcpkg, winget и други) — в `packaging/community/`. Пакетът е в AUR.
[Страницата за инсталиране](https://noqtis.dev/start/install/) изброява
всеки канал със състоянието му.

<a id="build"></a>
## Компилиране

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` пропуска тестовете; `-DNQFREE=ON` компилира самостоятелната
(freestanding) библиотека само с алгоритмите (тя се нуждае най-много от
`memcpy`, `memmove`, `memset` и `strcmp`, на всяко ниво на оптимизация,
което CI проверява с GCC и clang на x86-64 и arm64; clang на Apple добавя
`bzero` за kext на macOS; дайте ѝ източник на случайност с `nqsetrng` и, за
Argon2id, алокатор с `nqsetal`). Инсталацията дава инструмента `noqtis`,
`libnoqtis`, `noqtis.h`, `noqtis.pc`, CMake пакет и man страниците
(`-DNQMAN=OFF` ги пропуска), както и слоя за данни `libnqd` и `nqd.h`
(`-DNQDATA=OFF` ги пропуска). Други проекти се компилират с нея чрез
`pkg-config --cflags --libs noqtis` или
`find_package(noqtis CONFIG)` и `target_link_libraries(... noqtis::noqtis)`.

Същото запечатване и проверка от C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

- Сайтът: <https://noqtis.dev/>: първи стъпки, ръководства, урок за
  [C](https://noqtis.dev/guides/c/),
  [Python](https://noqtis.dev/guides/py/),
  [JavaScript](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rust](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/) и
  [Java](https://noqtis.dev/guides/java/), форматът на капсулата,
  справочниците за API на C, Python, JavaScript, R, Rust, Go и Java,
  командният ред и
  [защо постквантов произход сега](https://noqtis.dev/explain/why/).
- Man страници, инсталирани с библиотеката: `man noqtis`, `man noqtis-seal`,
  `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (изходен код в [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- Спецификацията на формата на капсулата:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); форматът на записа за
  данните: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Кое капсулиране на ключове да изберете (структурирани или
  неструктурирани решетки, кодове, хибриди) и как да го смените по-късно:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Apt и rpm хранилища с постквантов подпис, за поддържащи и потребители, с
  това какво прави с тях всяко издание на apt, rpm и dnf:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Шифриране на дискове и сейфове, моделът на заплахите (evil maid,
  буткитове, връщане към стара версия/rollback) и по какво се различава от
  BitLocker само с TPM:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Изпълними примери: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), компилирани и
  изпълнявани в CI.

## Принос, сигурност, цитиране

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): компилиране, тестове, стил на
  commit-ите и правилата за кода. Всички спазват
  [Кодекса за поведение](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): съобщете поверително за уязвимост.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): как да цитирате NOQTIS.

## Благодарности

NOQTIS реализира публикувани стандарти и се проверява спрямо работата на
други хора.

- Алгоритмите са тези от FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) и FIPS 205
  (SLH-DSA) на NIST, които стандартизират дизайните на екипите на
  CRYSTALS-Kyber, CRYSTALS-Dilithium и SPHINCS+; HQC — на авторите му в
  процеса на NIST; FrodoKEM — на екипа на FrodoKEM, с чиито известни
  отговори от референтната реализация noqtis съвпада; X-Wing — на Connolly,
  Schwabe и Westerbaan; SHA-2 и SHA-3 (FIPS 180-4, FIPS 202); и Ed25519
  (RFC 8032; Bernstein, Duif, Lange, Schwabe и Yang).
- Тестовите вектори са на NIST, от Automated Cryptographic Validation
  Protocol, и тези на Project Wycheproof.
- Проверките работят върху CBMC (ограничени доказателства), Lean 4 и
  Mathlib (доказателства на аритметиката), dudect и Valgrind (времетраене),
  libFuzzer и ClusterFuzzLite (fuzzing) и OpenSSL 3.5 (съвпадение при
  едни и същи входни данни).
- Времевите печати и записите за доказателства следват RFC 3161 и RFC 4998.

Благодарим и на хората, които отделиха от времето си: Uwe Ligges и
колегите му в CRAN; Jeroen Ooms, за R-universe; Mark Padgham и Mauro
Lepore, в рецензията на rOpenSci, чиито рецензии и инструменти оформиха
проверките тук; общността на Fedora, и особено нейните системни
администратори, за помощта с COPR; поддържащите CRAN Task Views и
колекциите от пакети на дистрибуциите, които отговориха на заявките и ги
прегледаха; и на всички, които прегледаха тази работа.

## Лиценз

Лицензирано по ваш избор под един от следните лицензи:

- Apache License, Version 2.0, с изключението LLVM (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), или
- лиценза MIT ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) или
  <https://opensource.org/licenses/MIT>),

(SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Опцията MIT прави noqtis използваем там, където само Apache License не е
достатъчен: ядрото на Linux приема код под лицензи, съвместими с GPL версия
2, сред тях MIT, но не само под Apache-2.0. Затворени продукти, други ядра
и драйвери могат да използват който и да е от двата лиценза. Компилацията
за ядро (`-DNQKERN=ON`) държи всяка рамка на стека в рамките на 1 KiB и
взема работната си памет от алокатора на извикващия; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/)
съдържа модул за Linux, библиотека за драйвери за Windows и kext за macOS,
изградени върху нея. Модулът за Linux регистрира своите подписи (ML-DSA, SLH-DSA, Ed25519) и X25519/X448 в криптографския API на ядрото.

Освен ако изрично не посочите друго, всеки принос, умишлено изпратен от вас
за включване в произведението, както е определено в лиценза Apache-2.0, ще
бъде под двоен лиценз, както е посочено по-горе, без допълнителни условия
или изисквания.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
