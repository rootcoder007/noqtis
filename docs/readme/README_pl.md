# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="Heksagonalne logo NOQTIS" />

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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · **Polski** · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>To tłumaczenie może nie nadążać za angielskim README; rozstrzygająca jest wersja angielska.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) pieczętuje dokładnie te pliki, z których powstał wynik,
podpisem postkwantowym, aby każdy mógł później, offline, sprawdzić, że nic
się nie zmieniło — albo zobaczyć, co dokładnie się zmieniło.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS w półtorej minuty: utworzenie klucza, przypięcie schematu tabeli, zapieczętowanie folderu, sprawdzenie go, zmiana jednego pliku, sprawdzenie kończy się błędem, potem tabela, która nie pasuje już do swojego schematu; następnie raport zapieczętowany dla dwóch osób i podpisany, klucz w magazynie kluczy, podpisana poczta i podpis OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Zapieczętowany folder (kapsuła, ang. capsule) zawiera manifest wszystkich
plików i podpis nad nim, więc sprawdzenie wykrywa każdy plik, który został
zmieniony, dodany lub usunięty, i pokazuje, który klucz go zapieczętował.
NOQTIS to jedna biblioteka C11 bez zależności oraz narzędzie wiersza
poleceń. Implementuje ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM
(FIPS 203), SHA-2 i SHA-3, zgodne bajt w bajt z wektorami testowymi NIST,
oraz HQC (eksperymentalnie, zgodnie z jego referencyjnymi plikami znanych
odpowiedzi). Do enkapsulacji kluczy na zwykłych, nieustrukturyzowanych
kratach ma FrodoKEM (ISO/IEC 18033-2 Amd 2, wszystkie dwanaście zestawów
parametrów, każda referencyjna znana odpowiedź) oraz hybrydy X-Wing
(X25519 z ML-KEM-768) i X25519 lub X448 z FrodoKEM.
[Przewodnik po KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) mówi, który wybrać. Ma
powiązania (bindings) dla Pythona, JavaScriptu, R, Rusta, Go i Javy.

## Co jest deklarowane, testowane i audytowane

Kryptografia w NOQTIS to własny kod C, napisany dla tego projektu. Nie
przekazuje pracy OpenSSL, liboqs ani żadnej innej bibliotece.

Każdy push uruchamia wektory ACVP NIST i wektory Project Wycheproof dla
każdego algorytmu; liczby są na
[stronie bezpieczeństwa](https://noqtis.dev/security/#test-vectors), a
`ctest --test-dir build` uruchamia te same testy na twoim komputerze (zob.
[Budowanie](#build)). Zgodność z wektorami nie jest walidacją FIPS: NOQTIS
nie ma certyfikatu CAVP ani CMVP. To samo CI porównuje NOQTIS z OpenSSL 3.5
na tych samych danych wejściowych, uruchamia same apt i dnf na
repozytoriach podpisanych przez NOQTIS (Ubuntu 24.04, Debian 12, 13 i sid
oraz rpm Fedory na rpm-sequoia; wyniki są w
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)),
podpisuje i weryfikuje commity i tagi git przez `noqtis gpg` oraz buduje
archiwa wydań dla Linuksa drugi raz na świeżym runnerze, kończąc się
błędem, jeśli oba buildy różnią się choćby jednym bajtem.

Dwa rodzaje dowodów obejmują części kodu.
[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) pokazuje, że parsery niezaufanych bajtów
(DER, base64, JSON) pozostają w granicach i nigdy nie przepełniają się,
dla każdego wejścia do podanego rozmiaru. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md)
dowodzi arytmetyki, na której opiera się C: redukcji, zaokrągleń, NTT i
kodowań. Żaden z nich nie jest dowodem całego programu w C, a każde README
mówi, gdzie kończą się jego dowody.

Nikt spoza projektu nie przeprowadził jeszcze audytu kodu.
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) określa pierwszy, ograniczony
zakres niezależnego audytu: parsowanie plików kluczy i zapieczętowanych
rekordów, tożsamość algorytmów i błędnie sformowane dane wejściowe, z
opublikowaną metodą i reprodukcją dla każdego znaleziska.

Aby prywatnie zgłosić podatność, zob. [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Zabezpieczenia

Co NOQTIS robi domyślnie, a czego nie robią OpenSSL 4.1.1, wolfSSL 5.9.4 i
liboqs 0.16.0, każde sprawdzone w ich źródłach
([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) zawiera całą tabelę i źródło
każdej komórki; nikt spoza projektu jej nie przejrzał):

| Domyślnie | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Dekapsulacja ML-KEM i podpisywanie ML-DSA z maskowaniem (pierwszego rzędu) | tak | nie | nie | nie |
| Każdy podpis weryfikowany przed zwróceniem (kontrola błędów, fault check) | tak | nie | opcjonalnie, częściowo | nie |
| Kontrola stałego czasu (valgrind) i dudect w CI | każdy push | valgrind codziennie | nie znaleziono | valgrind co tydzień |
| Hybrydowe i trzyczęściowe profile KEM i podpisów | tak | hybrydowe KEM dla TLS | hybrydowe KEM dla TLS | nie |

Zabezpieczenia kosztują czas: na jednej maszynie x86-64, przed szybszym
maskowaniem i kodem wektorowym z 0.3.0, maskowana dekapsulacja ML-KEM-768
działała około 18 razy wolniej niż niemaskowana, a maskowane, sprawdzane
podpisywanie ML-DSA-44 około 10 razy wolniej niż bez obu tych zabezpieczeń.
[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) wyjaśnia dlaczego, co się od tego czasu
zmieniło i jak uzyskać tabelę obok innych bibliotek, a `noqtis speed` mierzy
noqtis na twoim komputerze. Kod ML-KEM i ML-DSA dostarczany przez liboqs ma
dowody sprawdzone maszynowo (CBMC dla całego jego C, HOL Light dla jego
asemblera), których NOQTIS nie ma.

## Stabilność API i ABI

0.3.0 to pierwsze wydanie, którego interfejs C ma być trwały. Od niego
funkcje, typy i stałe z `include/noqtis.h` i `include/nqd.h` zachowują
swoje znaczenie, a biblioteka współdzielona zachowuje soname
`libnoqtis.so.0` i wersję symboli `NOQTIS_0`. Program zbudowany względem
0.3.0 działa z każdym późniejszym wydaniem 0.x: późniejsze wydania
rozszerzają interfejs i nie usuwają ani nie zmieniają tego, co już w nim
jest. CI porównuje ABI każdego buildu z ostatnim wydaniem (abidiff z
libabigail, `packaging/abi.sh`) i kończy się błędem przy niezgodnej
zmianie. Pliki zapisane przez 0.3.0 (kapsuły, pliki kluczy, podpisy)
pozostają czytelne dla późniejszych wydań.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Gwarancje bezpieczeństwa

- Każdy plik wymieniony w pieczęci jest w folderze, bajt w bajt: ten sam
  rozmiar, ten sam SHA-256 i ten sam SHA3-256 (zmiana pliku bez zmiany obu
  skrótów wymagałaby kolizji w SHA-256 i w SHA3-256).
- Żaden plik nie został dodany, usunięty ani przemianowany, i nie
  podrzucono żadnego dowiązania ani pliku specjalnego.
- Sama lista jest dokładnie tym, co podpisał posiadacz klucza tajnego,
  podpisem (ML-DSA lub SLH-DSA) zaprojektowanym tak, by opierał się atakom
  komputerów kwantowych, które złamałyby podpisy RSA i oparte na krzywych
  eliptycznych.
- Z `-p key.pub` zapieczętował ją właśnie ten klucz; bez `-p` wiadomo
  tylko, że zrobił to *ktoś* (każdy może utworzyć kapsułę, która przechodzi
  sprawdzenie bez `-p`), i raport to stwierdza.
- Wszystko, czego NOQTIS nie może sprawdzić, jest nieudanym sprawdzeniem,
  nigdy cichym przejściem.

**Nie** dowodzi, że wynik jest poprawny, kiedy został zapieczętowany
(chyba że zawiera znacznik czasu) ani kto jest właścicielem klucza: zob.
[co dowodzi sprawdzenie](https://noqtis.dev/guides/others/)
i [model zagrożeń](https://noqtis.dev/security/).

## Zasady projektowe

- **Dowody, które przetrwają swoje certyfikaty**: `noqtis ers` przechowuje
  obok pieczęci rekord dowodowy RFC 4998, odnawiany, zanim wygaśnie
  certyfikat urzędu znacznika czasu lub osłabnie funkcja skrótu, więc
  moment zapieczętowania folderu pozostaje możliwy do udowodnienia przez
  dziesięciolecia.
- **Maskowanie pierwszego rzędu**: podpisywanie ML-DSA, dekapsulacja ML-KEM
  i HQC (dekapsulacja FrodoKEM działa w stałym czasie, nie jest maskowana),
  skrót SLH-DSA z kluczem tajnym i podpisywanie Ed25519 działają na dwóch
  losowych udziałach klucza, sprawdzane w CI symulowaną analizą mocy
  pierwszego rzędu (TVLA); nie wykonano żadnego pomiaru na sprzęcie.
- **Podpisy sprawdzane przed wydaniem**: z plikiem klucza w wersji 2
  (`noqtis keygen` i `noqtis passwd` zapisują ją od 0.3.0) pojedynczy błąd
  w dowolnym zapisanym bajcie klucza podpisującego albo pojedyncze pominięte
  sprawdzenie podczas podpisywania kończy się NQEFLT i żaden podpis nie
  zostaje wydany. Poza tą kontrolą są dwa skoordynowane błędy, klucze na
  tokenie, klucze KEM oraz klucze w wersji 1, których pola zawierające
  tylko losowość mogą nadal dać prawidłowy podpis.
- **Autotest**: `noqtis selftest` (i `nqselftest()` w każdym powiązaniu)
  uruchamia znane odpowiedzi dla każdej rodziny algorytmów (SLH-DSA tylko
  przez generowanie kluczy; `nqselftest(3)` wymienia testy) w około jedną
  dziesiątą sekundy.
- **HTTPS bez niczego więcej**: `noqtis get` i `nqhreq` (w każdym
  powiązaniu oprócz JavaScriptu) pobierają przez TLS 1.3, lub TLS 1.2 dla
  serwera bez niego, własnym klientem TLS biblioteki i systemowymi
  kotwicami zaufania (na macOS ustawieniami zaufania Pęku kluczy): bez
  OpenSSL, bez libcurl, z jednym terminem dla całego żądania, z proxy
  http:// na życzenie ([co sprawdza](https://noqtis.dev/security/)).
- **Szyfry i skróty dla innych protokołów**: AES-SIV (RFC 5297) i
  AES-GCM-SIV (RFC 8452), które pozostają bezpieczne przy powtórzonym
  nonce, szyfr strumieniowy ChaCha20 (RFC 8439, bez uwierzytelniania) oraz
  KangarooTwelve (RFC 9861), każdy w każdym powiązaniu i sprawdzony względem
  swojego RFC.
- **Kod wektorowy wybierany w czasie działania**: na x86-64 ścieżki AVX2
  (transformacje ML-KEM i ML-DSA, Keccak, SHA-256, FrodoKEM, maskowanie) i
  rozszerzenia SHA są w każdym buildzie i są używane, gdy procesor je ma;
  na arm64 instrukcje SHA-256. Dają te same bajty co przenośny kod C, co
  testy sprawdzają w obie strony; `NOQTIS_NOSIMD=1` je wyłącza.
- **Systemy wbudowane**: `-DNQFREE=ON` buduje same algorytmy, dla firmware'u
  i jąder: bez systemu operacyjnego, z losowością od wywołującego i bez
  alokatora, z wyjątkiem Argon2id, który przyjmuje go od wywołującego
  (`nqsetal`).

## Poczta, zarządzanie kluczami i tokeny sprzętowe

Te same klucze podpisują i szyfrują także dla ludzi, w formatach, które
narzędzia pocztowe i do kluczy już odczytują:

- **Kilku odbiorców, z podpisem**: `noqtis box -p ann.pub -p bob.pub -s me`
  pieczętuje plik dla kilku osób naraz, podpisany przez nadawcę; otworzyć
  go może każda z nich.
- **Magazyn kluczy**: `noqtis keys` przechowuje klucze publiczne innych
  osób pod ich nazwami, certyfikuje je i znajduje klucz po adresie e-mail.
- **S/MIME i CMS**: `noqtis cert` zapisuje certyfikaty X.509 dla kluczy
  noqtis, a `noqtis smime` podpisuje i szyfruje pocztę za pomocą ML-DSA,
  SLH-DSA i ML-KEM.
- **OpenPGP**: `noqtis pgp` tworzy klucze w wersji 6 (RFC 9580) z
  algorytmami postkwantowymi RFC 9980 i
  podpisuje, weryfikuje, szyfruje i odszyfrowuje nimi.
- **Podpisane repozytoria, commity i wydania**: `noqtis gpg` i
  `noqtis gpgv` przyjmują wiersze poleceń, które git, apt i rpm przekazują
  gpg, z tymi kluczami; `noqtis apt sign` i `noqtis rpm sign` podpisują
  repozytorium dwoma kluczami z różnych rodzin (ML-DSA-87+Ed448 i
  SLH-DSA), a `noqtis apt hook install` sprawia, że apt je sprawdza
  ([przewodnik](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Klucze na tokenie**: `noqtis token` podpisuje i dekapsuluje kluczami,
  które pozostają na tokenie PKCS #11 (karcie inteligentnej lub sprzętowym
  module bezpieczeństwa, HSM), a `noqtis seal --token` pieczętuje nim
  folder.
- **Dyski i sejfy bez sprzętowego licznika do zresetowania**:
  `noqtis vault` przechowuje foldery w jednym zaszyfrowanym pliku, który
  każdy system otwiera bez sterownika, a `noqtis luks` odblokowuje woluminy
  LUKS2 przez wtyczkę tokenu cryptsetup. Oba otwierają się hasłem przez
  Argon2id przy 1 GiB i każdym zarejestrowanym czynnikiem (FIDO2
  hmac-secret, klucz PKCS #11, plik klucza), nigdy przez sam licznik
  blokady, z postkwantowym kluczem odzyskiwania (`noqtis recovery`); siła
  nowych haseł jest szacowana, a słabe są odrzucane
  ([przewodnik](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Klucze chronione hasłem**: domyślnie Argon2id lub
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) tam, gdzie wymagają tego przepisy;
  `noqtis passwd` zmienia hasło.
- **Opakowanie tekstowe (armor)**: `sign -a` i `box -a` zapisują podpis lub
  zapieczętowany plik jako tekst (RFC 7468), do wklejenia do wiadomości.

## Pochodzenie danych

Kapsuła może też mówić, skąd pochodzą jej dane i jaki mają kształt, w
rekordzie danych (`noqtis.data.json`), który pieczęć obejmuje jak każdy
inny plik:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Warstwa danych (`nqd.h`, `-lnqd`) to osobna biblioteka w publicznym API,
poza rdzeniem; zob. `noqtis-data(1)` i
`noqtis-data(5)`.

`noqtis seal --env` zapisuje też maszynę, na której powstały wyniki
(wydanie systemu, pakiety, ustawienia jądra, skróty wybranych plików) jako
`noqtis.env.json`, a `noqtis check --env-diff` wymienia, czym różni się
maszyna sprawdzająca; zob. `noqtis-env(1)` i
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Repozytorium jest też akcją GitHub (`action.yml`): buduje `noqtis` z
własnego źródła (z pamięcią podręczną), umieszcza go w `PATH` i pieczętuje,
sprawdza lub raportuje folder kapsuły albo sprawdza jego dane pod kątem
dryfu, a jego źródła pod kątem zmian, na runnerach Linux, macOS i Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Wszystkie wejścia i wyjścia (`ok`, `status`, `verified`, `changed`,
`failed`, `report`, `json`, ...) są w [przewodniku CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Instalacja

Z pakietu:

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

Java (JDK 22 lub nowszy) pobiera `io.github.rootcoder007:noqtis` z Maven
Central; biblioteka jest w pliku jar. Każde wydanie ma też archiwa dla
Linuksa, macOS i Windows, z `install.sh` i `install.ps1` jako osobnymi
plikami obok nich: skrypty pobierają właściwe archiwum, sprawdzają je i
instalują. Aby zainstalować z archiwum, które już masz, skopiuj jego `bin/`,
`include/`, `lib/` i `share/` do prefiksu, takiego jak `/usr/local`. Są też
pakiety RPM i deb w Fedora COPR i openSUSE Build Service.

Aby później zaktualizować polecenie, uruchom `noqtis update`: aktualizuje
kopię z Homebrew przez brew, wskazuje menedżer pakietów, do którego należy
każda inna spakowana kopia, a kopię utworzoną przez skrypty instalacyjne
zastępuje najnowszym wydaniem, sprawdzonym względem jego podpisanego
`SHA256SUMS`. Gdy GitHub jest nieosiągalny, pliki wydań są też udostępniane
pod `https://noqtis.dev/rel` (codzienna kopia najnowszego wydania);
`NOQTIS_BASE=https://noqtis.dev/rel` kieruje tam skrypty instalacyjne.

Z tego repozytorium:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Receptury dla Alpine, Arch, Debiana, Fedory, Gentoo, Homebrew, Void i
Wolfi są w `packaging/`, a te dla innych kolekcji (Nixpkgs, conda-forge,
Conan, vcpkg, winget i innych) w `packaging/community/`. Pakiet jest w
AUR. [Strona instalacji](https://noqtis.dev/start/install/) wymienia każdy
kanał wraz z jego stanem.

<a id="build"></a>
## Budowanie

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` pomija testy; `-DNQFREE=ON` buduje wolnostojącą
(freestanding) bibliotekę zawierającą tylko algorytmy (potrzebuje co
najwyżej `memcpy`, `memmove`, `memset` i `strcmp`, na każdym poziomie
optymalizacji, co CI sprawdza GCC i clangiem na x86-64 i arm64; clang
Apple'a dodaje `bzero` dla kext macOS; podaj jej źródło losowości przez
`nqsetrng`, a dla Argon2id alokator przez `nqsetal`). Instalacja daje
narzędzie `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, pakiet CMake i
strony podręcznika (`-DNQMAN=OFF` je pomija) oraz warstwę danych `libnqd`
i `nqd.h` (`-DNQDATA=OFF` je pomija). Inne projekty budują się z nią przez
`pkg-config --cflags --libs noqtis` lub
`find_package(noqtis CONFIG)` i `target_link_libraries(... noqtis::noqtis)`.

To samo pieczętowanie i sprawdzanie z C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Dokumentacja

- Strona: <https://noqtis.dev/>: pierwsze kroki, przewodniki, samouczek dla
  [C](https://noqtis.dev/guides/c/),
  [Pythona](https://noqtis.dev/guides/py/),
  [JavaScriptu](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rusta](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/) i
  [Javy](https://noqtis.dev/guides/java/), format kapsuły,
  dokumentacja API dla C, Pythona, JavaScriptu, R, Rusta, Go i Javy, wiersz
  poleceń oraz
  [dlaczego postkwantowe pochodzenie danych już teraz](https://noqtis.dev/explain/why/).
- Strony podręcznika, instalowane z biblioteką: `man noqtis`,
  `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (źródła w [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- Specyfikacja formatu kapsuły:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); format rekordu danych:
  [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Którą enkapsulację kluczy wybrać (kraty ustrukturyzowane lub
  nieustrukturyzowane, kody, hybrydy) i jak ją później zmienić:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Postkwantowo podpisane repozytoria apt i rpm, dla opiekunów i
  użytkowników, z tym, co robi z nimi każde wydanie apt, rpm i dnf:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Szyfrowanie dysków i sejfów, model zagrożeń (evil maid, bootkity,
  wycofanie wersji/rollback) i czym różni się od BitLockera opartego
  wyłącznie na TPM:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Przykłady do uruchomienia: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), kompilowane
  i uruchamiane w CI.

## Współtworzenie, bezpieczeństwo, cytowanie

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): budowanie, testy, styl commitów i
  zasady dotyczące kodu. Wszyscy przestrzegają
  [Kodeksu postępowania](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): prywatne zgłaszanie podatności.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): jak cytować NOQTIS.

## Podziękowania

NOQTIS implementuje opublikowane standardy i jest sprawdzany względem
pracy innych osób.

- Algorytmy pochodzą z FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) i FIPS 205
  (SLH-DSA) NIST, które standaryzują projekty zespołów CRYSTALS-Kyber,
  CRYSTALS-Dilithium i SPHINCS+; HQC — jego autorów zgłoszenia do procesu
  NIST; FrodoKEM — zespołu FrodoKEM, z którego implementacją referencyjną
  noqtis zgadza się co do znanych odpowiedzi; X-Wing — Connolly'ego,
  Schwabego i Westerbaana; SHA-2 i SHA-3 (FIPS 180-4, FIPS 202); oraz
  Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe i Yang).
- Wektory testowe pochodzą od NIST, z Automated Cryptographic Validation
  Protocol, oraz z Project Wycheproof.
- Kontrole działają na CBMC (dowody ograniczone), Lean 4 i Mathlib (dowody
  arytmetyki), dudect i Valgrind (czas wykonania), libFuzzer i
  ClusterFuzzLite (fuzzing) oraz OpenSSL 3.5 (zgodność na tych samych
  danych wejściowych).
- Znaczniki czasu i rekordy dowodowe są zgodne z RFC 3161 i RFC 4998.

Dziękujemy też osobom, które poświęciły swój czas: Uwe Liggesowi i jego
współpracownikom z CRAN; Jeroenowi Oomsowi za R-universe; Markowi
Padghamowi i Mauro Leporemu z przeglądu rOpenSci, których recenzje i
narzędzia ukształtowały tutejsze kontrole; społeczności Fedory, a zwłaszcza
jej administratorom systemów, za pomoc przy COPR; opiekunom CRAN Task Views
i kolekcji pakietów dystrybucji, którzy odpowiedzieli na prośby i je
przejrzeli; oraz wszystkim, którzy przejrzeli tę pracę.

## Licencja

Licencjonowane na warunkach jednej z licencji:

- Apache License, Version 2.0, z wyjątkiem LLVM (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), lub
- licencji MIT ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) lub
  <https://opensource.org/licenses/MIT>),

według twojego wyboru (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Opcja MIT pozwala używać noqtis tam, gdzie sama Apache License nie
wystarcza: jądro Linuksa przyjmuje kod na licencjach zgodnych z GPL w
wersji 2, w tym MIT, a nie na samej Apache-2.0. Zamknięte produkty, inne
jądra i sterowniki mogą używać dowolnej z tych licencji. Build dla jądra
(`-DNQKERN=ON`) utrzymuje każdą ramkę stosu w granicach 1 KiB i pobiera
pamięć roboczą z alokatora wywołującego; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) zawiera moduł
Linuksa, bibliotekę dla sterowników Windows i kext macOS zbudowane na tej
podstawie. Moduł dla Linuksa rejestruje swoje podpisy (ML-DSA, SLH-DSA, Ed25519) oraz X25519/X448 w kryptograficznym API jądra.

O ile wyraźnie nie zaznaczysz inaczej, każdy wkład celowo przesłany przez
ciebie do włączenia do dzieła, w rozumieniu licencji Apache-2.0, będzie
objęty podwójną licencją jak wyżej, bez żadnych dodatkowych warunków.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
