# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="Logoul hexagonal NOQTIS" />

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
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · **Română** · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Această traducere poate rămâne în urma README-ului în engleză; versiunea în engleză este cea de referință.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) sigilează exact fișierele din spatele unui rezultat cu o
semnătură post-cuantică, astfel încât oricine să poată verifica mai târziu,
offline, că nimic nu s-a schimbat — sau să vadă exact ce s-a schimbat.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS într-un minut și jumătate: crearea unei chei, fixarea schemei unui tabel, sigilarea unui dosar, verificarea lui, modificarea unui fișier, verificarea eșuează, apoi un tabel care nu se mai potrivește cu schema sa; apoi raportul sigilat pentru două persoane și semnat, o cheie păstrată în depozitul de chei, e-mail semnat și o semnătură OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Un dosar sigilat (o capsulă, în engleză capsule) conține un manifest al
tuturor fișierelor și o semnătură asupra lui, astfel încât o verificare
găsește orice fișier modificat, adăugat sau eliminat și arată ce cheie l-a
sigilat. NOQTIS este o singură bibliotecă C11 fără dependențe, plus un
instrument în linie de comandă. Implementează ML-DSA (FIPS 204), SLH-DSA
(FIPS 205), ML-KEM (FIPS 203), SHA-2 și SHA-3, identice octet cu octet cu
vectorii de test NIST, și HQC (experimental, conform fișierelor sale de
răspunsuri cunoscute de referință). Pentru încapsularea cheilor pe latici
simple, nestructurate, are FrodoKEM (ISO/IEC 18033-2 Amd 2, toate cele
douăsprezece seturi de parametri, fiecare răspuns cunoscut de referință),
precum și hibrizii X-Wing (X25519 cu ML-KEM-768) și X25519 sau X448 cu
FrodoKEM. [Ghidul KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) spune pe care să-l alegi.
Are legături (bindings) pentru Python, JavaScript, R, Rust, Go și Java.

## Ce se afirmă, ce se testează și ce s-a auditat

Criptografia din NOQTIS este cod C propriu, scris pentru acest proiect. Nu
transferă munca către OpenSSL, liboqs sau vreo altă bibliotecă.

Fiecare push rulează vectorii ACVP ai NIST și pe cei ai Project Wycheproof
pentru fiecare algoritm; numerele sunt pe
[pagina de securitate](https://noqtis.dev/security/#test-vectors), iar
`ctest --test-dir build` rulează aceleași teste pe mașina ta (vezi
[Compilare](#build)). Potrivirea cu vectorii nu este validare FIPS: NOQTIS
nu are certificat CAVP sau CMVP. Același CI compară NOQTIS cu OpenSSL 3.5
pe aceleași intrări, rulează chiar apt și dnf pe depozite semnate de NOQTIS
(Ubuntu 24.04, Debian 12, 13 și sid, plus rpm-ul Fedora peste rpm-sequoia;
rezultatele sunt în
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)),
semnează și verifică commit-uri și tag-uri git prin `noqtis gpg` și
compilează arhivele de lansare pentru Linux a doua oară pe un runner nou,
eșuând dacă cele două compilări diferă printr-un singur octet.

Două tipuri de demonstrații acoperă părți ale codului.
[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) arată că parserele de octeți nesiguri (DER,
base64, JSON) rămân în limite și nu depășesc niciodată capacitatea, pentru
orice intrare până la o dimensiune declarată. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md)
demonstrează aritmetica pe care se bazează codul C: reducerile, rotunjirile,
NTT-ul și codificările. Niciuna nu este o demonstrație a întregului program
C, iar fiecare README spune unde se opresc demonstrațiile sale.

Nimeni din afara proiectului nu a auditat încă codul.
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) stabilește un prim domeniu,
delimitat, pentru un audit independent: parsarea fișierelor de chei și a
înregistrărilor sigilate, identitatea algoritmilor și intrările malformate,
cu o metodă publicată și un reproducător pentru fiecare constatare.

Pentru a raporta în mod privat o vulnerabilitate, vezi
[SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Protecții

Ce face NOQTIS implicit și nu fac OpenSSL 4.1.1, wolfSSL 5.9.4 și liboqs
0.16.0, fiecare verificat în sursele lor
([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) conține tabelul complet și
proveniența fiecărei celule; nimeni din afara proiectului nu l-a revizuit):

| Implicit | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Decapsularea ML-KEM și semnarea ML-DSA mascate (ordinul întâi) | da | nu | nu | nu |
| Fiecare semnătură verificată înainte de a fi returnată (verificare de erori induse, fault check) | da | nu | opțional, parțial | nu |
| Verificarea timpului constant (valgrind) și dudect în CI | la fiecare push | valgrind zilnic | negăsit | valgrind săptămânal |
| KEM-uri și semnături hibride și cu profil în trei părți | da | KEM-uri hibride pentru TLS | KEM-uri hibride pentru TLS | nu |

Protecțiile costă timp: pe o mașină x86-64, înainte de mascarea mai rapidă
și de codul vectorial din 0.3.0, decapsularea ML-KEM-768 mascată rula de
aproximativ 18 ori mai încet decât cea nemascată, iar semnarea ML-DSA-44
mascată și verificată de aproximativ 10 ori mai încet decât fără niciuna
dintre ele.
[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) explică de ce, ce s-a schimbat de atunci și
cum obții tabelul alături de alte biblioteci, iar `noqtis speed` măsoară
noqtis pe mașina ta. Codul ML-KEM și ML-DSA livrat de liboqs are
demonstrații verificate automat (CBMC pe tot codul său C, HOL Light pentru
asamblorul său) pe care NOQTIS nu le are.

## Stabilitatea API și ABI

0.3.0 este prima versiune a cărei interfață C este gândită să dureze.
Începând cu ea, funcțiile, tipurile și constantele din `include/noqtis.h`
și `include/nqd.h` își păstrează semnificația, iar biblioteca partajată își
păstrează soname-ul `libnoqtis.so.0` și versiunea simbolurilor `NOQTIS_0`.
Un program compilat pentru 0.3.0 rulează cu orice versiune 0.x ulterioară:
versiunile ulterioare adaugă la interfață și nu elimină și nu schimbă ce
există deja. CI-ul compară ABI-ul fiecărei compilări cu ultima versiune
(abidiff din libabigail, `packaging/abi.sh`) și eșuează la o modificare
incompatibilă. Fișierele scrise de 0.3.0 (capsule, fișiere de chei,
semnături) rămân lizibile pentru versiunile ulterioare.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Garanții de securitate

- Fiecare fișier enumerat în sigiliu se află în dosar, octet cu octet:
  aceeași dimensiune, același SHA-256 și același SHA3-256 (modificarea unui
  fișier fără schimbarea ambelor amprente ar necesita o coliziune în SHA-256
  și în SHA3-256).
- Niciun fișier nu a fost adăugat, eliminat sau redenumit și nu a fost
  strecurat niciun link sau fișier special.
- Lista însăși este exact ceea ce a semnat deținătorul cheii secrete, cu o
  semnătură (ML-DSA sau SLH-DSA) concepută să reziste atacurilor
  calculatoarelor cuantice, care ar sparge semnăturile RSA și pe curbe
  eliptice.
- Cu `-p key.pub`, acea cheie a sigilat-o; fără `-p`, doar că *cineva* a
  sigilat-o (oricine poate crea o capsulă care trece verificarea fără `-p`),
  iar raportul spune asta.
- Orice nu poate verifica NOQTIS este o verificare eșuată, niciodată o
  trecere tăcută.

**Nu** demonstrează că un rezultat este corect, când a fost sigilat (dacă
nu poartă o marcă temporală) sau cine deține o cheie: vezi
[ce demonstrează o verificare](https://noqtis.dev/guides/others/)
și [modelul de amenințări](https://noqtis.dev/security/).

## Principii de proiectare

- **Dovezi care își supraviețuiesc certificatelor**: `noqtis ers` păstrează
  o înregistrare de dovezi RFC 4998 lângă sigiliu, reînnoită înainte ca
  certificatul unei autorități de marcare temporală să expire sau ca un hash
  să slăbească, astfel încât momentul sigilării unui dosar rămâne
  demonstrabil timp de decenii.
- **Mascare de ordinul întâi**: semnarea ML-DSA, decapsularea ML-KEM și HQC
  (cea a FrodoKEM este în timp constant, nu mascată), hash-ul cu cheie
  secretă al SLH-DSA și semnarea Ed25519 lucrează pe două părți (shares)
  aleatoare ale cheii, verificate în CI printr-o analiză de consum de ordinul
  întâi simulată (TVLA); nu s-a făcut nicio măsurătoare pe hardware.
- **Semnături verificate înainte de eliberare**: cu un fișier de cheie de
  versiunea 2 (`noqtis keygen` și `noqtis passwd` îl scriu începând cu
  0.3.0), o singură eroare în orice octet stocat al unei chei de semnare
  sau o singură verificare omisă în timpul semnării se termină cu NQEFLT și
  nu se eliberează nicio semnătură. În afara acestei verificări rămân două
  erori coordonate, cheile de pe un token, cheile KEM și cheile de versiunea
  1, ale căror câmpuri care conțin doar aleatoriu pot încă da o semnătură
  validă.
- **Un autotest**: `noqtis selftest` (și `nqselftest()` în fiecare legătură)
  rulează răspunsuri cunoscute pentru fiecare familie de algoritmi (SLH-DSA
  doar prin generarea cheilor; `nqselftest(3)` enumeră testele) în
  aproximativ o zecime de secundă.
- **HTTPS fără nimic altceva**: `noqtis get` și `nqhreq` (în fiecare
  legătură, cu excepția JavaScript) descarcă prin TLS 1.3, sau TLS 1.2
  pentru un server care nu îl are, cu clientul TLS propriu al bibliotecii și
  ancorele de încredere ale sistemului (pe macOS, setările de încredere din
  Keychain): fără OpenSSL, fără libcurl, un singur termen limită pentru
  întreaga cerere, un proxy http:// la cerere
  ([ce verifică](https://noqtis.dev/security/)).
- **Cifruri și hash-uri pentru alte protocoale**: AES-SIV (RFC 5297) și
  AES-GCM-SIV (RFC 8452), care rămân sigure când un nonce se repetă,
  cifrul flux ChaCha20 (RFC 8439, neautentificat) și KangarooTwelve
  (RFC 9861), fiecare în fiecare legătură și verificat față de RFC-ul său.
- **Cod vectorial ales la rulare**: pe x86-64, căile AVX2 (transformările
  ML-KEM și ML-DSA, Keccak, SHA-256, FrodoKEM, mascarea) și extensiile SHA
  sunt în fiecare compilare și sunt folosite când procesorul le are; pe
  arm64, instrucțiunile SHA-256. Produc aceiași octeți ca și codul C
  portabil, lucru pe care testele îl verifică în ambele sensuri;
  `NOQTIS_NOSIMD=1` le dezactivează.
- **Sisteme încorporate**: `-DNQFREE=ON` compilează doar algoritmii, pentru
  firmware și nuclee: fără sistem de operare, cu aleatoriu de la apelant și
  fără alocator, cu excepția Argon2id, care primește unul de la apelant
  (`nqsetal`).

## E-mail, gestionarea cheilor și token-uri hardware

Aceleași chei semnează și criptează și pentru oameni, în formatele pe care
instrumentele de e-mail și de chei le citesc deja:

- **Mai mulți destinatari, și semnat**: `noqtis box -p ann.pub -p bob.pub -s me`
  sigilează un fișier pentru mai multe persoane deodată, semnat de
  expeditor; oricare dintre ele îl poate deschide.
- **Un depozit de chei**: `noqtis keys` păstrează cheile publice ale altor
  persoane sub numele lor, le certifică și găsește o cheie după adresa de
  e-mail.
- **S/MIME și CMS**: `noqtis cert` scrie certificate X.509 pentru cheile
  noqtis, iar `noqtis smime` semnează și criptează e-mailuri cu ML-DSA,
  SLH-DSA și ML-KEM.
- **OpenPGP**: `noqtis pgp` creează chei de versiunea 6 (RFC 9580) cu
  algoritmii post-cuantici din RFC 9980 și
  semnează, verifică, criptează și decriptează cu ele.
- **Depozite, commit-uri și versiuni semnate**: `noqtis gpg` și
  `noqtis gpgv` acceptă liniile de comandă pe care git, apt și rpm le dau
  lui gpg, cu acele chei; `noqtis apt sign` și `noqtis rpm sign` semnează
  un depozit cu două chei din familii diferite (ML-DSA-87+Ed448 și
  SLH-DSA), iar `noqtis apt hook install` face ca apt să le verifice
  ([ghid](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Chei pe un token**: `noqtis token` semnează și decapsulează cu chei care
  rămân pe un token PKCS #11 (un smart card sau un modul hardware de
  securitate, HSM), iar `noqtis seal --token` sigilează un dosar cu una
  dintre ele.
- **Discuri și seifuri fără un contor hardware de resetat**:
  `noqtis vault` păstrează dosare într-un singur fișier criptat pe care
  orice sistem îl deschide fără driver, iar `noqtis luks` deblochează
  volume LUKS2 printr-un plugin de token cryptsetup. Ambele se deschid cu o
  frază de acces prin Argon2id la 1 GiB și cu fiecare factor înrolat (FIDO2
  hmac-secret, o cheie PKCS #11, un fișier de cheie), niciodată doar printr-un
  contor de blocare, cu o cheie de recuperare post-cuantică
  (`noqtis recovery`); puterea frazelor de acces noi este estimată, iar
  cele slabe sunt refuzate ([ghid](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Chei protejate prin frază de acces**: Argon2id implicit, sau
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) acolo unde regulile o cer;
  `noqtis passwd` schimbă fraza de acces.
- **Armură text (armor)**: `sign -a` și `box -a` scriu o semnătură sau un
  fișier sigilat ca text (RFC 7468), de lipit într-un mesaj.

## Proveniența datelor

O capsulă poate spune și de unde provin datele sale și ce formă au, într-o
înregistrare de date (`noqtis.data.json`) pe care sigiliul o acoperă ca pe
orice alt fișier:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Stratul de date (`nqd.h`, `-lnqd`) este o bibliotecă separată pe API-ul
public, în afara nucleului; vezi `noqtis-data(1)` și
`noqtis-data(5)`.

`noqtis seal --env` înregistrează și mașina pe care au fost obținute
rezultatele (versiunea sistemului de operare, pachete, setările nucleului,
hash-uri ale fișierelor alese) ca `noqtis.env.json`, iar
`noqtis check --env-diff` enumeră prin ce diferă mașina care verifică; vezi
`noqtis-env(1)` și [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Depozitul este și un GitHub Action (`action.yml`): compilează `noqtis` din
propria sursă (cu cache), îl pune în `PATH` și sigilează, verifică sau
raportează asupra unui dosar capsulă, ori îi verifică datele pentru derive
și sursele pentru modificări, pe runnere Linux, macOS și Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Fiecare intrare și ieșire (`ok`, `status`, `verified`, `changed`, `failed`,
`report`, `json`, ...) se află în [ghidul CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Instalare

Dintr-un pachet:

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

Java (JDK 22 sau mai nou) ia `io.github.rootcoder007:noqtis` din Maven
Central; biblioteca este în jar. Fiecare versiune are și arhive pentru
Linux, macOS și Windows, cu `install.sh` și `install.ps1` ca fișiere
separate lângă ele: scripturile descarcă arhiva potrivită, o verifică și o
instalează. Pentru a instala dintr-o arhivă pe care o ai deja, copiază
`bin/`, `include/`, `lib/` și `share/` din ea într-un prefix precum
`/usr/local`. Există RPM-uri și deb-uri pe Fedora COPR și pe openSUSE Build
Service.

Pentru a actualiza comanda mai târziu, rulează `noqtis update`: actualizează
o copie Homebrew cu brew, numește managerul de pachete căruia îi aparține
orice altă copie împachetată și înlocuiește o copie făcută de scripturile de
instalare cu cea mai nouă versiune, verificată față de `SHA256SUMS` semnat
al acesteia. Când GitHub nu poate fi accesat, fișierele versiunii sunt
servite și la `https://noqtis.dev/rel` (o copie zilnică a ultimei
versiuni); `NOQTIS_BASE=https://noqtis.dev/rel`
îndreaptă scripturile de instalare acolo.

Din acest depozit:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Rețetele pentru Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void și
Wolfi sunt în `packaging/`, iar cele pentru alte colecții (Nixpkgs,
conda-forge, Conan, vcpkg, winget și altele) în `packaging/community/`.
AUR are pachetul.
[Pagina de instalare](https://noqtis.dev/start/install/) enumeră fiecare
canal cu starea sa.

<a id="build"></a>
## Compilare

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` omite testele; `-DNQFREE=ON` compilează biblioteca
freestanding, doar cu algoritmii (are nevoie cel mult de `memcpy`,
`memmove`, `memset` și `strcmp`, la orice nivel de optimizare, lucru pe care
CI-ul îl verifică cu GCC și clang pe x86-64 și arm64; clang-ul Apple adaugă
`bzero` pentru un kext macOS; dă-i o sursă de aleatoriu cu `nqsetrng` și,
pentru Argon2id, un alocator cu `nqsetal`). Instalarea oferă instrumentul
`noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, un pachet CMake și paginile
de manual (`-DNQMAN=OFF` le omite), plus stratul de date `libnqd` și
`nqd.h` (`-DNQDATA=OFF` le omite). Alte proiecte se compilează cu ea prin
`pkg-config --cflags --libs noqtis` sau
`find_package(noqtis CONFIG)` și `target_link_libraries(... noqtis::noqtis)`.

Aceeași sigilare și verificare din C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Documentație

- Site-ul: <https://noqtis.dev/>: primii pași, ghiduri, un tutorial pentru
  [C](https://noqtis.dev/guides/c/),
  [Python](https://noqtis.dev/guides/py/),
  [JavaScript](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rust](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/) și
  [Java](https://noqtis.dev/guides/java/), formatul capsulei,
  referințele API pentru C, Python, JavaScript, R, Rust, Go și Java, linia
  de comandă și
  [de ce proveniență post-cuantică acum](https://noqtis.dev/explain/why/).
- Pagini de manual, instalate împreună cu biblioteca: `man noqtis`,
  `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (sursele în [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- Specificația formatului capsulei:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); formatul înregistrării de
  date: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Ce încapsulare de chei să alegi (latici structurate sau nestructurate,
  coduri, hibrizi) și cum o schimbi mai târziu:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Depozite apt și rpm cu semnătură post-cuantică, pentru întreținători și
  utilizatori, cu ce face fiecare versiune de apt, rpm și dnf cu ele:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Criptarea discurilor și a seifurilor, modelul de amenințări (evil maid,
  bootkit-uri, rollback) și prin ce diferă de un BitLocker doar cu TPM:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Exemple rulabile: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), compilate și rulate
  în CI.

## Contribuții, securitate, citare

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): compilare, teste, stilul commit-urilor
  și regulile pentru cod. Toată lumea respectă
  [Codul de conduită](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): raportează în mod privat o vulnerabilitate.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): cum citezi NOQTIS.

## Mulțumiri

NOQTIS implementează standarde publicate și este verificat față de munca
altor oameni.

- Algoritmii sunt cei din FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) și FIPS 205
  (SLH-DSA) ale NIST, care standardizează proiectele echipelor
  CRYSTALS-Kyber, CRYSTALS-Dilithium și SPHINCS+; HQC, al autorilor săi din
  procesul NIST; FrodoKEM, al echipei FrodoKEM, ale cărei răspunsuri
  cunoscute din implementarea de referință noqtis le reproduce; X-Wing, al
  lui Connolly, Schwabe și Westerbaan; SHA-2 și SHA-3 (FIPS 180-4,
  FIPS 202); și Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe și
  Yang).
- Vectorii de test sunt cei ai NIST, din Automated Cryptographic Validation
  Protocol, și cei ai Project Wycheproof.
- Verificările rulează pe CBMC (demonstrații mărginite), Lean 4 și Mathlib
  (demonstrații ale aritmeticii), dudect și Valgrind (timp de execuție),
  libFuzzer și ClusterFuzzLite (fuzzing) și OpenSSL 3.5 (concordanță pe
  aceleași intrări).
- Mărcile temporale și înregistrările de dovezi urmează RFC 3161 și
  RFC 4998.

Mulțumiri, de asemenea, oamenilor care și-au dedicat timpul: lui Uwe Ligges
și colegilor săi de la CRAN; lui Jeroen Ooms, pentru R-universe; lui Mark
Padgham și Mauro Lepore, din evaluarea rOpenSci, ale căror evaluări și
instrumente au modelat verificările de aici; comunității Fedora, și în
special administratorilor săi de sistem, pentru ajutorul cu COPR;
întreținătorilor CRAN Task Views și ai colecțiilor de pachete ale
distribuțiilor, care au răspuns la cereri și le-au examinat; și tuturor
celor care au revizuit această lucrare.

## Licență

Licențiat sub oricare dintre

- Apache License, Version 2.0, cu excepția LLVM (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), sau
- licența MIT ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) sau
  <https://opensource.org/licenses/MIT>),

la alegerea ta (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Opțiunea MIT face ca noqtis să poată fi folosit acolo unde doar Apache
License nu este suficientă: nucleul Linux acceptă cod sub licențe
compatibile cu GPL versiunea 2, printre care MIT, și nu doar sub
Apache-2.0. Produsele închise, alte nuclee și drivere pot folosi oricare
dintre licențe. Compilarea pentru nucleu (`-DNQKERN=ON`) păstrează fiecare
cadru de stivă sub 1 KiB și își ia memoria de lucru din alocatorul
apelantului; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) conține un modul Linux, o bibliotecă pentru
drivere Windows și un kext macOS construite pe ea. Modulul Linux își înregistrează semnăturile (ML-DSA, SLH-DSA, Ed25519) și X25519/X448 în API-ul criptografic al nucleului.

Dacă nu declari explicit altfel, orice contribuție trimisă intenționat de
tine pentru includere în lucrare, așa cum este definită în licența
Apache-2.0, va avea licență dublă ca mai sus, fără termeni sau condiții
suplimentare.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
