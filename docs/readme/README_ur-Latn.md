# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="NOQTIS ka hexagon logo" />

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
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · **Roman Urdu** · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Yeh tarjuma angrezi README se peeche reh sakta hai; mustanad angrezi version hi hai.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) kisi result ke peeche ki bilkul wohi files ek post-quantum
signature se seal karta hai, taake koi bhi baad mein, offline, check kar sake
ke kuch nahin badla — ya bilkul dekh sake ke kya badla.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS dedh minute mein: key banana, table ka schema pin karna, folder seal karna, use check karna, ek file badalna, check fail hota hai, phir ek table jo ab apne schema mein fit nahin; phir do logon ke liye seal aur sign ki gayi report, key store mein rakhi gayi key, signed mail aur ek OpenPGP signature](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Ek sealed folder (capsule) mein har file ka manifest aur us par ek signature
hota hai, is liye check har us file ko pakad leta hai jo badli gayi, add ki
gayi ya hata di gayi, aur dikhata hai ke kis key ne use seal kiya. NOQTIS ek
C11 library hai jis ki koi dependency nahin, aur saath ek command-line tool.
Yeh ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 aur
SHA-3 implement karta hai, jo NIST test vectors se byte-byte milte hain, aur
HQC (experimental, us ki reference known-answer files ke mutabiq). Saade,
unstructured lattices par key encapsulation ke liye is mein FrodoKEM hai
(ISO/IEC 18033-2 Amd 2, tamam baarah parameter sets, har reference known
answer), aur hybrids X-Wing (X25519 ke saath ML-KEM-768) aur X25519 ya X448
ke saath FrodoKEM. [KEM guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) batati hai ke kaun
sa chunein. Is ke bindings Python, JavaScript, R, Rust, Go aur Java ke liye
hain.

## Kya daawa kiya gaya, kya test hua aur kya audit hua

NOQTIS ki cryptography us ka apna C code hai, jo isi project ke liye likha
gaya. Yeh kaam OpenSSL, liboqs ya kisi aur library ke hawale nahin karta.

Har push har algorithm par NIST ke ACVP vectors aur Project Wycheproof ke
vectors chalata hai; ginti
[security page](https://noqtis.dev/security/#test-vectors) par hai, aur
`ctest --test-dir build` wohi tests aap ki machine par chalata hai (dekhiye
[Build](#build)). Vectors se match hona FIPS validation nahin hai: NOQTIS ke
paas koi CAVP ya CMVP certificate nahin. Wohi CI NOQTIS ka OpenSSL 3.5 se
ek jaise inputs par muqabla karta hai, NOQTIS ki sign ki hui repositories par
khud apt aur dnf chalata hai (Ubuntu 24.04, Debian 12, 13 aur sid, aur
rpm-sequoia par Fedora ka rpm; nataij
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)
mein hain), `noqtis gpg` ke zariye git commits aur tags sign aur verify
karta hai, aur Linux release archives ko ek naye runner par doosri baar
build karta hai, aur agar dono builds mein ek byte ka bhi farq ho to fail
hota hai.

Do qism ke proofs code ke kuch hisson ko cover karte hain.
[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) dikhata hai ke untrusted bytes ke parsers
(DER, base64, JSON) ek bataye gaye size tak har input ke liye hadd ke andar
rehte hain aur kabhi overflow nahin hote. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) us
arithmetic ko prove karta hai jis par C code tika hai: reductions, roundings,
NTT aur encodings. In mein se koi bhi poore C program ka proof nahin, aur har
README batata hai ke us ke proofs kahan ruk jaate hain.

Project se bahar kisi ne abhi tak code audit nahin kiya.
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) ek independent audit ke liye
pehla, mehdood scope tay karta hai: key-file aur sealed-record parsing,
algorithm identity aur kharab (malformed) input, ek shaya shuda tareeqe aur
har finding ke liye ek reproducer ke saath.

Kisi vulnerability ki private report ke liye [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md)
dekhiye.

## Hifazati intezamat

NOQTIS default mein kya karta hai jo OpenSSL 4.1.1, wolfSSL 5.9.4 aur
liboqs 0.16.0 nahin karte, har cheez un ke source mein check ki gayi
([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) mein poori table hai aur har
cell kahan se aaya; project se bahar kisi ne ise review nahin kiya):

| Default mein | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| ML-KEM decapsulation aur ML-DSA signing masked (first order) | haan | nahin | nahin | nahin |
| Har signature wapas dene se pehle verify (fault check) | haan | nahin | opt-in, juzvi | nahin |
| Constant-time check (valgrind) aur dudect CI mein | har push | valgrind rozana | nahin mila | valgrind haftawar |
| Hybrid aur teen-hisson wale profile KEMs aur signatures | haan | TLS ke liye hybrid KEMs | TLS ke liye hybrid KEMs | nahin |

In hifazati intezamat ki qeemat waqt hai: ek x86-64 machine par, 0.3.0 ki
tez masking aur vector code se pehle, masked ML-KEM-768 decapsulation
unmasked se taqreeban 18 guna dheemi chalti thi, aur masked, checked
ML-DSA-44 signing dono ke baghair se taqreeban 10 guna dheemi.
[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) batata hai kyun, tab se kya badla, aur table ko
doosri libraries ke saath kaise hasil karein, aur `noqtis speed` aap ki
machine par noqtis ko naapta hai. liboqs jo ML-KEM aur ML-DSA code ship
karta hai us ke paas machine-checked proofs hain (us ke saare C par CBMC,
us ke assembly ke liye HOL Light) jo NOQTIS ke paas nahin.

## API aur ABI ka istehkaam

0.3.0 pehli release hai jis ka C interface dair tak qaim rehne ke liye
banaya gaya hai. Is se aage, `include/noqtis.h` aur `include/nqd.h` ke
functions, types aur constants apna matlab barqarar rakhte hain, aur shared
library soname `libnoqtis.so.0` aur symbol version `NOQTIS_0` barqarar rakhti
hai. 0.3.0 ke against build kiya gaya program har baad ki 0.x release ke
saath chalta hai: baad ki releases interface mein izafa karti hain aur jo
maujood hai use na hatati hain na badalti hain. CI har build ki ABI ka
pichhli release se muqabla karta hai (libabigail ka abidiff,
`packaging/abi.sh`) aur incompatible tabdeeli par fail hota hai. 0.3.0 ki
likhi hui files (capsules, key files, signatures) baad ki releases mein
parhne ke qabil rehti hain.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Security ki zamanatein

- Seal mein darj har file folder mein hai, byte-byte: wohi size, wohi
  SHA-256 aur wohi SHA3-256 (dono digests badle baghair file badalne ke liye
  SHA-256 aur SHA3-256 dono mein collision chahiye hoga).
- Koi file add, remove ya rename nahin hui, aur koi link ya special file
  chupke se nahin daali gayi.
- List khud bilkul wohi hai jo secret key ke maalik ne sign ki, ek aisi
  signature (ML-DSA ya SLH-DSA) se jo quantum computers ke hamlon ka
  muqabla karne ke liye design ki gayi hai, jo RSA aur elliptic-curve
  signatures ko tod denge.
- `-p key.pub` ke saath, usi key ne ise seal kiya; `-p` ke baghair, sirf yeh
  ke *kisi ne* kiya (koi bhi aisa capsule bana sakta hai jo `-p` ke baghair
  check pass kare), aur report yahi kehti hai.
- Jo kuch NOQTIS check nahin kar sakta woh failed check hai, kabhi khamosh
  pass nahin.

Yeh prove **nahin** karta ke result sahi hai, woh kab seal hua (jab tak us
par timestamp na ho), ya key ka maalik kaun hai: dekhiye
[check kya prove karta hai](https://noqtis.dev/guides/others/)
aur [threat model](https://noqtis.dev/security/).

## Design ke usool

- **Saboot jo apne certificates se zyada jeete hain**: `noqtis ers` seal ke
  saath ek RFC 4998 evidence record rakhta hai, jo time-stamping authority
  ka certificate expire hone ya hash kamzor hone se pehle renew hota hai,
  taake folder kab seal hua yeh dahaiyon tak sabit kiya ja sake.
- **First-order masking**: ML-DSA signing, ML-KEM aur HQC decapsulation
  (FrodoKEM ki constant time hai, masked nahin), SLH-DSA ka secret-keyed hash
  aur Ed25519 signing key ke do random shares par kaam karte hain, jinhein CI
  mein simulated first-order power analysis (TVLA) se check kiya jaata hai;
  hardware par koi measurement nahin hui.
- **Release se pehle signatures ka check**: version 2 ki key file ke saath
  (`noqtis keygen` aur `noqtis passwd` 0.3.0 se ise likhte hain), signing key
  ke kisi bhi stored byte mein ek fault, ya sign karte waqt ek chhoota hua
  check, NQEFLT par khatam hota hai aur koi signature release nahin hoti. Is
  check se bahar hain do coordinated faults, token par keys, KEM keys, aur
  version 1 keys, jin ke sirf-randomness wale fields ab bhi valid signature
  de sakte hain.
- **Self-test**: `noqtis selftest` (aur har binding mein `nqselftest()`) har
  algorithm family ke known answers chalata hai (SLH-DSA sirf us ki key
  generation se; `nqselftest(3)` tests ki list deta hai) taqreeban second ke
  dasvein hisse mein.
- **HTTPS aur kuch nahin**: `noqtis get` aur `nqhreq` (JavaScript ke ilawa
  har binding mein) TLS 1.3 par fetch karte hain, ya us server ke liye TLS
  1.2 jis ke paas 1.3 na ho, library ke apne TLS client aur system ke trust
  anchors ke saath (macOS par Keychain ki trust settings): na OpenSSL, na
  libcurl, poori request par ek deadline, maangne par http:// proxy
  ([yeh kya check karta hai](https://noqtis.dev/security/)).
- **Doosre protocols ke liye ciphers aur hashes**: AES-SIV (RFC 5297) aur
  AES-GCM-SIV (RFC 8452), jo nonce dohraye jaane par bhi mehfooz rehte hain,
  ChaCha20 stream cipher (RFC 8439, unauthenticated), aur KangarooTwelve
  (RFC 9861), har ek har binding mein aur apne RFC ke against checked.
- **Run time par chuna gaya vector code**: x86-64 par AVX2 paths (ML-KEM aur
  ML-DSA transforms, Keccak, SHA-256, FrodoKEM, masking) aur SHA extensions
  har build mein hain aur tab istemal hote hain jab processor mein hon;
  arm64 par SHA-256 instructions. Yeh portable C jaise hi bytes dete hain,
  jise tests dono taraf se check karte hain; `NOQTIS_NOSIMD=1` inhein band
  karta hai.
- **Embedded**: `-DNQFREE=ON` sirf algorithms build karta hai, firmware aur
  kernels ke liye: koi operating system nahin, randomness caller se, aur koi
  allocator nahin siwaye Argon2id ke, jo caller se ek leta hai (`nqsetal`).

## Mail, key management aur hardware tokens

Wohi keys logon ke liye bhi sign aur encrypt karti hain, un formats mein jo
mail aur key tools pehle se parhte hain:

- **Kai recipients, aur signed**: `noqtis box -p ann.pub -p bob.pub -s me`
  ek file ko ek saath kai logon ke liye seal karta hai, bhejne wale ki
  signature ke saath; un mein se koi bhi use khol sakta hai.
- **Key store**: `noqtis keys` doosre logon ki public keys un ke naamon se
  rakhta hai, unhein certify karta hai, aur e-mail address se key dhoondta
  hai.
- **S/MIME aur CMS**: `noqtis cert` noqtis keys ke liye X.509 certificates
  likhta hai, aur `noqtis smime` ML-DSA, SLH-DSA aur ML-KEM se mail sign aur
  encrypt karta hai.
- **OpenPGP**: `noqtis pgp` RFC 9980 ke post-quantum algorithms ke saath
  version 6 keys (RFC 9580) banata hai, aur
  un se sign, verify, encrypt aur decrypt karta hai.
- **Signed repositories, commits aur releases**: `noqtis gpg` aur
  `noqtis gpgv` woh command lines lete hain jo git, apt aur rpm gpg ko dete
  hain, in keys ke saath; `noqtis apt sign` aur `noqtis rpm sign` repository
  ko do mukhtalif families ki do keys se sign karte hain (ML-DSA-87+Ed448 aur
  SLH-DSA), aur `noqtis apt hook install` apt se unhein check karwata hai
  ([guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Token par keys**: `noqtis token` un keys se sign aur decapsulate karta
  hai jo PKCS #11 token (smart card ya hardware security module) par rehti
  hain, aur `noqtis seal --token` un mein se ek se folder seal karta hai.
- **Disks aur vaults baghair aise hardware counter ke jise reset kiya ja
  sake**: `noqtis vault` folders ko ek encrypted file mein rakhta hai jise
  har system baghair driver ke kholta hai, aur `noqtis luks` cryptsetup token
  plugin ke zariye LUKS2 volumes unlock karta hai. Dono passphrase se
  Argon2id ke zariye 1 GiB par aur har enrolled factor (FIDO2 hmac-secret,
  PKCS #11 key, key file) se khulte hain, kabhi sirf lockout counter se
  nahin, ek post-quantum recovery key (`noqtis recovery`) ke saath; nayi
  passphrases ka andaza lagaya jaata hai aur kamzor wali radd ki jaati hain
  ([guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Passphrase se mehfooz keys**: default mein Argon2id, ya
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) jahan qawaid us ka taqaza karein;
  `noqtis passwd` passphrase badalta hai.
- **Text armor**: `sign -a` aur `box -a` signature ya sealed file ko text
  (RFC 7468) ki shakal mein likhte hain, message mein paste karne ke liye.

## Data ka maakhaz (provenance)

Capsule yeh bhi bata sakta hai ke us ka data kahan se aaya aur us ki shakal
kya hai, ek data record (`noqtis.data.json`) mein jise seal kisi bhi doosri
file ki tarah cover karta hai:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Data layer (`nqd.h`, `-lnqd`) public API par ek alag library hai, core se
bahar; dekhiye `noqtis-data(1)` aur
`noqtis-data(5)`.

`noqtis seal --env` us machine ko bhi record karta hai jis par results bane
(OS release, packages, kernel settings, chuni hui files ke hashes)
`noqtis.env.json` ki shakal mein, aur `noqtis check --env-diff` batata hai ke
check karne wali machine kis tarah mukhtalif hai; dekhiye `noqtis-env(1)` aur
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Yeh repository ek GitHub Action (`action.yml`) bhi hai: yeh `noqtis` ko apne
source se build karta hai (cached), use `PATH` par rakhta hai, aur capsule
folder ko seal, check ya us par report karta hai, ya us ke data mein drift
aur us ke sources mein tabdeeli check karta hai, Linux, macOS aur Windows
runners par.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Har input aur output (`ok`, `status`, `verified`, `changed`, `failed`,
`report`, `json`, ...) [CI guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md) mein hai.

## Install

Package se:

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

Java (JDK 22 ya us se naya) `io.github.rootcoder007:noqtis` Maven Central se
leta hai; library jar ke andar hai. Har release mein Linux, macOS aur
Windows ke archives bhi hain, `install.sh` aur `install.ps1` un ke saath alag
files ki shakal mein: scripts sahi archive download karte hain, use check
karte hain aur install karte hain. Jo archive aap ke paas pehle se hai us se
install karne ke liye, us ke `bin/`, `include/`, `lib/` aur `share/` ko
`/usr/local` jaise prefix mein copy kariye. Fedora COPR aur openSUSE Build
Service par RPMs aur debs hain.

Baad mein command update karne ke liye `noqtis update` chalaiye: yeh
Homebrew copy ko brew se upgrade karta hai, kisi bhi doosri packaged copy ke
maalik package manager ka naam batata hai, aur install scripts ki banayi
hui copy ko sab se nayi release se badal deta hai, jo us ke signed
`SHA256SUMS` ke against check hoti hai. Jab GitHub tak pahunch na ho, release
files `https://noqtis.dev/rel` par bhi milti hain (latest release ki rozana
copy); `NOQTIS_BASE=https://noqtis.dev/rel`
install scripts ko wahan bhejta hai.

Is repository se:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void aur Wolfi ki recipes
`packaging/` mein hain, aur doosri collections (Nixpkgs, conda-forge, Conan,
vcpkg, winget waghaira) ki `packaging/community/` mein. AUR mein package
maujood hai. [Install page](https://noqtis.dev/start/install/) har channel
ko us ke status ke saath list karta hai.

<a id="build"></a>
## Build

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` tests chhor deta hai; `-DNQFREE=ON` freestanding,
sirf-algorithms library build karta hai (ise zyada se zyada `memcpy`,
`memmove`, `memset` aur `strcmp` chahiye, har optimization level par, jise
CI x86-64 aur arm64 par GCC aur clang se check karta hai; Apple ka clang
macOS kext ke liye `bzero` jorta hai; ise `nqsetrng` se randomness ka source
dijiye aur, Argon2id ke liye, `nqsetal` se allocator). Install se `noqtis`
tool, `libnoqtis`, `noqtis.h`, `noqtis.pc`, ek CMake package aur manual pages
milte hain (`-DNQMAN=OFF` inhein chhor deta hai), aur data layer `libnqd` aur
`nqd.h` (`-DNQDATA=OFF` inhein chhor deta hai). Doosre projects is ke against
`pkg-config --cflags --libs noqtis` ya
`find_package(noqtis CONFIG)` aur `target_link_libraries(... noqtis::noqtis)`
se build hote hain.

C se wohi seal aur check (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Documentation

- Site: <https://noqtis.dev/>: shuruaat, guides, tutorial
  [C](https://noqtis.dev/guides/c/),
  [Python](https://noqtis.dev/guides/py/),
  [JavaScript](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rust](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/) aur
  [Java](https://noqtis.dev/guides/java/) ke liye, capsule format,
  C, Python, JavaScript, R, Rust, Go aur Java ke API references, command
  line, aur
  [post-quantum provenance abhi kyun](https://noqtis.dev/explain/why/).
- Manual pages, library ke saath install hoti hain: `man noqtis`,
  `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (sources [man/](https://github.com/rootcoder007/noqtis/tree/main/man/) mein).
- Capsule format ki specification:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); data record format:
  [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Kaun si key encapsulation chunein (structured ya unstructured lattices,
  codes, hybrids), aur baad mein use kaise badlein:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Post-quantum signed apt aur rpm repositories, maintainers aur users ke
  liye, is ke saath ke har apt, rpm aur dnf release un ke saath kya karti hai:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Disk aur vault encryption, threat model (evil maid, bootkits, rollback)
  aur yeh sirf-TPM wale BitLocker se kaise mukhtalif hai:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Chalne wali misaalein: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), CI mein compile
  aur run hoti hain.

## Contribute karna, security, citation

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): build, tests, commit style aur code ke
  qawaid. Sab log [Code of Conduct](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md) ki pairwi karte hain.
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): vulnerability ki private report kariye.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): NOQTIS ko cite kaise karein.

## Shukriya

NOQTIS shaya shuda standards implement karta hai aur doosre logon ke kaam ke
against check hota hai.

- Algorithms NIST ke FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) aur FIPS 205
  (SLH-DSA) ke hain, jo CRYSTALS-Kyber, CRYSTALS-Dilithium aur SPHINCS+ teams
  ke designs ko standardise karte hain; HQC, NIST process mein us ke pesh
  karne walon ka; FrodoKEM, FrodoKEM team ka, jis ki reference implementation
  ke known answers se noqtis match karta hai; X-Wing, Connolly, Schwabe aur
  Westerbaan ka; SHA-2 aur SHA-3 (FIPS 180-4, FIPS 202); aur Ed25519
  (RFC 8032; Bernstein, Duif, Lange, Schwabe aur Yang).
- Test vectors NIST ke hain, Automated Cryptographic Validation Protocol se,
  aur Project Wycheproof ke.
- Checks CBMC (bounded proofs), Lean 4 aur Mathlib (arithmetic ke proofs),
  dudect aur Valgrind (timing), libFuzzer aur ClusterFuzzLite (fuzzing) aur
  OpenSSL 3.5 (ek jaise inputs par mutabiqat) par chalte hain.
- Timestamps aur evidence records RFC 3161 aur RFC 4998 ki pairwi karte
  hain.

Un logon ka bhi shukriya jinhon ne apna waqt diya: Uwe Ligges aur CRAN mein
un ke saathi; Jeroen Ooms, R-universe ke liye; Mark Padgham aur Mauro Lepore,
rOpenSci ke review mein, jin ke reviews aur tools ne yahan ke checks ko
shakal di; Fedora community, aur khaas taur par us ke system administrators,
COPR mein madad ke liye; CRAN Task Views aur distributions ki package
collections ke maintainers jinhon ne requests ka jawab diya aur unhein review
kiya; aur har woh shakhs jis ne is kaam ko review kiya.

## Licence

In mein se kisi ek ke tehat licensed:

- Apache License, Version 2.0, LLVM exception ke saath
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), ya
- MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) ya
  <https://opensource.org/licenses/MIT>),

aap ki marzi se (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

MIT option noqtis ko wahan qabil-e-istemal banata hai jahan akeli Apache
License nahin: Linux kernel GPL version 2 se compatible licences ke tehat
code leta hai, jin mein MIT shamil hai, aur akeli Apache-2.0 ke tehat nahin.
Band (closed) products, doosre kernels aur drivers dono mein se koi bhi
licence istemal kar sakte hain. Kernel build (`-DNQKERN=ON`) har stack frame
ko 1 KiB ke andar rakhta hai aur apni working memory caller ke allocator se
leta hai; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) mein is par bana ek Linux module, Windows
drivers ke liye ek library aur ek macOS kext hai. Linux module apne signatures (ML-DSA, SLH-DSA, Ed25519) aur X25519/X448 ko kernel ki crypto API mein register karta hai.

Jab tak aap wazeh taur par kuch aur na kahein, aap ki taraf se kaam mein
shamil karne ke liye jaan boojh kar bheja gaya har contribution, jaisa ke
Apache-2.0 license mein define kiya gaya hai, upar ki tarah dual licensed
hoga, baghair kisi izafi sharait ya terms ke.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
