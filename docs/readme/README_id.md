# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="Logo heksagon NOQTIS" />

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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · **Bahasa Indonesia** · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Terjemahan ini mungkin tertinggal dari README berbahasa Inggris; versi bahasa Inggris yang berlaku.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) menyegel persis berkas-berkas di balik sebuah hasil dengan
tanda tangan pascakuantum, sehingga siapa pun dapat memeriksa nanti, secara
luring, bahwa tidak ada yang berubah — atau melihat dengan tepat apa yang
berubah.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS dalam satu setengah menit: membuat kunci, menetapkan skema tabel, menyegel folder, memeriksanya, mengubah satu berkas, pemeriksaan gagal, lalu tabel yang tidak lagi sesuai dengan skemanya; kemudian laporan yang disegel untuk dua orang dan ditandatangani, kunci yang disimpan di penyimpanan kunci, surel bertanda tangan, dan tanda tangan OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Folder yang disegel (kapsul, bahasa Inggris: capsule) membawa manifes setiap
berkas dan tanda tangan atasnya, sehingga pemeriksaan menemukan berkas apa
pun yang diubah, ditambahkan, atau dihapus, dan menunjukkan kunci mana yang
menyegelnya. NOQTIS adalah satu pustaka C11 tanpa dependensi, ditambah
sebuah alat baris perintah. Ia mengimplementasikan ML-DSA (FIPS 204),
SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 dan SHA-3, identik byte demi
byte dengan vektor uji NIST, serta HQC (eksperimental, sesuai dengan berkas
jawaban-diketahui (known-answer) referensinya). Untuk enkapsulasi kunci pada
kisi (lattice) biasa yang tidak terstruktur, ia memiliki FrodoKEM (ISO/IEC
18033-2 Amd 2, kedua belas set parameter, setiap jawaban-diketahui
referensi), serta hibrida X-Wing (X25519 dengan ML-KEM-768) dan X25519 atau
X448 dengan FrodoKEM.
[Panduan KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) menjelaskan mana yang dipilih. Ia
memiliki binding untuk Python, JavaScript, R, Rust, Go, dan Java.

## Apa yang diklaim, diuji, dan diaudit

Kriptografi di NOQTIS adalah kode C miliknya sendiri, ditulis untuk proyek
ini. Ia tidak menyerahkan pekerjaan itu kepada OpenSSL, liboqs, atau pustaka
lain mana pun.

Setiap push menjalankan vektor ACVP dari NIST dan vektor Project Wycheproof
terhadap setiap algoritma; jumlahnya ada di
[halaman keamanan](https://noqtis.dev/security/#test-vectors), dan
`ctest --test-dir build` menjalankan pengujian yang sama di mesin Anda
(lihat [Build](#build)). Cocok dengan vektor bukanlah validasi FIPS: NOQTIS
tidak memiliki sertifikat CAVP atau CMVP. CI yang sama membandingkan NOQTIS
dengan OpenSSL 3.5 pada masukan yang sama, menjalankan apt dan dnf itu
sendiri terhadap repositori yang ditandatangani NOQTIS (Ubuntu 24.04,
Debian 12, 13, dan sid, serta rpm Fedora di atas rpm-sequoia; hasilnya ada
di
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)),
menandatangani dan memverifikasi commit dan tag git melalui `noqtis gpg`,
dan membangun arsip rilis Linux untuk kedua kalinya di runner yang baru,
gagal jika kedua hasil build berbeda satu byte saja.

Dua jenis bukti mencakup sebagian kode.
[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) menunjukkan bahwa parser byte yang tidak
tepercaya (DER, base64, JSON) tetap dalam batas dan tidak pernah meluap,
untuk setiap masukan hingga ukuran yang dinyatakan.
[Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) membuktikan aritmetika yang diandalkan kode
C: reduksi, pembulatan, NTT, dan pengodean. Tidak satu pun merupakan bukti
atas seluruh program C, dan setiap README menyebutkan di mana buktinya
berhenti.

Belum ada pihak di luar proyek yang mengaudit kode ini.
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) menetapkan cakupan pertama
yang terbatas untuk audit independen: penguraian berkas kunci dan rekaman
yang disegel, identitas algoritma, dan masukan yang cacat, dengan metode
yang dipublikasikan dan reproduser untuk setiap temuan.

Untuk melaporkan kerentanan secara pribadi, lihat [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Perlindungan

Apa yang dilakukan NOQTIS secara bawaan yang tidak dilakukan OpenSSL 4.1.1,
wolfSSL 5.9.4, dan liboqs 0.16.0, masing-masing diperiksa terhadap kode
sumber mereka ([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) memuat tabel
lengkapnya dan asal setiap selnya; belum ada pihak di luar proyek yang
meninjaunya):

| Secara bawaan | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Dekapsulasi ML-KEM dan penandatanganan ML-DSA dengan masking (orde pertama) | ya | tidak | tidak | tidak |
| Setiap tanda tangan diverifikasi sebelum dikembalikan (pemeriksaan galat, fault check) | ya | tidak | opsional, sebagian | tidak |
| Pemeriksaan waktu konstan (valgrind) dan dudect di CI | setiap push | valgrind harian | tidak ditemukan | valgrind mingguan |
| KEM dan tanda tangan hibrida serta profil tiga bagian | ya | KEM hibrida untuk TLS | KEM hibrida untuk TLS | tidak |

Perlindungan ini memakan waktu: pada satu mesin x86-64, sebelum masking
yang lebih cepat dan kode vektor di 0.3.0, dekapsulasi ML-KEM-768 dengan
masking berjalan sekitar 18 kali lebih lambat daripada tanpa masking, dan
penandatanganan ML-DSA-44 dengan masking dan pemeriksaan sekitar 10 kali
lebih lambat daripada tanpa keduanya.
[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) menjelaskan alasannya, apa yang berubah sejak
itu, dan cara mendapatkan tabel itu berdampingan dengan pustaka lain, dan
`noqtis speed` mengukur noqtis di mesin Anda. Kode ML-KEM dan ML-DSA yang
dikirim liboqs memiliki bukti yang diperiksa mesin (CBMC atas seluruh kode
C-nya, HOL Light untuk assembly-nya) yang tidak dimiliki NOQTIS.

## Stabilitas API dan ABI

0.3.0 adalah rilis pertama yang antarmuka C-nya dimaksudkan untuk bertahan.
Sejak rilis itu, fungsi, tipe, dan konstanta di `include/noqtis.h` dan
`include/nqd.h` mempertahankan maknanya, dan pustaka bersama mempertahankan
soname `libnoqtis.so.0` serta versi simbol `NOQTIS_0`. Program yang
dibangun terhadap 0.3.0 berjalan dengan setiap rilis 0.x berikutnya: rilis
berikutnya menambah antarmuka dan tidak menghapus atau mengubah apa yang
sudah ada. CI membandingkan ABI setiap build dengan rilis terakhir (abidiff
dari libabigail, `packaging/abi.sh`) dan gagal pada perubahan yang tidak
kompatibel. Berkas yang ditulis 0.3.0 (kapsul, berkas kunci, tanda tangan)
tetap dapat dibaca oleh rilis berikutnya.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Jaminan keamanan

- Setiap berkas yang tercantum di segel ada di folder, byte demi byte:
  ukuran yang sama, SHA-256 yang sama, dan SHA3-256 yang sama (mengubah
  berkas tanpa mengubah kedua digest akan memerlukan tabrakan (collision)
  pada SHA-256 dan pada SHA3-256).
- Tidak ada berkas yang ditambahkan, dihapus, atau diganti namanya, dan
  tidak ada tautan atau berkas khusus yang diselipkan.
- Daftar itu sendiri persis seperti yang ditandatangani pemegang kunci
  rahasia, dengan tanda tangan (ML-DSA atau SLH-DSA) yang dirancang untuk
  tahan terhadap serangan komputer kuantum, yang akan mematahkan tanda
  tangan RSA dan kurva eliptik.
- Dengan `-p key.pub`, kunci itulah yang menyegelnya; tanpa `-p`, hanya
  bahwa *seseorang* menyegelnya (siapa pun dapat membuat kapsul yang lolos
  pemeriksaan tanpa `-p`), dan laporan menyatakannya.
- Apa pun yang tidak dapat diperiksa NOQTIS adalah pemeriksaan yang gagal,
  tidak pernah lolos secara diam-diam.

Ia **tidak** membuktikan bahwa suatu hasil benar, kapan hasil itu disegel
(kecuali membawa stempel waktu), atau siapa pemilik sebuah kunci: lihat
[apa yang dibuktikan oleh pemeriksaan](https://noqtis.dev/guides/others/)
dan [model ancaman](https://noqtis.dev/security/).

## Prinsip desain

- **Bukti yang lebih awet daripada sertifikatnya**: `noqtis ers` menyimpan
  rekaman bukti (evidence record) RFC 4998 di samping segel, diperbarui
  sebelum sertifikat otoritas stempel waktu kedaluwarsa atau sebuah hash
  melemah, sehingga kapan sebuah folder disegel tetap dapat dibuktikan
  selama puluhan tahun.
- **Masking orde pertama**: penandatanganan ML-DSA, dekapsulasi ML-KEM dan
  HQC (milik FrodoKEM berwaktu konstan, tanpa masking), hash berkunci
  rahasia SLH-DSA, dan penandatanganan Ed25519 bekerja pada dua bagian
  (share) acak dari kunci, diperiksa oleh analisis daya orde pertama yang
  disimulasikan (TVLA) di CI; belum ada pengukuran pada perangkat keras.
- **Tanda tangan diperiksa sebelum dilepas**: dengan berkas kunci versi 2
  (`noqtis keygen` dan `noqtis passwd` menulisnya sejak 0.3.0), satu galat
  pada byte tersimpan mana pun dari kunci penandatanganan, atau satu
  pemeriksaan yang terlewat saat menandatangani, berakhir dengan NQEFLT dan
  tidak ada tanda tangan yang dilepas. Di luar pemeriksaan ini ada dua galat
  yang terkoordinasi, kunci pada token, kunci KEM, dan kunci versi 1, yang
  kolom-kolomnya yang hanya berisi keacakan masih dapat menghasilkan tanda
  tangan yang sah.
- **Uji mandiri**: `noqtis selftest` (dan `nqselftest()` di setiap binding)
  menjalankan jawaban-diketahui untuk setiap keluarga algoritma (SLH-DSA
  hanya melalui pembangkitan kuncinya; `nqselftest(3)` mencantumkan
  pengujiannya) dalam sekitar sepersepuluh detik.
- **HTTPS tanpa apa-apa lagi**: `noqtis get` dan `nqhreq` (di setiap
  binding kecuali JavaScript) mengambil melalui TLS 1.3, atau TLS 1.2 untuk
  server yang tidak mendukungnya, dengan klien TLS milik pustaka sendiri dan
  jangkar kepercayaan sistem (di macOS, pengaturan kepercayaan Keychain):
  tanpa OpenSSL, tanpa libcurl, satu tenggat untuk seluruh permintaan,
  proksi http:// bila diminta
  ([apa yang diperiksanya](https://noqtis.dev/security/)).
- **Cipher dan hash untuk protokol lain**: AES-SIV (RFC 5297) dan
  AES-GCM-SIV (RFC 8452), yang tetap aman ketika nonce berulang, stream
  cipher ChaCha20 (RFC 8439, tanpa autentikasi), dan KangarooTwelve
  (RFC 9861), masing-masing ada di setiap binding dan diperiksa terhadap
  RFC-nya.
- **Kode vektor yang dipilih saat runtime**: pada x86-64, jalur AVX2
  (transformasi ML-KEM dan ML-DSA, Keccak, SHA-256, FrodoKEM, masking) dan
  ekstensi SHA ada di setiap build dan digunakan bila prosesor memilikinya;
  pada arm64, instruksi SHA-256. Hasilnya byte yang sama dengan C portabel,
  yang diperiksa pengujian ke dua arah; `NOQTIS_NOSIMD=1` mematikannya.
- **Tertanam (embedded)**: `-DNQFREE=ON` membangun algoritmanya saja, untuk
  firmware dan kernel: tanpa sistem operasi, keacakan dari pemanggil, dan
  tanpa alokator kecuali untuk Argon2id, yang menerima alokator dari
  pemanggil (`nqsetal`).

## Surel, manajemen kunci, dan token perangkat keras

Kunci yang sama juga menandatangani dan mengenkripsi untuk orang, dalam
format yang sudah dibaca oleh alat surel dan alat kunci:

- **Beberapa penerima, dan ditandatangani**: `noqtis box -p ann.pub -p bob.pub -s me`
  menyegel berkas untuk beberapa orang sekaligus, ditandatangani oleh
  pengirimnya; siapa pun di antara mereka dapat membukanya.
- **Penyimpanan kunci**: `noqtis keys` menyimpan kunci publik orang lain
  dengan nama mereka, mensertifikasinya, dan menemukan kunci berdasarkan
  alamat surelnya.
- **S/MIME dan CMS**: `noqtis cert` menulis sertifikat X.509 untuk kunci
  noqtis, dan `noqtis smime` menandatangani dan mengenkripsi surel dengan
  ML-DSA, SLH-DSA, dan ML-KEM.
- **OpenPGP**: `noqtis pgp` membuat kunci versi 6 (RFC 9580) dengan
  algoritma pascakuantum dari RFC 9980, serta
  menandatangani, memverifikasi, mengenkripsi, dan mendekripsi dengannya.
- **Repositori, commit, dan rilis bertanda tangan**: `noqtis gpg` dan
  `noqtis gpgv` menerima baris perintah yang diberikan git, apt, dan rpm
  kepada gpg, dengan kunci-kunci tersebut; `noqtis apt sign` dan
  `noqtis rpm sign` menandatangani repositori dengan dua kunci dari keluarga
  berbeda (ML-DSA-87+Ed448 dan SLH-DSA), dan `noqtis apt hook install`
  membuat apt memeriksanya ([panduan](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Kunci pada token**: `noqtis token` menandatangani dan mendekapsulasi
  dengan kunci yang tetap berada di token PKCS #11 (kartu pintar atau modul
  keamanan perangkat keras, HSM), dan `noqtis seal --token` menyegel folder
  dengan salah satunya.
- **Disk dan brankas tanpa penghitung perangkat keras yang bisa
  disetel ulang**: `noqtis vault` menyimpan folder dalam satu berkas
  terenkripsi yang dapat dibuka setiap sistem tanpa driver, dan
  `noqtis luks` membuka kunci volume LUKS2 melalui plugin token cryptsetup.
  Keduanya terbuka dengan frasa sandi melalui Argon2id pada 1 GiB dan
  dengan setiap faktor yang didaftarkan (FIDO2 hmac-secret, kunci PKCS #11,
  berkas kunci), tidak pernah hanya melalui penghitung penguncian, dengan
  kunci pemulihan pascakuantum (`noqtis recovery`); kekuatan frasa sandi
  baru diperkirakan dan yang lemah ditolak
  ([panduan](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Kunci yang dilindungi frasa sandi**: Argon2id secara bawaan, atau
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) bila aturan mewajibkannya;
  `noqtis passwd` mengganti frasa sandi.
- **Armor teks**: `sign -a` dan `box -a` menulis tanda tangan atau berkas
  yang disegel sebagai teks (RFC 7468), untuk ditempelkan ke dalam pesan.

## Asal-usul data

Kapsul juga dapat menyatakan dari mana datanya berasal dan seperti apa
bentuknya, dalam rekaman data (`noqtis.data.json`) yang dicakup segel
seperti berkas lainnya:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Lapisan data (`nqd.h`, `-lnqd`) adalah pustaka terpisah di atas API publik,
di luar inti; lihat `noqtis-data(1)` dan
`noqtis-data(5)`.

`noqtis seal --env` juga mencatat mesin tempat hasil dibuat (rilis OS,
paket, pengaturan kernel, hash dari berkas-berkas yang dipilih) sebagai
`noqtis.env.json`, dan `noqtis check --env-diff` mencantumkan perbedaan
mesin yang memeriksa; lihat `noqtis-env(1)` dan
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Repositori ini juga merupakan GitHub Action (`action.yml`): ia membangun
`noqtis` dari kode sumbernya sendiri (dengan cache), menaruhnya di `PATH`,
lalu menyegel, memeriksa, atau melaporkan folder kapsul, atau memeriksa
datanya terhadap pergeseran (drift) dan sumbernya terhadap perubahan, di
runner Linux, macOS, dan Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Setiap masukan dan keluaran (`ok`, `status`, `verified`, `changed`,
`failed`, `report`, `json`, ...) ada di [panduan CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Instalasi

Dari paket:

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

Java (JDK 22 atau lebih baru) mengambil `io.github.rootcoder007:noqtis` dari
Maven Central; pustakanya ada di dalam jar. Setiap rilis juga memiliki arsip
untuk Linux, macOS, dan Windows, dengan `install.sh` dan `install.ps1`
sebagai berkas terpisah di sampingnya: skrip tersebut mengunduh arsip yang
tepat, memeriksanya, dan memasangnya. Untuk memasang dari arsip yang sudah
Anda miliki, salin `bin/`, `include/`, `lib/`, dan `share/` miliknya ke
sebuah prefiks seperti `/usr/local`. Tersedia RPM dan deb di Fedora COPR
dan openSUSE Build Service.

Untuk memperbarui perintah ini nanti, jalankan `noqtis update`: ia
meningkatkan salinan Homebrew dengan brew, menyebutkan manajer paket yang
memiliki salinan terpaket lainnya, dan mengganti salinan yang dibuat skrip
instalasi dengan rilis terbaru, diperiksa terhadap `SHA256SUMS` yang
ditandatangani. Ketika GitHub tidak dapat dijangkau, berkas rilis juga
disajikan di `https://noqtis.dev/rel` (salinan harian dari rilis terbaru);
`NOQTIS_BASE=https://noqtis.dev/rel`
mengarahkan skrip instalasi ke sana.

Dari repositori ini:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Resep untuk Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void, dan Wolfi
ada di `packaging/`, dan resep untuk koleksi lain (Nixpkgs, conda-forge,
Conan, vcpkg, winget, dan lainnya) di `packaging/community/`. AUR memiliki
paketnya. [Halaman instalasi](https://noqtis.dev/start/install/)
mencantumkan setiap kanal beserta statusnya.

<a id="build"></a>
## Build

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` melewati pengujian; `-DNQFREE=ON` membangun pustaka
freestanding yang hanya berisi algoritma (ia memerlukan paling banyak
`memcpy`, `memmove`, `memset`, dan `strcmp`, pada setiap tingkat
optimisasi, yang diperiksa CI dengan GCC dan clang pada x86-64 dan arm64;
clang milik Apple menambahkan `bzero` untuk kext macOS; berikan sumber acak
dengan `nqsetrng` dan, untuk Argon2id, alokator dengan `nqsetal`).
Instalasi menghasilkan alat `noqtis`, `libnoqtis`, `noqtis.h`,
`noqtis.pc`, paket CMake, dan halaman manual (`-DNQMAN=OFF` melewatinya),
serta lapisan data `libnqd` dan `nqd.h` (`-DNQDATA=OFF` melewatinya).
Proyek lain dibangun dengannya melalui `pkg-config --cflags --libs noqtis`
atau `find_package(noqtis CONFIG)` dan `target_link_libraries(... noqtis::noqtis)`.

Penyegelan dan pemeriksaan yang sama dari C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Dokumentasi

- Situs: <https://noqtis.dev/>: memulai, panduan, tutorial untuk
  [C](https://noqtis.dev/guides/c/),
  [Python](https://noqtis.dev/guides/py/),
  [JavaScript](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rust](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/), dan
  [Java](https://noqtis.dev/guides/java/), format kapsul,
  referensi API C, Python, JavaScript, R, Rust, Go, dan Java, baris
  perintah, dan
  [mengapa asal-usul pascakuantum sekarang](https://noqtis.dev/explain/why/).
- Halaman manual, dipasang bersama pustaka: `man noqtis`, `man noqtis-seal`,
  `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (sumber di [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- Spesifikasi format kapsul:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); format rekaman data:
  [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Enkapsulasi kunci mana yang dipilih (kisi terstruktur atau tidak
  terstruktur, kode, hibrida), dan cara menggantinya nanti:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Repositori apt dan rpm bertanda tangan pascakuantum, untuk pengelola dan
  pengguna, beserta apa yang dilakukan setiap rilis apt, rpm, dan dnf
  terhadapnya:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Enkripsi disk dan brankas, model ancaman (evil maid, bootkit, rollback),
  dan perbedaannya dengan BitLocker yang hanya memakai TPM:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Contoh yang dapat dijalankan: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/),
  dikompilasi dan dijalankan di CI.

## Berkontribusi, keamanan, sitasi

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): build, pengujian, gaya commit, dan
  aturan untuk kode. Semua orang mengikuti
  [Kode Etik](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): laporkan kerentanan secara pribadi.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): cara mengutip NOQTIS.

## Ucapan terima kasih

NOQTIS mengimplementasikan standar yang telah dipublikasikan dan diperiksa
terhadap karya orang lain.

- Algoritmanya adalah algoritma FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), dan
  FIPS 205 (SLH-DSA) dari NIST, yang menstandardisasi rancangan tim
  CRYSTALS-Kyber, CRYSTALS-Dilithium, dan SPHINCS+; HQC, oleh para
  pengusulnya dalam proses NIST; FrodoKEM, oleh tim FrodoKEM, yang
  jawaban-diketahui implementasi referensinya dicocokkan oleh noqtis;
  X-Wing, oleh Connolly, Schwabe, dan Westerbaan; SHA-2 dan SHA-3
  (FIPS 180-4, FIPS 202); dan Ed25519 (RFC 8032; Bernstein, Duif, Lange,
  Schwabe, dan Yang).
- Vektor ujinya milik NIST, dari Automated Cryptographic Validation
  Protocol, dan milik Project Wycheproof.
- Pemeriksaan berjalan di atas CBMC (bukti terbatas), Lean 4 dan Mathlib
  (bukti aritmetika), dudect dan Valgrind (pewaktuan), libFuzzer dan
  ClusterFuzzLite (fuzzing), serta OpenSSL 3.5 (kesesuaian pada masukan
  yang sama).
- Stempel waktu dan rekaman bukti mengikuti RFC 3161 dan RFC 4998.

Terima kasih juga kepada orang-orang yang telah meluangkan waktunya: Uwe
Ligges dan rekan-rekannya di CRAN; Jeroen Ooms, untuk R-universe; Mark
Padgham dan Mauro Lepore, dalam peninjauan rOpenSci, yang tinjauan dan
alat-alatnya membentuk pemeriksaan di sini; komunitas Fedora, dan terutama
para administrator sistemnya, atas bantuan mereka dengan COPR; para
pengelola CRAN Task Views dan koleksi paket distribusi yang menanggapi dan
meninjau permintaan; dan semua orang yang meninjau karya ini.

## Lisensi

Dilisensikan di bawah salah satu dari

- Apache License, Version 2.0, dengan pengecualian LLVM (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), atau
- lisensi MIT ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) atau
  <https://opensource.org/licenses/MIT>),

sesuai pilihan Anda (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Opsi MIT membuat noqtis dapat digunakan di tempat Apache License saja tidak
bisa: kernel Linux menerima kode di bawah lisensi yang kompatibel dengan
GPL versi 2, di antaranya MIT, dan tidak di bawah Apache-2.0 saja. Produk
tertutup, kernel lain, dan driver dapat menggunakan salah satu lisensi.
Build kernel (`-DNQKERN=ON`) menjaga setiap stack frame dalam 1 KiB dan
mengambil memori kerjanya dari alokator pemanggil; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/)
berisi modul Linux, pustaka untuk driver Windows, dan kext macOS yang
dibangun di atasnya. Modul Linux mendaftarkan tanda tangannya (ML-DSA, SLH-DSA, Ed25519) serta X25519/X448 ke API kriptografi kernel.

Kecuali Anda secara eksplisit menyatakan lain, setiap kontribusi yang
dengan sengaja Anda kirimkan untuk dimasukkan ke dalam karya ini,
sebagaimana didefinisikan dalam lisensi Apache-2.0, akan berlisensi ganda
seperti di atas, tanpa syarat atau ketentuan tambahan apa pun.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
