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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · **Türkçe** · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Bu çeviri İngilizce README'nin gerisinde kalabilir; esas alınan İngilizce sürümdür.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs), bir sonucun arkasındaki dosyaların tam olarak kendilerini kuantum sonrası (post-quantum) bir imzayla mühürler; böylece herkes daha sonra, çevrimdışı olarak, hiçbir şeyin değişmediğini doğrulayabilir — ya da tam olarak neyin değiştiğini görebilir.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![Bir buçuk dakikada NOQTIS: bir anahtar oluştur, bir tablo şemasını sabitle, bir klasörü mühürle, denetle, bir dosyayı değiştir, denetim başarısız olur, ardından artık şemasına uymayan bir tablo; sonra iki kişi için mühürlenmiş ve imzalanmış rapor, anahtar deposunda tutulan bir anahtar, imzalı e-posta ve bir OpenPGP imzası](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Mühürlenmiş bir klasör (bir kapsül, capsule) tüm dosyaların bir manifestosunu ve bunun üzerinde bir imzayı taşır; böylece bir denetim değiştirilen, eklenen ya da kaldırılan her dosyayı bulur ve klasörü hangi anahtarın mühürlediğini gösterir. NOQTIS, bağımlılığı olmayan tek bir C11 kütüphanesi ve bir komut satırı aracıdır. ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 ve SHA-3'ü NIST test vektörleriyle bayt bayt aynı olacak şekilde, HQC'yi ise (deneysel, referans bilinen yanıt dosyalarıyla eşleşen) uygular. Düz, yapısız kafesler üzerinde anahtar kapsülleme için FrodoKEM (ISO/IEC 18033-2 Amd 2, on iki parametre kümesinin tamamı, her referans bilinen yanıt) ile X-Wing (X25519 ile ML-KEM-768) ve FrodoKEM ile X25519 veya X448 melezlerini (hybrid) içerir. [KEM kılavuzu](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) hangisinin seçileceğini söyler. Python, JavaScript, R, Rust, Go ve Java için bağlamaları (bindings) vardır.

## Neler iddia edildi, test edildi ve denetlendi

NOQTIS'teki kriptografi, bu proje için yazılmış kendi C kodudur. İşi OpenSSL'e, liboqs'a ya da başka bir kütüphaneye devretmez.

Her push, NIST'in ACVP vektörlerini ve Project Wycheproof'unkileri her algoritmaya karşı çalıştırır; sayılar [güvenlik sayfasındadır](https://noqtis.dev/security/#test-vectors) ve `ctest --test-dir build` aynı testleri sizin makinenizde çalıştırır (bkz. [Derleme](#build)). Vektörlerle eşleşmek FIPS doğrulaması değildir: NOQTIS'in CAVP ya da CMVP sertifikası yoktur. Aynı CI, NOQTIS'i aynı girdiler üzerinde OpenSSL 3.5 ile karşılaştırır, NOQTIS'in imzaladığı depolara karşı apt ve dnf'in kendisini çalıştırır (Ubuntu 24.04, Debian 12, 13 ve sid ile rpm-sequoia üzerinde Fedora'nın rpm'i; sonuçlar [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did) içindedir), `noqtis gpg` aracılığıyla git commit'lerini ve etiketlerini imzalar ve doğrular, ve Linux sürüm arşivlerini temiz bir runner üzerinde ikinci kez derleyerek iki derleme tek bir bayt bile farklıysa başarısız olur.

İki tür ispat kodun bazı bölümlerini kapsar. [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md), güvenilmeyen baytların ayrıştırıcılarının (DER, base64, JSON) belirtilen bir boyuta kadar her girdi için sınırlar içinde kaldığını ve asla taşmadığını gösterir. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md), C kodunun dayandığı aritmetiği ispatlar: indirgemeler, yuvarlamalar, NTT ve kodlamalar. Hiçbiri C programının tamamının ispatı değildir ve her README ispatlarının nerede bittiğini söyler.

Proje dışından hiç kimse kodu henüz denetlemedi. [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md), bağımsız bir denetim için ilk ve sınırlı bir kapsam belirler: anahtar dosyalarının ve mühürlü kayıtların ayrıştırılması, algoritma kimliği ve bozuk girdiler; yayımlanmış bir yöntem ve her bulgu için bir yeniden üretme örneği ile.

Bir güvenlik açığını gizli olarak bildirmek için [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md) dosyasına bakın.

## Korumalar

NOQTIS'in varsayılan olarak yaptığı, OpenSSL 4.1.1, wolfSSL 5.9.4 ve liboqs 0.16.0'ın ise yapmadığı şeyler; her biri kaynak kodlarına karşı denetlenmiştir ([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) tablonun tamamını ve her hücrenin nereden geldiğini içerir; proje dışından hiç kimse onu gözden geçirmedi):

| Varsayılan olarak | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| ML-KEM kapsül açma ve ML-DSA imzalama maskeli (birinci derece) | evet | hayır | hayır | hayır |
| Her imza döndürülmeden önce doğrulanır (hata denetimi) | evet | hayır | isteğe bağlı, kısmi | hayır |
| CI'da sabit zaman denetimi (valgrind) ve dudect | her push'ta | valgrind günlük | bulunamadı | valgrind haftalık |
| Melez ve üç parçalı profil KEM'leri ve imzaları | evet | TLS için melez KEM'ler | TLS için melez KEM'ler | hayır |

Korumaların zaman maliyeti vardır: bir x86-64 makinede, 0.3.0'ın daha hızlı maskelemesi ve vektör kodundan önce, maskeli ML-KEM-768 kapsül açma maskesize göre yaklaşık 18 kat, maskeli ve denetimli ML-DSA-44 imzalama ise ikisi de olmayana göre yaklaşık 10 kat daha yavaş çalışıyordu. [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) bunun nedenini, o zamandan beri neyin değiştiğini ve tablonun diğer kütüphanelerle yan yana nasıl elde edileceğini anlatır; `noqtis speed` ise noqtis'i sizin makinenizde ölçer. liboqs'un dağıttığı ML-KEM ve ML-DSA kodunun, NOQTIS'te olmayan makine denetimli ispatları vardır (C kodunun tamamı üzerinde CBMC, assembly'si için HOL Light).

## API ve ABI kararlılığı

0.3.0, C arayüzü kalıcı olması amaçlanan ilk sürümdür. Bu sürümden itibaren `include/noqtis.h` ve `include/nqd.h` içindeki fonksiyonlar, türler ve sabitler anlamlarını korur; paylaşımlı kütüphane de `libnoqtis.so.0` soname'ini ve `NOQTIS_0` sembol sürümünü korur. 0.3.0'a karşı derlenmiş bir program sonraki her 0.x sürümüyle çalışır: sonraki sürümler arayüze ekleme yapar, var olanı kaldırmaz ya da değiştirmez. CI, her derlemenin ABI'sini son sürümle karşılaştırır (libabigail'in abidiff'i, `packaging/abi.sh`) ve uyumsuz bir değişiklikte başarısız olur. 0.3.0'ın yazdığı dosyalar (kapsüller, anahtar dosyaları, imzalar) sonraki sürümler tarafından okunabilir kalır.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Güvenlik güvenceleri

- Mührün listelediği her dosya klasörde bayt bayt bulunur: aynı boyut, aynı SHA-256 ve aynı SHA3-256 (bir dosyayı her iki özeti de değiştirmeden değiştirmek, hem SHA-256'da hem de SHA3-256'da bir çakışma gerektirir).
- Hiçbir dosya eklenmedi, kaldırılmadı ya da yeniden adlandırılmadı; araya hiçbir bağlantı ya da özel dosya sokulmadı.
- Listenin kendisi, gizli anahtarın sahibinin tam olarak imzaladığı şeydir; imza (ML-DSA veya SLH-DSA), RSA ve eliptik eğri imzalarını kırabilecek kuantum bilgisayarların saldırılarına dayanacak şekilde tasarlanmıştır.
- `-p key.pub` ile, onu mühürleyenin o anahtar olduğu; `-p` olmadan ise yalnızca *birinin* mühürlediği (herkes `-p` olmadan denetimden geçen bir kapsül oluşturabilir) gösterilir ve rapor bunu belirtir.
- NOQTIS'in denetleyemediği her şey başarısız bir denetimdir, asla sessiz bir geçiş değildir.

Şunları **ispatlamaz**: bir sonucun doğru olduğunu, ne zaman mühürlendiğini (bir zaman damgası taşımadıkça) ya da bir anahtarın kime ait olduğunu; bkz. [bir denetim neyi ispatlar](https://noqtis.dev/guides/others/) ve [tehdit modeli](https://noqtis.dev/security/).

## Tasarım ilkeleri

- **Sertifikalarından uzun yaşayan kanıtlar**: `noqtis ers`, mührün yanında RFC 4998 kanıt kaydı (evidence record) tutar; bu kayıt bir zaman damgası otoritesinin sertifikasının süresi dolmadan ya da bir özet fonksiyonu zayıflamadan önce yenilenir, böylece bir klasörün ne zaman mühürlendiği onlarca yıl boyunca ispatlanabilir kalır.
- **Birinci derece maskeleme**: ML-DSA imzalama, ML-KEM ve HQC kapsül açma (FrodoKEM'inki maskeli değil, sabit zamanlıdır), SLH-DSA'nın gizli anahtarlı özeti ve Ed25519 imzalama, anahtarın iki rastgele payı üzerinde çalışır ve CI'da birinci derece benzetimli bir güç analiziyle (TVLA) denetlenir; donanım üzerinde hiçbir ölçüm yapılmadı.
- **Yayımlanmadan önce denetlenen imzalar**: sürüm 2 anahtar dosyasıyla (`noqtis keygen` ve `noqtis passwd` 0.3.0'dan itibaren bunu yazar), bir imzalama anahtarının saklanan herhangi bir baytındaki tek bir hata ya da imzalama sırasında atlanan tek bir denetim NQEFLT ile sonuçlanır ve hiçbir imza yayımlanmaz. Bu denetimin dışında kalanlar: iki koordineli hata, bir token üzerindeki anahtarlar, KEM anahtarları ve yalnızca rastgelelikten oluşan alanları hâlâ geçerli bir imza verebilen sürüm 1 anahtarları.
- **Bir öz test**: `noqtis selftest` (ve her bağlamadaki `nqselftest()`), her algoritma ailesi için bilinen yanıtları (SLH-DSA'yı yalnızca anahtar üretimiyle; `nqselftest(3)` testleri listeler) yaklaşık saniyenin onda birinde çalıştırır.
- **Başka hiçbir şeye ihtiyaç duymayan HTTPS**: `noqtis get` ve `nqhreq` (JavaScript dışındaki her bağlamada), kütüphanenin kendi TLS istemcisi ve sistemin güven çapalarıyla (macOS'ta Anahtar Zinciri'nin güven ayarlarıyla) TLS 1.3 üzerinden, onu desteklemeyen bir sunucu için TLS 1.2 üzerinden indirir: OpenSSL yok, libcurl yok, tüm istek için tek bir süre sınırı, istendiğinde bir http:// vekil sunucusu ([neleri denetlediği](https://noqtis.dev/security/)).
- **Diğer protokoller için şifreler ve özet fonksiyonları**: bir nonce tekrarlandığında güvenli kalan AES-SIV (RFC 5297) ve AES-GCM-SIV (RFC 8452), ChaCha20 akış şifresi (RFC 8439, kimlik doğrulamasız) ve KangarooTwelve (RFC 9861); her biri her bağlamada bulunur ve kendi RFC'sine karşı denetlenir.
- **Çalışma zamanında seçilen vektör kodu**: x86-64'te AVX2 yolları (ML-KEM ve ML-DSA dönüşümleri, Keccak, SHA-256, FrodoKEM, maskeleme) ve SHA uzantıları her derlemede bulunur ve işlemci bunlara sahipse kullanılır; arm64'te SHA-256 komutları. Taşınabilir C ile aynı baytları üretirler ve testler bunu her iki yönde denetler; `NOQTIS_NOSIMD=1` bunları kapatır.
- **Gömülü**: `-DNQFREE=ON`, aygıt yazılımı ve çekirdekler için yalnızca algoritmaları derler: işletim sistemi yok, rastgelelik çağırandan gelir ve Argon2id dışında bellek ayırıcı yoktur; Argon2id de çağırandan bir tane alır (`nqsetal`).

## E-posta, anahtar yönetimi ve donanım token'ları

Aynı anahtarlar, e-posta ve anahtar araçlarının zaten okuduğu biçimlerde insanlar için de imzalar ve şifreler:

- **Birden çok alıcı ve imzalı**: `noqtis box -p ann.pub -p bob.pub -s me` bir dosyayı aynı anda birkaç kişi için, göndereni tarafından imzalanmış olarak mühürler; bu kişilerden herhangi biri onu açabilir.
- **Bir anahtar deposu**: `noqtis keys` başkalarının açık anahtarlarını adları altında tutar, onları sertifikalandırır ve bir anahtarı e-posta adresinden bulur.
- **S/MIME ve CMS**: `noqtis cert` noqtis anahtarları için X.509 sertifikaları yazar, `noqtis smime` ise e-postayı ML-DSA, SLH-DSA ve ML-KEM ile imzalar ve şifreler.
- **OpenPGP**: `noqtis pgp`, RFC 9980'in kuantum sonrası algoritmalarıyla sürüm 6 anahtarları (RFC 9580) oluşturur ve bunlarla imzalar, doğrular, şifreler ve şifre çözer.
- **İmzalı depolar, commit'ler ve sürümler**: `noqtis gpg` ve `noqtis gpgv`, git, apt ve rpm'in gpg'ye verdiği komut satırlarını bu anahtarlarla kabul eder; `noqtis apt sign` ve `noqtis rpm sign` bir depoyu farklı ailelerden iki anahtarla (ML-DSA-87+Ed448 ve SLH-DSA) imzalar, `noqtis apt hook install` ise apt'nin bunları denetlemesini sağlar ([kılavuz](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Token üzerindeki anahtarlar**: `noqtis token`, bir PKCS #11 token'ı (bir akıllı kart ya da bir donanım güvenlik modülü) üzerinde kalan anahtarlarla imzalar ve kapsül açar; `noqtis seal --token` ise böyle bir anahtarla bir klasörü mühürler.
- **Sıfırlanacak bir donanım sayacı olmayan diskler ve kasalar**: `noqtis vault`, klasörleri her sistemin sürücü olmadan açabildiği tek bir şifreli dosyada tutar; `noqtis luks` ise LUKS2 birimlerinin kilidini bir cryptsetup token eklentisi aracılığıyla açar. Her ikisi de 1 GiB ile Argon2id üzerinden bir parola ifadesiyle ve kayıtlı her faktörle (FIDO2 hmac-secret, bir PKCS #11 anahtarı, bir anahtar dosyası) açılır, asla yalnızca bir kilitleme sayacıyla açılmaz; kuantum sonrası bir kurtarma anahtarı (`noqtis recovery`) vardır; yeni parola ifadelerinin gücü tahmin edilir ve zayıf olanlar reddedilir ([kılavuz](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Parola ifadesiyle korunan anahtarlar**: varsayılan olarak Argon2id, kuralların gerektirdiği yerlerde PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`); `noqtis passwd` parola ifadesini değiştirir.
- **Metin zırhı (armor)**: `sign -a` ve `box -a`, bir imzayı ya da mühürlü bir dosyayı bir iletiye yapıştırmak için metin olarak (RFC 7468) yazar.

## Veri kökeni

Bir kapsül, verilerinin nereden geldiğini ve hangi biçimde olduğunu da, mührün diğer her dosya gibi kapsadığı bir veri kaydında (`noqtis.data.json`) belirtebilir:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Veri katmanı (`nqd.h`, `-lnqd`), çekirdeğin dışında, açık API üzerine kurulu ayrı bir kütüphanedir; bkz. `noqtis-data(1)` ve `noqtis-data(5)`.

`noqtis seal --env`, sonuçların üretildiği makineyi de (işletim sistemi sürümü, paketler, çekirdek ayarları, seçilen dosyaların özetleri) `noqtis.env.json` olarak kaydeder; `noqtis check --env-diff` ise denetleyen makinenin nasıl farklı olduğunu listeler; bkz. `noqtis-env(1)` ve [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Depo aynı zamanda bir GitHub Action'dır (`action.yml`): `noqtis`'i kendi kaynağından (önbellekli) derler, `PATH`'e koyar ve Linux, macOS ve Windows runner'larında bir kapsül klasörünü mühürler, denetler ya da onun hakkında rapor verir, veya verilerini sapmaya (drift), kaynaklarını değişikliklere karşı denetler.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Her girdi ve çıktı (`ok`, `status`, `verified`, `changed`, `failed`, `report`, `json`, ...) [CI kılavuzunda](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md) yer alır.

## Kurulum

Bir paketten:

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

Java (JDK 22 veya üstü) `io.github.rootcoder007:noqtis` paketini Maven Central'dan alır; kütüphane jar'ın içindedir. Her sürümde ayrıca Linux, macOS ve Windows için arşivler ve yanlarında ayrı dosyalar olarak `install.sh` ve `install.ps1` bulunur: betikler doğru arşivi indirir, denetler ve kurar. Elinizde zaten bulunan bir arşivden kurmak için onun `bin/`, `include/`, `lib/` ve `share/` dizinlerini `/usr/local` gibi bir önek dizinine kopyalayın. Fedora COPR'da ve openSUSE Build Service'te RPM'ler ve deb'ler vardır.

Komutu daha sonra güncellemek için `noqtis update` çalıştırın: Homebrew kopyasını brew ile yükseltir, paketlenmiş diğer kopyalar için hangi paket yöneticisine ait olduklarını söyler ve kurulum betiklerinin oluşturduğu bir kopyayı, imzalı `SHA256SUMS` dosyasına karşı denetlenmiş en yeni sürümle değiştirir. GitHub'a erişilemediğinde sürüm dosyaları `https://noqtis.dev/rel` adresinden de sunulur (en son sürümün günlük bir kopyası); `NOQTIS_BASE=https://noqtis.dev/rel` kurulum betiklerini oraya yönlendirir.

Bu depodan:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void ve Wolfi tarifleri `packaging/` içinde, diğer koleksiyonlarınki (Nixpkgs, conda-forge, Conan, vcpkg, winget ve diğerleri) `packaging/community/` içindedir. Paket AUR'da da var. [Kurulum sayfası](https://noqtis.dev/start/install/) her kanalı durumuyla birlikte listeler.

<a id="build"></a>
## Derleme

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` testleri atlar; `-DNQFREE=ON` bağımsız (freestanding), yalnızca algoritmaları içeren kütüphaneyi derler (her optimizasyon düzeyinde en fazla `memcpy`, `memmove`, `memset` ve `strcmp` gerektirir; CI bunu x86-64 ve arm64 üzerinde GCC ve clang ile denetler; Apple'ın clang'ı bir macOS kext'i için `bzero` ekler; ona `nqsetrng` ile bir rastgelelik kaynağı ve Argon2id için `nqsetal` ile bir bellek ayırıcı verin). Kurulum; `noqtis` aracını, `libnoqtis`, `noqtis.h`, `noqtis.pc`, bir CMake paketini ve kılavuz sayfalarını (`-DNQMAN=OFF` bunları atlar), ayrıca `libnqd` ve `nqd.h` veri katmanını (`-DNQDATA=OFF` bunları atlar) sağlar. Diğer projeler ona karşı `pkg-config --cflags --libs noqtis` ya da `find_package(noqtis CONFIG)` ve `target_link_libraries(... noqtis::noqtis)` ile derlenir.

Aynı mühürleme ve denetim C'den (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Belgeler

- Site: <https://noqtis.dev/>: başlangıç, kılavuzlar, [C](https://noqtis.dev/guides/c/), [Python](https://noqtis.dev/guides/py/), [JavaScript](https://noqtis.dev/guides/js/), [R](https://noqtis.dev/guides/r/), [Rust](https://noqtis.dev/guides/rust/), [Go](https://noqtis.dev/guides/go/) ve [Java](https://noqtis.dev/guides/java/) için bir öğretici, kapsül biçimi, C, Python, JavaScript, R, Rust, Go ve Java API başvuruları, komut satırı ve [neden şimdi kuantum sonrası köken kanıtı](https://noqtis.dev/explain/why/).
- Kütüphaneyle birlikte kurulan kılavuz sayfaları: `man noqtis`, `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`, `man nqsign`, `man noqtis-capsule` (kaynaklar [man/](https://github.com/rootcoder007/noqtis/tree/main/man/) içinde).
- Kapsül biçimi belirtimi: [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); veri kaydı biçimi: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Hangi anahtar kapsüllemenin seçileceği (yapılı ya da yapısız kafesler, kodlar, melezler) ve daha sonra nasıl değiştirileceği: [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Bakımcılar ve kullanıcılar için kuantum sonrası imzalı apt ve rpm depoları ve apt, rpm ve dnf'in her sürümünün bunlarla ne yaptığı: [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Disk ve kasa şifreleme, tehdit modeli (evil maid, bootkit'ler, geri alma) ve yalnızca TPM'li bir BitLocker'dan farkı: [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Çalıştırılabilir örnekler: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), CI'da derlenir ve çalıştırılır.

## Katkı, güvenlik, atıf

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): derleme, testler, commit biçemi ve kod kuralları. Herkes [Davranış Kuralları](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md)'na uyar.
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): bir güvenlik açığını gizli olarak bildirin.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): NOQTIS'e nasıl atıf yapılır.

## Teşekkürler

NOQTIS yayımlanmış standartları uygular ve başkalarının çalışmalarına karşı denetlenir.

- Algoritmalar, CRYSTALS-Kyber, CRYSTALS-Dilithium ve SPHINCS+ ekiplerinin tasarımlarını standartlaştıran NIST'in FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) ve FIPS 205 (SLH-DSA) standartlarındakilerdir; HQC, NIST sürecine sunanlarındır; FrodoKEM, referans uygulamasının bilinen yanıtlarıyla noqtis'in eşleştiği FrodoKEM ekibinindir; X-Wing, Connolly, Schwabe ve Westerbaan'ındır; SHA-2 ve SHA-3 (FIPS 180-4, FIPS 202); ve Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe ve Yang).
- Test vektörleri NIST'in, Automated Cryptographic Validation Protocol'den alınanlar, ve Project Wycheproof'unkilerdir.
- Denetimler CBMC (sınırlı ispatlar), Lean 4 ve Mathlib (aritmetiğin ispatları), dudect ve Valgrind (zamanlama), libFuzzer ve ClusterFuzzLite (fuzzing) ve OpenSSL 3.5 (aynı girdiler üzerinde uyum) ile çalışır.
- Zaman damgaları ve kanıt kayıtları RFC 3161 ve RFC 4998'i izler.

Zamanını ayıran insanlara da teşekkürler: CRAN'daki Uwe Ligges ve meslektaşlarına; R-universe için Jeroen Ooms'a; incelemeleri ve araçları buradaki denetimlere biçim veren, rOpenSci incelemesindeki Mark Padgham ve Mauro Lepore'ye; COPR konusundaki yardımları için Fedora topluluğuna ve özellikle sistem yöneticilerine; istekleri yanıtlayan ve inceleyen CRAN Task Views ile dağıtımların paket koleksiyonlarının bakımcılarına; ve bu çalışmayı inceleyen herkese.

<a id="licence"></a>
## Lisans

Aşağıdakilerden biri altında lisanslanmıştır:

- LLVM exception ile birlikte Apache License, Version 2.0 ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), ya da
- MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) veya <https://opensource.org/licenses/MIT>),

seçim sizindir (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

MIT seçeneği noqtis'i, Apache License'ın tek başına yetmediği yerlerde kullanılabilir kılar: Linux çekirdeği, aralarında MIT'nin de bulunduğu GPL sürüm 2 ile uyumlu lisanslar altındaki kodu kabul eder, yalnızca Apache-2.0 altındakini kabul etmez. Kapalı ürünler, diğer çekirdekler ve sürücüler iki lisanstan birini kullanabilir. Çekirdek derlemesi (`-DNQKERN=ON`) her yığın çerçevesini 1 KiB sınırı içinde tutar ve çalışma belleğini çağıranın bellek ayırıcısından alır; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) bunun üzerine kurulu bir Linux modülü, Windows sürücüleri için bir kütüphane ve bir macOS kext'i içerir. Linux modülü imzalarını (ML-DSA, SLH-DSA, Ed25519) ve X25519/X448'i çekirdeğin kripto API'sine kaydeder.

Açıkça aksini belirtmediğiniz sürece, Apache-2.0 lisansında tanımlandığı şekilde esere dahil edilmek üzere kasıtlı olarak sunduğunuz her katkı, yukarıdaki gibi ek hüküm ya da koşul olmaksızın çift lisanslı olur.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
