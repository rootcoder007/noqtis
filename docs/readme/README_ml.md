# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="NOQTIS-ന്റെ ഷഡ്ഭുജ ലോഗോ" />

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
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · **മലയാളം** · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>ഈ വിവർത്തനം ഇംഗ്ലീഷ് README-യെക്കാൾ പിന്നിലായിരിക്കാം; ഇംഗ്ലീഷ് പതിപ്പാണ് ആധികാരികം.</sub>

</div>

</div>

**ഒരു ഫലത്തിന് പിന്നിലുള്ള അതേ ഫയലുകളെ NOQTIS (nɑːktɪs) ഒരു പോസ്റ്റ്-ക്വാണ്ടം
ഒപ്പുകൊണ്ട് മുദ്രവെക്കുന്നു, അതിനാൽ ആർക്കും പിന്നീട്, ഓഫ്‌ലൈനായി, ഒന്നും
മാറിയിട്ടില്ലെന്ന് പരിശോധിക്കാം — അല്ലെങ്കിൽ കൃത്യമായി എന്താണ് മാറിയതെന്ന്
കാണാം.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![ഒന്നര മിനിറ്റിൽ NOQTIS: ഒരു കീ ഉണ്ടാക്കുക, ഒരു പട്ടികയുടെ സ്കീമ ഉറപ്പിക്കുക, ഒരു ഫോൾഡർ മുദ്രവെക്കുക, അത് പരിശോധിക്കുക, ഒരു ഫയൽ മാറ്റുക, പരിശോധന പരാജയപ്പെടുന്നു, പിന്നെ സ്കീമയ്ക്ക് ഇനി യോജിക്കാത്ത ഒരു പട്ടിക; തുടർന്ന് രണ്ടുപേർക്കായി മുദ്രവെച്ച് ഒപ്പിട്ട റിപ്പോർട്ട്, കീ സ്റ്റോറിൽ സൂക്ഷിച്ച ഒരു കീ, ഒപ്പിട്ട മെയിൽ, ഒരു OpenPGP ഒപ്പ്](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

മുദ്രവെച്ച ഒരു ഫോൾഡറിൽ (ക്യാപ്സ്യൂൾ, capsule) ഓരോ ഫയലിന്റെയും ഒരു
മാനിഫെസ്റ്റും അതിന്മേലുള്ള ഒരു ഒപ്പും ഉണ്ട്, അതിനാൽ മാറ്റം വരുത്തിയതോ
ചേർത്തതോ നീക്കം ചെയ്തതോ ആയ ഏത് ഫയലും ഒരു പരിശോധന കണ്ടെത്തുകയും ഏത് കീയാണ്
അത് മുദ്രവെച്ചതെന്ന് കാണിക്കുകയും ചെയ്യുന്നു. ഡിപൻഡൻസികളൊന്നുമില്ലാത്ത ഒരൊറ്റ
C11 ലൈബ്രറിയും ഒരു കമാൻഡ്-ലൈൻ ടൂളുമാണ് NOQTIS. ഇത് ML-DSA (FIPS 204),
SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2, SHA-3 എന്നിവ NIST ടെസ്റ്റ്
വെക്ടറുകളുമായി ബൈറ്റിന് ബൈറ്റ് ഒത്തുവരുന്ന രീതിയിലും, HQC (പരീക്ഷണാത്മകം,
അതിന്റെ റഫറൻസ് known-answer ഫയലുകളുമായി ഒത്തുവരുന്നത്) നടപ്പാക്കുന്നു. ലളിതവും
ഘടനയില്ലാത്തതുമായ ലാറ്റിസുകളിലെ കീ എൻക്യാപ്സുലേഷനായി ഇതിൽ FrodoKEM (ISO/IEC
18033-2 Amd 2, പന്ത്രണ്ട് പാരാമീറ്റർ സെറ്റുകളും, എല്ലാ റഫറൻസ് known answer-ഉം)
ഉണ്ട്, കൂടാതെ ഹൈബ്രിഡുകളായ X-Wing (X25519-നൊപ്പം ML-KEM-768), FrodoKEM-നൊപ്പം
X25519 അല്ലെങ്കിൽ X448 എന്നിവയും.
ഏതാണ് തിരഞ്ഞെടുക്കേണ്ടതെന്ന് [KEM ഗൈഡ്](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) പറയുന്നു.
Python, JavaScript, R, Rust, Go, Java എന്നിവയ്ക്ക് ഇതിന് ബൈൻഡിംഗുകൾ ഉണ്ട്.

## എന്ത് അവകാശപ്പെടുന്നു, പരീക്ഷിക്കുന്നു, ഓഡിറ്റ് ചെയ്തിരിക്കുന്നു

NOQTIS-ലെ ക്രിപ്റ്റോഗ്രഫി ഈ പ്രോജക്റ്റിനായി എഴുതിയ അതിന്റെ സ്വന്തം C കോഡാണ്.
ഈ ജോലി അത് OpenSSL-നോ liboqs-നോ മറ്റേതെങ്കിലും ലൈബ്രറിക്കോ ഏൽപ്പിക്കുന്നില്ല.

ഓരോ push-ഉം ഓരോ അൽഗോരിതത്തിനെതിരെയും NIST-ന്റെ ACVP വെക്ടറുകളും Project
Wycheproof-ന്റെ വെക്ടറുകളും പ്രവർത്തിപ്പിക്കുന്നു; എണ്ണങ്ങൾ
[സുരക്ഷാ പേജിൽ](https://noqtis.dev/security/#test-vectors) ഉണ്ട്,
`ctest --test-dir build` അതേ ടെസ്റ്റുകൾ നിങ്ങളുടെ മെഷീനിൽ പ്രവർത്തിപ്പിക്കുന്നു
([ബിൽഡ്](#build) കാണുക). വെക്ടറുകളുമായി ഒത്തുവരുന്നത് FIPS വാലിഡേഷൻ അല്ല:
NOQTIS-ന് CAVP അല്ലെങ്കിൽ CMVP സർട്ടിഫിക്കറ്റ് ഇല്ല. അതേ CI ഒരേ ഇൻപുട്ടുകളിൽ
NOQTIS-നെ OpenSSL 3.5-മായി താരതമ്യം ചെയ്യുന്നു, NOQTIS ഒപ്പിട്ട റിപ്പോസിറ്ററികൾക്കെതിരെ
apt-ഉം dnf-ഉം തന്നെ പ്രവർത്തിപ്പിക്കുന്നു (Ubuntu 24.04, Debian 12, 13, sid,
rpm-sequoia-യിലുള്ള Fedora-യുടെ rpm; ഫലങ്ങൾ
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)-ൽ),
`noqtis gpg` വഴി git commit-കളും tag-കളും ഒപ്പിടുകയും പരിശോധിക്കുകയും ചെയ്യുന്നു,
Linux റിലീസ് ആർക്കൈവുകൾ ഒരു പുതിയ runner-ൽ രണ്ടാമതും ബിൽഡ് ചെയ്യുന്നു, രണ്ട്
ബിൽഡുകളും ഒരു ബൈറ്റിലെങ്കിലും വ്യത്യസ്തമാണെങ്കിൽ പരാജയപ്പെടുന്നു.

രണ്ട് തരം തെളിവുകൾ (proofs) കോഡിന്റെ ഭാഗങ്ങൾ ഉൾക്കൊള്ളുന്നു.
വിശ്വസനീയമല്ലാത്ത ബൈറ്റുകളുടെ പാഴ്സറുകൾ (DER, base64, JSON) പ്രസ്താവിച്ച ഒരു
വലുപ്പം വരെയുള്ള എല്ലാ ഇൻപുട്ടിനും പരിധിക്കുള്ളിൽ നിൽക്കുന്നുവെന്നും ഒരിക്കലും
ഓവർഫ്ലോ ആകുന്നില്ലെന്നും [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) കാണിക്കുന്നു. C കോഡ്
ആശ്രയിക്കുന്ന ഗണിതം [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) തെളിയിക്കുന്നു: റിഡക്ഷനുകൾ,
റൗണ്ടിംഗുകൾ, NTT, എൻകോഡിംഗുകൾ. രണ്ടും മുഴുവൻ C പ്രോഗ്രാമിന്റെയും തെളിവല്ല,
ഓരോ README-യും അതിന്റെ തെളിവുകൾ എവിടെ നിൽക്കുന്നുവെന്ന് പറയുന്നു.

പ്രോജക്റ്റിന് പുറത്തുള്ള ആരും ഇതുവരെ കോഡ് ഓഡിറ്റ് ചെയ്തിട്ടില്ല.
ഒരു സ്വതന്ത്ര ഓഡിറ്റിനായി ആദ്യത്തെ, പരിമിതമായ ഒരു വ്യാപ്തി
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) നിശ്ചയിക്കുന്നു: കീ-ഫയലുകളുടെയും
മുദ്രവെച്ച റെക്കോർഡുകളുടെയും പാഴ്സിംഗ്, അൽഗോരിതം ഐഡന്റിറ്റി, തെറ്റായ രൂപത്തിലുള്ള
ഇൻപുട്ട്, പ്രസിദ്ധീകരിച്ച ഒരു രീതിയും ഓരോ കണ്ടെത്തലിനും ഒരു റീപ്രൊഡ്യൂസറും സഹിതം.

ഒരു സുരക്ഷാ പഴുത് സ്വകാര്യമായി റിപ്പോർട്ട് ചെയ്യാൻ [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md)
കാണുക.

## സംരക്ഷണങ്ങൾ

OpenSSL 4.1.1, wolfSSL 5.9.4, liboqs 0.16.0 എന്നിവ ചെയ്യാത്തതും NOQTIS
സ്വതവേ ചെയ്യുന്നതും, ഓരോന്നും അവയുടെ സോഴ്സ് കോഡിൽ പരിശോധിച്ചത്
([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md)-ൽ മുഴുവൻ പട്ടികയും ഓരോ സെല്ലും
എവിടെ നിന്ന് വരുന്നുവെന്നും ഉണ്ട്; പ്രോജക്റ്റിന് പുറത്തുള്ള ആരും അത്
അവലോകനം ചെയ്തിട്ടില്ല):

| സ്വതവേ | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| ML-KEM ഡീക്യാപ്സുലേഷനും ML-DSA ഒപ്പിടലും മാസ്ക് ചെയ്തത് (ഒന്നാം ഓർഡർ) | ഉണ്ട് | ഇല്ല | ഇല്ല | ഇല്ല |
| ഓരോ ഒപ്പും തിരികെ നൽകുന്നതിന് മുമ്പ് പരിശോധിക്കുന്നു (ഫോൾട്ട് പരിശോധന, fault check) | ഉണ്ട് | ഇല്ല | ഐച്ഛികം, ഭാഗികം | ഇല്ല |
| CI-യിൽ കോൺസ്റ്റന്റ്-ടൈം പരിശോധന (valgrind), dudect | ഓരോ push-ലും | valgrind ദിവസേന | കണ്ടെത്തിയില്ല | valgrind ആഴ്ചതോറും |
| ഹൈബ്രിഡ്, മൂന്ന്-ഭാഗ പ്രൊഫൈൽ KEM-കളും ഒപ്പുകളും | ഉണ്ട് | TLS-നുള്ള ഹൈബ്രിഡ് KEM-കൾ | TLS-നുള്ള ഹൈബ്രിഡ് KEM-കൾ | ഇല്ല |

സംരക്ഷണങ്ങൾക്ക് സമയം ചെലവാകുന്നു: ഒരു x86-64 മെഷീനിൽ, 0.3.0-ലെ വേഗതയേറിയ
മാസ്കിംഗിനും വെക്ടർ കോഡിനും മുമ്പ്, മാസ്ക് ചെയ്ത ML-KEM-768 ഡീക്യാപ്സുലേഷൻ
മാസ്ക് ചെയ്യാത്തതിനെക്കാൾ ഏകദേശം 18 മടങ്ങ് സാവധാനത്തിലും, മാസ്ക് ചെയ്തതും
പരിശോധിച്ചതുമായ ML-DSA-44 ഒപ്പിടൽ ഇവ രണ്ടുമില്ലാത്തതിനെക്കാൾ ഏകദേശം 10 മടങ്ങ്
സാവധാനത്തിലും പ്രവർത്തിച്ചിരുന്നു.
എന്തുകൊണ്ട്, അതിനുശേഷം എന്ത് മാറി, മറ്റ് ലൈബ്രറികളോടൊപ്പം പട്ടിക എങ്ങനെ
ലഭിക്കും എന്നിവ [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) പറയുന്നു, `noqtis speed` നിങ്ങളുടെ
മെഷീനിൽ noqtis-നെ അളക്കുന്നു. liboqs നൽകുന്ന ML-KEM, ML-DSA കോഡിന് മെഷീൻ
പരിശോധിച്ച തെളിവുകൾ ഉണ്ട് (അതിന്റെ മുഴുവൻ C-യിലും CBMC, അതിന്റെ അസംബ്ലിക്ക് HOL
Light), അവ NOQTIS-ന് ഇല്ല.

## API, ABI സ്ഥിരത

C ഇന്റർഫേസ് നിലനിൽക്കാൻ ഉദ്ദേശിച്ചിട്ടുള്ള ആദ്യത്തെ റിലീസാണ് 0.3.0. അത് മുതൽ,
`include/noqtis.h`, `include/nqd.h` എന്നിവയിലെ ഫംഗ്ഷനുകളും ടൈപ്പുകളും
കോൺസ്റ്റന്റുകളും അവയുടെ അർത്ഥം നിലനിർത്തുന്നു, ഷെയേർഡ് ലൈബ്രറി soname
`libnoqtis.so.0`-ഉം സിംബൽ പതിപ്പ് `NOQTIS_0`-ഉം നിലനിർത്തുന്നു. 0.3.0-ന് എതിരെ
ബിൽഡ് ചെയ്ത ഒരു പ്രോഗ്രാം പിന്നീടുള്ള എല്ലാ 0.x റിലീസുകളിലും പ്രവർത്തിക്കുന്നു:
പിന്നീടുള്ള റിലീസുകൾ ഇന്റർഫേസിലേക്ക് ചേർക്കുന്നു, നിലവിലുള്ളത് നീക്കം ചെയ്യുകയോ
മാറ്റുകയോ ചെയ്യുന്നില്ല. CI ഓരോ ബിൽഡിന്റെയും ABI അവസാന റിലീസുമായി താരതമ്യം
ചെയ്യുന്നു (libabigail-ന്റെ abidiff, `packaging/abi.sh`), പൊരുത്തപ്പെടാത്ത
മാറ്റമുണ്ടെങ്കിൽ പരാജയപ്പെടുന്നു. 0.3.0 എഴുതുന്ന ഫയലുകൾ (ക്യാപ്സ്യൂളുകൾ, കീ
ഫയലുകൾ, ഒപ്പുകൾ) പിന്നീടുള്ള റിലീസുകൾക്ക് വായിക്കാവുന്നതായി തുടരുന്നു.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## സുരക്ഷാ ഉറപ്പുകൾ

- മുദ്ര പട്ടികപ്പെടുത്തുന്ന ഓരോ ഫയലും ഫോൾഡറിൽ ബൈറ്റിന് ബൈറ്റ് ഉണ്ട്: അതേ
  വലുപ്പം, അതേ SHA-256, അതേ SHA3-256 (രണ്ട് ഡൈജസ്റ്റുകളും മാറ്റാതെ ഒരു ഫയൽ
  മാറ്റാൻ SHA-256-ലും SHA3-256-ലും ഒരു കൊളിഷൻ വേണ്ടിവരും).
- ഒരു ഫയലും ചേർക്കുകയോ നീക്കം ചെയ്യുകയോ പേര് മാറ്റുകയോ ചെയ്തിട്ടില്ല, ഒരു
  ലിങ്കോ പ്രത്യേക ഫയലോ ഒളിച്ചുകടത്തിയിട്ടില്ല.
- പട്ടിക തന്നെ രഹസ്യ കീയുടെ ഉടമ ഒപ്പിട്ടത് കൃത്യമായി ആണ്, ക്വാണ്ടം
  കമ്പ്യൂട്ടറുകളുടെ ആക്രമണങ്ങളെ ചെറുക്കാൻ രൂപകൽപ്പന ചെയ്ത ഒരു ഒപ്പോടെ (ML-DSA
  അല്ലെങ്കിൽ SLH-DSA); ആ കമ്പ്യൂട്ടറുകൾ RSA, എലിപ്റ്റിക്-കർവ് ഒപ്പുകളെ തകർക്കും.
- `-p key.pub` ഉപയോഗിച്ചാൽ, ആ കീയാണ് ഇത് മുദ്രവെച്ചത്; `-p` ഇല്ലെങ്കിൽ,
  *ആരോ* മുദ്രവെച്ചു എന്ന് മാത്രം (`-p` ഇല്ലാതെ പരിശോധന കടക്കുന്ന ഒരു
  ക്യാപ്സ്യൂൾ ആർക്കും ഉണ്ടാക്കാം), റിപ്പോർട്ട് അത് പറയുന്നു.
- NOQTIS-ന് പരിശോധിക്കാൻ കഴിയാത്ത എന്തും പരാജയപ്പെട്ട പരിശോധനയാണ്, ഒരിക്കലും
  നിശ്ശബ്ദമായ വിജയമല്ല.

ഒരു ഫലം ശരിയാണെന്നോ, അത് എപ്പോൾ മുദ്രവെച്ചുവെന്നോ (ടൈംസ്റ്റാമ്പ് ഇല്ലെങ്കിൽ),
ഒരു കീയുടെ ഉടമ ആരാണെന്നോ ഇത് **തെളിയിക്കുന്നില്ല**: കാണുക
[ഒരു പരിശോധന എന്ത് തെളിയിക്കുന്നു](https://noqtis.dev/guides/others/),
[ഭീഷണി മാതൃക](https://noqtis.dev/security/).

## രൂപകൽപ്പനാ തത്വങ്ങൾ

- **സർട്ടിഫിക്കറ്റുകളെക്കാൾ നീണ്ടുനിൽക്കുന്ന തെളിവ്**: `noqtis ers` മുദ്രയ്ക്ക്
  അരികിൽ ഒരു RFC 4998 എവിഡൻസ് റെക്കോർഡ് സൂക്ഷിക്കുന്നു, ഒരു ടൈം-സ്റ്റാമ്പിംഗ്
  അതോറിറ്റിയുടെ സർട്ടിഫിക്കറ്റ് കാലഹരണപ്പെടുന്നതിനോ ഒരു ഹാഷ് ദുർബലമാകുന്നതിനോ
  മുമ്പ് പുതുക്കുന്നു, അതിനാൽ ഒരു ഫോൾഡർ എപ്പോൾ മുദ്രവെച്ചുവെന്നത് പതിറ്റാണ്ടുകളോളം
  തെളിയിക്കാവുന്നതായി തുടരുന്നു.
- **ഒന്നാം-ഓർഡർ മാസ്കിംഗ്**: ML-DSA ഒപ്പിടൽ, ML-KEM, HQC ഡീക്യാപ്സുലേഷൻ
  (FrodoKEM-ന്റേത് കോൺസ്റ്റന്റ് ടൈം ആണ്, മാസ്ക് ചെയ്തതല്ല), SLH-DSA-യുടെ രഹസ്യ-കീ
  ഹാഷ്, Ed25519 ഒപ്പിടൽ എന്നിവ കീയുടെ ക്രമരഹിതമായ രണ്ട് പങ്കുകളിൽ (shares)
  പ്രവർത്തിക്കുന്നു, CI-യിൽ സിമുലേറ്റ് ചെയ്ത ഒന്നാം-ഓർഡർ പവർ അനാലിസിസ് (TVLA)
  വഴി പരിശോധിക്കുന്നു; ഹാർഡ്‌വെയറിൽ അളവുകളൊന്നും എടുത്തിട്ടില്ല.
- **പുറത്തുവിടുന്നതിന് മുമ്പ് ഒപ്പുകൾ പരിശോധിക്കുന്നു**: പതിപ്പ് 2-ലെ ഒരു കീ
  ഫയൽ ഉപയോഗിച്ച് (`noqtis keygen`, `noqtis passwd` എന്നിവ 0.3.0 മുതൽ അത്
  എഴുതുന്നു), ഒരു സൈനിംഗ് കീയുടെ സംഭരിച്ച ഏതെങ്കിലും ബൈറ്റിലെ ഒരൊറ്റ ഫോൾട്ട്,
  അല്ലെങ്കിൽ ഒപ്പിടുമ്പോൾ ഒഴിവാക്കപ്പെട്ട ഒരൊറ്റ പരിശോധന, NQEFLT-ൽ അവസാനിക്കുന്നു,
  ഒരു ഒപ്പും പുറത്തുവിടുന്നില്ല. ഈ പരിശോധനയ്ക്ക് പുറത്തുള്ളവ: ഏകോപിപ്പിച്ച രണ്ട്
  ഫോൾട്ടുകൾ, ടോക്കണിലെ കീകൾ, KEM കീകൾ, പതിപ്പ് 1 കീകൾ എന്നിവ; പതിപ്പ് 1
  കീകളുടെ ക്രമരഹിതത മാത്രമുള്ള ഫീൽഡുകൾക്ക് ഇപ്പോഴും സാധുവായ ഒപ്പ് നൽകാൻ കഴിയും.
- **ഒരു സെൽഫ്-ടെസ്റ്റ്**: `noqtis selftest` (ഓരോ ബൈൻഡിംഗിലും `nqselftest()`)
  ഓരോ അൽഗോരിതം കുടുംബത്തിനും known answers പ്രവർത്തിപ്പിക്കുന്നു (SLH-DSA അതിന്റെ
  കീ ജനറേഷൻ വഴി മാത്രം; `nqselftest(3)` ടെസ്റ്റുകൾ പട്ടികപ്പെടുത്തുന്നു) ഏകദേശം
  ഒരു സെക്കൻഡിന്റെ പത്തിലൊന്നിൽ.
- **മറ്റൊന്നുമില്ലാതെ HTTPS**: `noqtis get`, `nqhreq` എന്നിവ (JavaScript ഒഴികെ
  എല്ലാ ബൈൻഡിംഗിലും) TLS 1.3 വഴി, അല്ലെങ്കിൽ അതില്ലാത്ത സെർവറിന് TLS 1.2 വഴി,
  ലൈബ്രറിയുടെ സ്വന്തം TLS ക്ലയന്റും സിസ്റ്റത്തിന്റെ ട്രസ്റ്റ് ആങ്കറുകളും (macOS-ൽ
  Keychain-ന്റെ ട്രസ്റ്റ് ക്രമീകരണങ്ങൾ) ഉപയോഗിച്ച് ലഭ്യമാക്കുന്നു: OpenSSL ഇല്ല,
  libcurl ഇല്ല, മുഴുവൻ അഭ്യർത്ഥനയ്ക്കും ഒരൊറ്റ സമയപരിധി, ആവശ്യപ്പെടുമ്പോൾ ഒരു
  http:// പ്രോക്സി ([അത് എന്ത് പരിശോധിക്കുന്നു](https://noqtis.dev/security/)).
- **മറ്റ് പ്രോട്ടോക്കോളുകൾക്കുള്ള സൈഫറുകളും ഹാഷുകളും**: ഒരു nonce
  ആവർത്തിക്കുമ്പോഴും സുരക്ഷിതമായി തുടരുന്ന AES-SIV (RFC 5297), AES-GCM-SIV
  (RFC 8452), ChaCha20 സ്ട്രീം സൈഫർ (RFC 8439, ഓതന്റിക്കേഷൻ ഇല്ലാത്തത്),
  KangarooTwelve (RFC 9861), ഓരോന്നും എല്ലാ ബൈൻഡിംഗിലും, അതിന്റെ RFC-ക്കെതിരെ
  പരിശോധിച്ചതും.
- **റൺ ടൈമിൽ തിരഞ്ഞെടുക്കുന്ന വെക്ടർ കോഡ്**: x86-64-ൽ, AVX2 പാതകളും (ML-KEM,
  ML-DSA ട്രാൻസ്ഫോമുകൾ, Keccak, SHA-256, FrodoKEM, മാസ്കിംഗ്) SHA
  എക്സ്റ്റൻഷനുകളും എല്ലാ ബിൽഡിലും ഉണ്ട്, പ്രോസസറിൽ അവ ഉള്ളപ്പോൾ ഉപയോഗിക്കുന്നു;
  arm64-ൽ, SHA-256 നിർദ്ദേശങ്ങൾ. പോർട്ടബിൾ C-യുടെ അതേ ബൈറ്റുകൾ അവ നൽകുന്നു,
  ടെസ്റ്റുകൾ രണ്ട് ദിശയിലും അത് പരിശോധിക്കുന്നു; `NOQTIS_NOSIMD=1` അവ ഓഫ്
  ചെയ്യുന്നു.
- **എംബെഡഡ്**: `-DNQFREE=ON` ഫേംവെയറിനും കേർണലുകൾക്കുമായി അൽഗോരിതങ്ങൾ മാത്രം
  ബിൽഡ് ചെയ്യുന്നു: ഓപ്പറേറ്റിംഗ് സിസ്റ്റം ഇല്ല, ക്രമരഹിതത കോളറിൽ നിന്ന്,
  Argon2id-ക്ക് ഒഴികെ അലോക്കേറ്റർ ഇല്ല; Argon2id കോളറിൽ നിന്ന് ഒന്ന് എടുക്കുന്നു
  (`nqsetal`).

## മെയിൽ, കീ മാനേജ്മെന്റ്, ഹാർഡ്‌വെയർ ടോക്കണുകൾ

മെയിൽ, കീ ടൂളുകൾ ഇതിനകം വായിക്കുന്ന ഫോർമാറ്റുകളിൽ, അതേ കീകൾ ആളുകൾക്കായും
ഒപ്പിടുകയും എൻക്രിപ്റ്റ് ചെയ്യുകയും ചെയ്യുന്നു:

- **നിരവധി സ്വീകർത്താക്കൾ, ഒപ്പിട്ടതും**: `noqtis box -p ann.pub -p bob.pub -s me`
  ഒരു ഫയൽ ഒരേസമയം നിരവധി ആളുകൾക്കായി മുദ്രവെക്കുന്നു, അയച്ചയാൾ ഒപ്പിട്ടത്;
  അവരിൽ ആർക്കും അത് തുറക്കാം.
- **ഒരു കീ സ്റ്റോർ**: `noqtis keys` മറ്റുള്ളവരുടെ പബ്ലിക് കീകൾ അവരുടെ പേരുകളിൽ
  സൂക്ഷിക്കുന്നു, അവ സാക്ഷ്യപ്പെടുത്തുന്നു, ഇ-മെയിൽ വിലാസം ഉപയോഗിച്ച് ഒരു കീ
  കണ്ടെത്തുന്നു.
- **S/MIME, CMS**: `noqtis cert` noqtis കീകൾക്കായി X.509 സർട്ടിഫിക്കറ്റുകൾ
  എഴുതുന്നു, `noqtis smime` ML-DSA, SLH-DSA, ML-KEM എന്നിവ ഉപയോഗിച്ച് മെയിൽ
  ഒപ്പിടുകയും എൻക്രിപ്റ്റ് ചെയ്യുകയും ചെയ്യുന്നു.
- **OpenPGP**: `noqtis pgp` RFC 9980-ലെ പോസ്റ്റ്-ക്വാണ്ടം അൽഗോരിതങ്ങൾ ഉപയോഗിച്ച്
  പതിപ്പ് 6 കീകൾ (RFC 9580) ഉണ്ടാക്കുന്നു,
  അവ ഉപയോഗിച്ച് ഒപ്പിടുകയും പരിശോധിക്കുകയും എൻക്രിപ്റ്റും ഡീക്രിപ്റ്റും ചെയ്യുന്നു.
- **ഒപ്പിട്ട റിപ്പോസിറ്ററികൾ, commit-കൾ, റിലീസുകൾ**: git, apt, rpm എന്നിവ gpg-ക്ക്
  നൽകുന്ന കമാൻഡ് ലൈനുകൾ ആ കീകൾ ഉപയോഗിച്ച് `noqtis gpg`, `noqtis gpgv` എന്നിവ
  സ്വീകരിക്കുന്നു; `noqtis apt sign`, `noqtis rpm sign` എന്നിവ വ്യത്യസ്ത
  കുടുംബങ്ങളിലെ രണ്ട് കീകൾ (ML-DSA-87+Ed448, SLH-DSA) ഉപയോഗിച്ച് ഒരു റിപ്പോസിറ്ററി
  ഒപ്പിടുന്നു, `noqtis apt hook install` apt-നെക്കൊണ്ട് അവ പരിശോധിപ്പിക്കുന്നു
  ([ഗൈഡ്](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **ടോക്കണിലെ കീകൾ**: ഒരു PKCS #11 ടോക്കണിൽ (ഒരു സ്മാർട്ട് കാർഡ് അല്ലെങ്കിൽ ഒരു
  ഹാർഡ്‌വെയർ സെക്യൂരിറ്റി മൊഡ്യൂൾ, HSM) തുടരുന്ന കീകൾ ഉപയോഗിച്ച് `noqtis token`
  ഒപ്പിടുകയും ഡീക്യാപ്സുലേറ്റ് ചെയ്യുകയും ചെയ്യുന്നു, `noqtis seal --token` അവയിൽ
  ഒന്ന് ഉപയോഗിച്ച് ഒരു ഫോൾഡർ മുദ്രവെക്കുന്നു.
- **റീസെറ്റ് ചെയ്യാവുന്ന ഹാർഡ്‌വെയർ കൗണ്ടർ ഇല്ലാത്ത ഡിസ്കുകളും വോൾട്ടുകളും**:
  `noqtis vault` ഫോൾഡറുകൾ ഒരൊറ്റ എൻക്രിപ്റ്റ് ചെയ്ത ഫയലിൽ സൂക്ഷിക്കുന്നു, എല്ലാ
  സിസ്റ്റവും ഡ്രൈവർ ഇല്ലാതെ അത് തുറക്കുന്നു, `noqtis luks` ഒരു cryptsetup ടോക്കൺ
  പ്ലഗിൻ വഴി LUKS2 വോള്യങ്ങൾ അൺലോക്ക് ചെയ്യുന്നു. രണ്ടും 1 GiB-ൽ Argon2id വഴി
  ഒരു പാസ്‌ഫ്രേസ് ഉപയോഗിച്ചും എൻറോൾ ചെയ്ത എല്ലാ ഘടകവും (FIDO2 hmac-secret, ഒരു
  PKCS #11 കീ, ഒരു കീ ഫയൽ) ഉപയോഗിച്ചും തുറക്കുന്നു, ഒരിക്കലും ഒരു ലോക്കൗട്ട്
  കൗണ്ടർ മാത്രം വഴിയല്ല, ഒരു പോസ്റ്റ്-ക്വാണ്ടം റിക്കവറി കീയോടെ
  (`noqtis recovery`); പുതിയ പാസ്‌ഫ്രേസുകളുടെ ശക്തി കണക്കാക്കുകയും ദുർബലമായവ
  നിരസിക്കുകയും ചെയ്യുന്നു ([ഗൈഡ്](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **പാസ്‌ഫ്രേസ് സംരക്ഷിത കീകൾ**: സ്വതവേ Argon2id, അല്ലെങ്കിൽ ചട്ടങ്ങൾ
  ആവശ്യപ്പെടുന്നിടത്ത് PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`);
  `noqtis passwd` പാസ്‌ഫ്രേസ് മാറ്റുന്നു.
- **ടെക്സ്റ്റ് ആർമർ (armor)**: `sign -a`, `box -a` എന്നിവ ഒരു ഒപ്പോ മുദ്രവെച്ച
  ഫയലോ ഒരു സന്ദേശത്തിൽ ഒട്ടിക്കാനായി ടെക്സ്റ്റായി (RFC 7468) എഴുതുന്നു.

## ഡാറ്റയുടെ ഉറവിടം

ഒരു ക്യാപ്സ്യൂളിന് അതിന്റെ ഡാറ്റ എവിടെ നിന്ന് വന്നുവെന്നും അതിന്റെ ഘടന
എന്താണെന്നും പറയാനും കഴിയും, മുദ്ര മറ്റേതൊരു ഫയലിനെയും പോലെ ഉൾക്കൊള്ളുന്ന ഒരു
ഡാറ്റ റെക്കോർഡിൽ (`noqtis.data.json`):

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

ഡാറ്റ ലെയർ (`nqd.h`, `-lnqd`) പബ്ലിക് API-യിലുള്ള ഒരു പ്രത്യേക ലൈബ്രറിയാണ്,
കോറിന് പുറത്ത്; `noqtis-data(1)`,
`noqtis-data(5)` എന്നിവ കാണുക.

ഫലങ്ങൾ ഉണ്ടാക്കിയ മെഷീനെയും (OS റിലീസ്, പാക്കേജുകൾ, കേർണൽ ക്രമീകരണങ്ങൾ,
തിരഞ്ഞെടുത്ത ഫയലുകളുടെ ഹാഷുകൾ) `noqtis seal --env` `noqtis.env.json` ആയി
രേഖപ്പെടുത്തുന്നു, പരിശോധിക്കുന്ന മെഷീൻ എങ്ങനെ വ്യത്യസ്തമാണെന്ന്
`noqtis check --env-diff` പട്ടികപ്പെടുത്തുന്നു; `noqtis-env(1)`,
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md) എന്നിവ കാണുക.

## GitHub Action

ഈ റിപ്പോസിറ്ററി ഒരു GitHub Action (`action.yml`) കൂടിയാണ്: ഇത് `noqtis` അതിന്റെ
സ്വന്തം സോഴ്സിൽ നിന്ന് ബിൽഡ് ചെയ്യുന്നു (കാഷ് ചെയ്ത്), `PATH`-ൽ ഇടുന്നു, ഒരു
ക്യാപ്സ്യൂൾ ഫോൾഡർ മുദ്രവെക്കുകയോ പരിശോധിക്കുകയോ അതിനെക്കുറിച്ച് റിപ്പോർട്ട്
ചെയ്യുകയോ ചെയ്യുന്നു, അല്ലെങ്കിൽ അതിന്റെ ഡാറ്റയിൽ വ്യതിയാനവും (drift) അതിന്റെ
ഉറവിടങ്ങളിൽ മാറ്റങ്ങളും പരിശോധിക്കുന്നു, Linux, macOS, Windows runner-കളിൽ.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

എല്ലാ ഇൻപുട്ടും ഔട്ട്പുട്ടും (`ok`, `status`, `verified`, `changed`, `failed`,
`report`, `json`, ...) [CI ഗൈഡിൽ](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md) ഉണ്ട്.

## ഇൻസ്റ്റാൾ

ഒരു പാക്കേജിൽ നിന്ന്:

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

Java (JDK 22 അല്ലെങ്കിൽ പുതിയത്) Maven Central-ൽ നിന്ന്
`io.github.rootcoder007:noqtis` എടുക്കുന്നു; ലൈബ്രറി jar-നുള്ളിലാണ്. ഓരോ
റിലീസിനും Linux, macOS, Windows എന്നിവയ്ക്കുള്ള ആർക്കൈവുകളും ഉണ്ട്, അവയ്ക്കരികിൽ
പ്രത്യേക ഫയലുകളായി `install.sh`, `install.ps1` എന്നിവയും: സ്ക്രിപ്റ്റുകൾ ശരിയായ
ആർക്കൈവ് ഡൗൺലോഡ് ചെയ്ത്, പരിശോധിച്ച്, ഇൻസ്റ്റാൾ ചെയ്യുന്നു. നിങ്ങളുടെ കൈയിലുള്ള
ഒരു ആർക്കൈവിൽ നിന്ന് ഇൻസ്റ്റാൾ ചെയ്യാൻ, അതിന്റെ `bin/`, `include/`, `lib/`,
`share/` എന്നിവ `/usr/local` പോലുള്ള ഒരു പ്രിഫിക്സിലേക്ക് പകർത്തുക. Fedora
COPR-ലും openSUSE Build Service-ലും RPM-കളും deb-കളും ഉണ്ട്.

പിന്നീട് കമാൻഡ് അപ്ഡേറ്റ് ചെയ്യാൻ, `noqtis update` പ്രവർത്തിപ്പിക്കുക: ഇത് ഒരു
Homebrew പകർപ്പ് brew ഉപയോഗിച്ച് അപ്ഗ്രേഡ് ചെയ്യുന്നു, മറ്റേതെങ്കിലും പാക്കേജ്
ചെയ്ത പകർപ്പിന്റെ ഉടമയായ പാക്കേജ് മാനേജറുടെ പേര് പറയുന്നു, ഇൻസ്റ്റാൾ
സ്ക്രിപ്റ്റുകൾ ഉണ്ടാക്കിയ പകർപ്പിനെ ഏറ്റവും പുതിയ റിലീസ് ഉപയോഗിച്ച്
മാറ്റിസ്ഥാപിക്കുന്നു, അതിന്റെ ഒപ്പിട്ട `SHA256SUMS`-നെതിരെ പരിശോധിച്ച്. GitHub-ൽ
എത്താൻ കഴിയാത്തപ്പോൾ, റിലീസ് ഫയലുകൾ `https://noqtis.dev/rel`-ലും ലഭ്യമാണ്
(ഏറ്റവും പുതിയ റിലീസിന്റെ ദൈനംദിന പകർപ്പ്); `NOQTIS_BASE=https://noqtis.dev/rel`
ഇൻസ്റ്റാൾ സ്ക്രിപ്റ്റുകളെ അങ്ങോട്ട് തിരിക്കുന്നു.

ഈ റിപ്പോസിറ്ററിയിൽ നിന്ന്:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void, Wolfi എന്നിവയ്ക്കുള്ള
റെസിപ്പികൾ `packaging/`-ലും, മറ്റ് ശേഖരങ്ങൾക്കുള്ളവ (Nixpkgs, conda-forge,
Conan, vcpkg, winget തുടങ്ങിയവ) `packaging/community/`-ലും ഉണ്ട്. AUR-ൽ പാക്കേജ്
ഉണ്ട്. [ഇൻസ്റ്റാൾ പേജ്](https://noqtis.dev/start/install/) എല്ലാ ചാനലുകളും
അവയുടെ നിലയോടൊപ്പം പട്ടികപ്പെടുത്തുന്നു.

<a id="build"></a>
## ബിൽഡ്

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` ടെസ്റ്റുകൾ ഒഴിവാക്കുന്നു; `-DNQFREE=ON` ഫ്രീസ്റ്റാൻഡിംഗ്
(freestanding), അൽഗോരിതങ്ങൾ മാത്രമുള്ള ലൈബ്രറി ബിൽഡ് ചെയ്യുന്നു (ഇതിന് പരമാവധി
`memcpy`, `memmove`, `memset`, `strcmp` എന്നിവ മതി, എല്ലാ ഒപ്റ്റിമൈസേഷൻ
തലത്തിലും, CI ഇത് x86-64-ലും arm64-ലും GCC, clang എന്നിവ ഉപയോഗിച്ച്
പരിശോധിക്കുന്നു; ഒരു macOS kext-നായി Apple-ന്റെ clang `bzero` ചേർക്കുന്നു;
`nqsetrng` ഉപയോഗിച്ച് ഇതിന് ഒരു ക്രമരഹിത ഉറവിടവും, Argon2id-ക്കായി `nqsetal`
ഉപയോഗിച്ച് ഒരു അലോക്കേറ്ററും നൽകുക). ഇൻസ്റ്റാൾ `noqtis` ടൂൾ, `libnoqtis`,
`noqtis.h`, `noqtis.pc`, ഒരു CMake പാക്കേജ്, മാനുവൽ പേജുകൾ (`-DNQMAN=OFF` അവ
ഒഴിവാക്കുന്നു), ഡാറ്റ ലെയറായ `libnqd`, `nqd.h` (`-DNQDATA=OFF` അവ
ഒഴിവാക്കുന്നു) എന്നിവ നൽകുന്നു. മറ്റ് പ്രോജക്റ്റുകൾ
`pkg-config --cflags --libs noqtis` അല്ലെങ്കിൽ
`find_package(noqtis CONFIG)`, `target_link_libraries(... noqtis::noqtis)`
എന്നിവ ഉപയോഗിച്ച് ഇതിനെതിരെ ബിൽഡ് ചെയ്യുന്നു.

C-യിൽ നിന്ന് അതേ മുദ്രവെക്കലും പരിശോധനയും (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## ഡോക്യുമെന്റേഷൻ

- സൈറ്റ്: <https://noqtis.dev/>: തുടങ്ങാൻ, ഗൈഡുകൾ,
  [C](https://noqtis.dev/guides/c/),
  [Python](https://noqtis.dev/guides/py/),
  [JavaScript](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rust](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/),
  [Java](https://noqtis.dev/guides/java/) എന്നിവയ്ക്കുള്ള ഒരു ട്യൂട്ടോറിയൽ,
  ക്യാപ്സ്യൂൾ ഫോർമാറ്റ്, C, Python, JavaScript, R, Rust, Go, Java എന്നിവയുടെ API
  റഫറൻസുകൾ, കമാൻഡ് ലൈൻ,
  [എന്തുകൊണ്ട് ഇപ്പോൾ പോസ്റ്റ്-ക്വാണ്ടം ഉറവിട സാക്ഷ്യം](https://noqtis.dev/explain/why/).
- ലൈബ്രറിയോടൊപ്പം ഇൻസ്റ്റാൾ ചെയ്യുന്ന മാനുവൽ പേജുകൾ: `man noqtis`,
  `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (സോഴ്സുകൾ [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)-ൽ).
- ക്യാപ്സ്യൂൾ ഫോർമാറ്റ് സ്പെസിഫിക്കേഷൻ:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); ഡാറ്റ റെക്കോർഡ് ഫോർമാറ്റ്:
  [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- ഏത് കീ എൻക്യാപ്സുലേഷൻ തിരഞ്ഞെടുക്കണം (ഘടനയുള്ളതോ ഇല്ലാത്തതോ ആയ ലാറ്റിസുകൾ,
  കോഡുകൾ, ഹൈബ്രിഡുകൾ), പിന്നീട് അത് എങ്ങനെ മാറ്റാം:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- മെയിന്റെയിനർമാർക്കും ഉപയോക്താക്കൾക്കുമായി പോസ്റ്റ്-ക്വാണ്ടം ഒപ്പിട്ട apt, rpm
  റിപ്പോസിറ്ററികൾ, ഓരോ apt, rpm, dnf റിലീസും അവയോട് എന്ത് ചെയ്യുന്നു എന്നതോടൊപ്പം:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- ഡിസ്ക്, വോൾട്ട് എൻക്രിപ്ഷൻ, ഭീഷണി മാതൃക (evil maid, ബൂട്ട്കിറ്റുകൾ,
  rollback), TPM മാത്രമുള്ള BitLocker-ൽ നിന്ന് അത് എങ്ങനെ വ്യത്യസ്തമാണ്:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- പ്രവർത്തിപ്പിക്കാവുന്ന ഉദാഹരണങ്ങൾ: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), CI-യിൽ
  കംപൈൽ ചെയ്ത് പ്രവർത്തിപ്പിക്കുന്നു.

## സംഭാവന, സുരക്ഷ, ഉദ്ധരണി

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): ബിൽഡ്, ടെസ്റ്റുകൾ, commit ശൈലി, കോഡിനുള്ള
  നിയമങ്ങൾ. എല്ലാവരും [പെരുമാറ്റച്ചട്ടം](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md) പാലിക്കുന്നു.
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): ഒരു സുരക്ഷാ പഴുത് സ്വകാര്യമായി റിപ്പോർട്ട് ചെയ്യുക.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): NOQTIS എങ്ങനെ ഉദ്ധരിക്കാം.

## നന്ദി

NOQTIS പ്രസിദ്ധീകരിച്ച മാനദണ്ഡങ്ങൾ നടപ്പാക്കുന്നു, മറ്റുള്ളവരുടെ ജോലിക്കെതിരെ
പരിശോധിക്കപ്പെടുന്നു.

- അൽഗോരിതങ്ങൾ NIST-ന്റെ FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205
  (SLH-DSA) എന്നിവയുടേതാണ്, അവ CRYSTALS-Kyber, CRYSTALS-Dilithium, SPHINCS+
  ടീമുകളുടെ രൂപകൽപ്പനകളെ മാനദണ്ഡമാക്കുന്നു; HQC, NIST പ്രക്രിയയിലേക്ക് അത്
  സമർപ്പിച്ചവരുടേത്; FrodoKEM, FrodoKEM ടീമിന്റേത്, അവരുടെ റഫറൻസ്
  ഇംപ്ലിമെന്റേഷന്റെ known answers-മായി noqtis ഒത്തുവരുന്നു; X-Wing, Connolly,
  Schwabe, Westerbaan എന്നിവരുടേത്; SHA-2, SHA-3 (FIPS 180-4, FIPS 202);
  Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe, Yang).
- ടെസ്റ്റ് വെക്ടറുകൾ NIST-ന്റേതാണ്, Automated Cryptographic Validation
  Protocol-ൽ നിന്ന്, കൂടാതെ Project Wycheproof-ന്റേതും.
- പരിശോധനകൾ CBMC (പരിമിത തെളിവുകൾ), Lean 4, Mathlib (ഗണിതത്തിന്റെ തെളിവുകൾ),
  dudect, Valgrind (സമയം), libFuzzer, ClusterFuzzLite (fuzzing), OpenSSL 3.5
  (ഒരേ ഇൻപുട്ടുകളിലെ യോജിപ്പ്) എന്നിവയിൽ പ്രവർത്തിക്കുന്നു.
- ടൈംസ്റ്റാമ്പുകളും എവിഡൻസ് റെക്കോർഡുകളും RFC 3161, RFC 4998 എന്നിവ
  പിന്തുടരുന്നു.

തങ്ങളുടെ സമയം നൽകിയ ആളുകൾക്കും നന്ദി: Uwe Ligges-നും CRAN-ലെ അദ്ദേഹത്തിന്റെ
സഹപ്രവർത്തകർക്കും; R-universe-നായി Jeroen Ooms-ന്; rOpenSci-യുടെ
അവലോകനത്തിലെ Mark Padgham-നും Mauro Lepore-നും, അവരുടെ അവലോകനങ്ങളും ടൂളുകളും
ഇവിടത്തെ പരിശോധനകൾക്ക് രൂപം നൽകി; COPR-ലെ സഹായത്തിന് Fedora സമൂഹത്തിനും,
പ്രത്യേകിച്ച് അതിന്റെ സിസ്റ്റം അഡ്മിനിസ്ട്രേറ്റർമാർക്കും; അഭ്യർത്ഥനകൾക്ക് മറുപടി
നൽകുകയും അവ അവലോകനം ചെയ്യുകയും ചെയ്ത CRAN Task Views-ന്റെയും ഡിസ്ട്രിബ്യൂഷനുകളുടെ
പാക്കേജ് ശേഖരങ്ങളുടെയും മെയിന്റെയിനർമാർക്ക്; ഈ ജോലി അവലോകനം ചെയ്ത എല്ലാവർക്കും.

## ലൈസൻസ്

താഴെ പറയുന്നവയിൽ ഏതെങ്കിലും ഒന്നിന് കീഴിൽ ലൈസൻസ് ചെയ്തത്:

- Apache License, Version 2.0, LLVM ഒഴിവോടെ (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), അല്ലെങ്കിൽ
- MIT ലൈസൻസ് ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) അല്ലെങ്കിൽ
  <https://opensource.org/licenses/MIT>),

നിങ്ങളുടെ ഇഷ്ടപ്രകാരം (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Apache License മാത്രം മതിയാകാത്തിടത്ത് MIT ഓപ്ഷൻ noqtis ഉപയോഗയോഗ്യമാക്കുന്നു:
Linux കേർണൽ GPL പതിപ്പ് 2-മായി പൊരുത്തപ്പെടുന്ന ലൈസൻസുകൾക്ക് കീഴിലുള്ള കോഡ്
സ്വീകരിക്കുന്നു, അവയിൽ MIT ഉൾപ്പെടുന്നു, Apache-2.0 മാത്രമുള്ളത്
സ്വീകരിക്കുന്നില്ല. ക്ലോസ്ഡ് ഉൽപ്പന്നങ്ങൾക്കും മറ്റ് കേർണലുകൾക്കും ഡ്രൈവറുകൾക്കും
ഏത് ലൈസൻസും ഉപയോഗിക്കാം. കേർണൽ ബിൽഡ് (`-DNQKERN=ON`) ഓരോ സ്റ്റാക്ക് ഫ്രെയിമും
1 KiB-ക്കുള്ളിൽ നിർത്തുകയും അതിന്റെ പ്രവർത്തന മെമ്മറി കോളറുടെ അലോക്കേറ്ററിൽ
നിന്ന് എടുക്കുകയും ചെയ്യുന്നു; അതിന്മേൽ നിർമ്മിച്ച ഒരു Linux മൊഡ്യൂൾ, Windows
ഡ്രൈവറുകൾക്കുള്ള ഒരു ലൈബ്രറി, ഒരു macOS kext എന്നിവ [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/)-ൽ ഉണ്ട്. Linux മൊഡ്യൂൾ അതിന്റെ ഒപ്പുകളും (ML-DSA, SLH-DSA, Ed25519) X25519/X448-ഉം കേർണലിന്റെ crypto API-യിൽ രജിസ്റ്റർ ചെയ്യുന്നു.

നിങ്ങൾ വ്യക്തമായി മറിച്ച് പ്രസ്താവിക്കാത്ത പക്ഷം, Apache-2.0 ലൈസൻസിൽ നിർവചിച്ചിരിക്കുന്ന
പ്രകാരം, ഈ സൃഷ്ടിയിൽ ഉൾപ്പെടുത്താനായി നിങ്ങൾ മനഃപൂർവം സമർപ്പിക്കുന്ന ഏതൊരു
സംഭാവനയും, അധിക നിബന്ധനകളോ വ്യവസ്ഥകളോ ഇല്ലാതെ, മുകളിൽ പറഞ്ഞതുപോലെ ഇരട്ട ലൈസൻസിന്
കീഴിലായിരിക്കും.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
