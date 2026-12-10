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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · **한국어** · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>이 번역은 영어 README보다 뒤처질 수 있으며, 영어판이 기준입니다.</sub>

</div>

</div>

**NOQTIS(nɑːktɪs)는 어떤 결과의 근거가 되는 파일들을 정확히 그대로 양자 내성(포스트 양자) 서명으로 봉인합니다. 그래서 누구든 나중에 오프라인으로 아무것도 바뀌지 않았음을 확인하거나, 무엇이 바뀌었는지를 정확히 볼 수 있습니다.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![1분 30초 만에 보는 NOQTIS: 키를 만들고, 표 스키마를 고정하고, 폴더를 봉인하고, 검사하고, 파일 하나를 바꾸면 검사가 실패하며, 이어서 더 이상 스키마에 맞지 않는 표; 그다음 두 사람에게 봉인하고 서명한 보고서, 키 저장소에 보관한 키, 서명된 메일과 OpenPGP 서명](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

봉인된 폴더(캡슐, capsule)는 모든 파일의 매니페스트와 그에 대한 서명을 담고 있으므로, 검사를 하면 변경·추가·삭제된 파일을 모두 찾아내고 어떤 키로 봉인되었는지 보여 줍니다. NOQTIS는 의존성이 없는 하나의 C11 라이브러리이자 명령줄 도구입니다. ML-DSA(FIPS 204), SLH-DSA(FIPS 205), ML-KEM(FIPS 203), SHA-2, SHA-3를 NIST 테스트 벡터와 바이트 단위로 동일하게 구현하며, HQC(실험적, 참조 구현의 기지 응답(known-answer) 파일과 일치)도 구현합니다. 구조가 없는 일반 격자 기반 키 캡슐화를 위해 FrodoKEM(ISO/IEC 18033-2 Amd 2, 12개 매개변수 집합 전체, 모든 참조 기지 응답)을 갖추고 있으며, 하이브리드로 X-Wing(X25519와 ML-KEM-768) 및 X25519 또는 X448과 FrodoKEM의 조합을 제공합니다. 어느 것을 고를지는 [KEM 가이드](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md)에 나와 있습니다. Python, JavaScript, R, Rust, Go, Java용 바인딩이 있습니다.

## 주장, 테스트, 감사의 범위

NOQTIS의 암호 구현은 이 프로젝트를 위해 작성한 자체 C 코드입니다. 작업을 OpenSSL, liboqs 또는 다른 어떤 라이브러리에도 넘기지 않습니다.

push할 때마다 NIST의 ACVP 벡터와 Project Wycheproof의 벡터를 각 알고리즘에 대해 실행합니다. 개수는 [보안 페이지](https://noqtis.dev/security/#test-vectors)에 있으며, `ctest --test-dir build`로 같은 테스트를 여러분의 컴퓨터에서 실행할 수 있습니다([빌드](#build) 참조). 벡터와 일치한다고 해서 FIPS 검증을 받은 것은 아닙니다. NOQTIS에는 CAVP나 CMVP 인증서가 없습니다. 같은 CI는 동일한 입력으로 NOQTIS를 OpenSSL 3.5와 비교하고, NOQTIS가 서명한 저장소를 대상으로 apt와 dnf 자체를 실행하며(Ubuntu 24.04, Debian 12, 13, sid, 그리고 rpm-sequoia 위의 Fedora rpm; 결과는 [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)에 있음), `noqtis gpg`를 통해 git 커밋과 태그에 서명하고 검증하며, Linux 릴리스 아카이브를 새 러너에서 한 번 더 빌드해 두 빌드가 한 바이트라도 다르면 실패 처리합니다.

코드의 일부는 두 가지 증명으로 다룹니다. [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md)는 신뢰할 수 없는 바이트를 처리하는 파서(DER, base64, JSON)가 명시된 크기까지의 모든 입력에 대해 경계를 벗어나지 않고 결코 오버플로하지 않음을 보입니다. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md)은 C 코드가 의존하는 산술, 즉 모듈러 축약, 반올림, NTT, 인코딩을 증명합니다. 어느 쪽도 C 프로그램 전체에 대한 증명은 아니며, 각 README에 증명이 어디까지인지 적혀 있습니다.

아직 프로젝트 외부의 누구도 코드를 감사하지 않았습니다. [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md)는 독립 감사를 위한 첫 번째 한정된 범위를 정합니다. 키 파일과 봉인된 레코드의 파싱, 알고리즘 식별, 잘못된 형식의 입력이며, 공개된 방법과 모든 발견 사항에 대한 재현 예제를 요구합니다.

취약점을 비공개로 보고하려면 [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md)를 참조하세요.

## 보호 기능

NOQTIS가 기본으로 하고 OpenSSL 4.1.1, wolfSSL 5.9.4, liboqs 0.16.0은 하지 않는 것들이며, 각각 해당 소스와 대조해 확인했습니다([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md)에 전체 표와 각 칸의 근거가 있습니다. 프로젝트 외부의 누구도 이를 검토하지 않았습니다).

| 기본 동작 | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| ML-KEM 역캡슐화와 ML-DSA 서명의 마스킹(1차) | 예 | 아니요 | 아니요 | 아니요 |
| 모든 서명을 반환하기 전에 검증(폴트 검사) | 예 | 아니요 | 선택 사항, 부분적 | 아니요 |
| CI의 상수 시간 검사(valgrind)와 dudect | push마다 | valgrind 매일 | 찾지 못함 | valgrind 매주 |
| 하이브리드 및 3요소 프로필 KEM과 서명 | 예 | TLS용 하이브리드 KEM | TLS용 하이브리드 KEM | 아니요 |

보호 기능에는 시간이 듭니다. 한 x86-64 컴퓨터에서, 0.3.0의 더 빠른 마스킹과 벡터 코드 이전 기준으로, 마스킹한 ML-KEM-768 역캡슐화는 마스킹하지 않은 경우보다 약 18배, 마스킹과 검사를 함께 한 ML-DSA-44 서명은 둘 다 하지 않은 경우보다 약 10배 느렸습니다. [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md)에 그 이유, 그 뒤로 달라진 점, 다른 라이브러리와 나란히 비교한 표를 얻는 방법이 있으며, `noqtis speed`로 여러분의 컴퓨터에서 noqtis를 측정할 수 있습니다. liboqs가 배포하는 ML-KEM과 ML-DSA 코드에는 NOQTIS에 없는 기계 검증 증명(C 코드 전체에 대한 CBMC, 어셈블리에 대한 HOL Light)이 있습니다.

## API와 ABI 안정성

0.3.0은 C 인터페이스가 오래 유지되도록 의도한 첫 릴리스입니다. 이 릴리스부터 `include/noqtis.h`와 `include/nqd.h`의 함수, 타입, 상수는 의미를 유지하고, 공유 라이브러리는 soname `libnoqtis.so.0`과 심볼 버전 `NOQTIS_0`을 유지합니다. 0.3.0을 대상으로 빌드한 프로그램은 이후의 모든 0.x 릴리스에서 실행됩니다. 이후 릴리스는 인터페이스에 추가만 할 뿐 기존 것을 제거하거나 바꾸지 않습니다. CI는 각 빌드의 ABI를 직전 릴리스와 비교하며(libabigail의 abidiff, `packaging/abi.sh`), 호환되지 않는 변경이 있으면 실패합니다. 0.3.0이 쓰는 파일(캡슐, 키 파일, 서명)은 이후 릴리스에서도 읽을 수 있습니다.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## 보안 보장

- 봉인에 나열된 모든 파일이 폴더에 바이트 단위로 그대로 있습니다. 크기, SHA-256, SHA3-256이 모두 같습니다(두 다이제스트를 모두 바꾸지 않고 파일을 바꾸려면 SHA-256과 SHA3-256 양쪽에서 충돌이 필요합니다).
- 추가, 삭제, 이름 변경된 파일이 없고, 링크나 특수 파일이 몰래 끼어들지 않았습니다.
- 목록 자체가 비밀 키 보유자가 서명한 것과 정확히 같습니다. 서명(ML-DSA 또는 SLH-DSA)은 RSA와 타원 곡선 서명을 깨뜨릴 양자 컴퓨터의 공격에 견디도록 설계되었습니다.
- `-p key.pub`를 쓰면 그 키로 봉인했다는 것을, `-p`가 없으면 *누군가가* 봉인했다는 것만을 확인하며(`-p` 없이 검사를 통과하는 캡슐은 누구나 만들 수 있습니다), 보고서에도 그렇게 표시됩니다.
- NOQTIS가 검사할 수 없는 것은 모두 검사 실패이며, 조용히 통과시키는 일은 없습니다.

결과가 옳다는 것, 언제 봉인했는지(타임스탬프가 없는 한), 키의 소유자가 누구인지는 증명하지 **않습니다**. [검사가 증명하는 것](https://noqtis.dev/guides/others/)과 [위협 모델](https://noqtis.dev/security/)을 참조하세요.

## 설계 원칙

- **인증서보다 오래가는 증거**: `noqtis ers`는 봉인 옆에 RFC 4998 증거 레코드(evidence record)를 두고, 타임스탬프 기관의 인증서가 만료되거나 해시가 약해지기 전에 갱신합니다. 그래서 폴더를 언제 봉인했는지 수십 년 동안 증명할 수 있습니다.
- **1차 마스킹**: ML-DSA 서명, ML-KEM과 HQC 역캡슐화(FrodoKEM의 것은 마스킹이 아니라 상수 시간), SLH-DSA의 비밀 키 해시, Ed25519 서명은 키를 두 개의 무작위 몫(share)으로 나누어 처리하며, CI에서 시뮬레이션한 1차 전력 분석(TVLA)으로 검사합니다. 실제 하드웨어에서의 측정은 하지 않았습니다.
- **내보내기 전에 검사하는 서명**: 버전 2 키 파일(`noqtis keygen`과 `noqtis passwd`가 0.3.0부터 씀)을 쓰면, 서명 키의 저장된 바이트 어디에서든 단일 폴트가 생기거나 서명 중 검사를 한 번 건너뛰면 NQEFLT로 끝나고 서명은 내보내지 않습니다. 이 검사의 범위 밖에는 두 개의 조율된 폴트, 토큰에 있는 키, KEM 키, 그리고 무작위 값으로만 된 필드로도 여전히 유효한 서명이 나올 수 있는 버전 1 키가 있습니다.
- **자체 테스트**: `noqtis selftest`(및 모든 바인딩의 `nqselftest()`)는 모든 알고리즘 계열의 기지 응답 테스트(SLH-DSA는 키 생성만; 테스트 목록은 `nqselftest(3)`)를 약 0.1초 만에 실행합니다.
- **다른 것이 필요 없는 HTTPS**: `noqtis get`과 `nqhreq`(JavaScript를 제외한 모든 바인딩)는 라이브러리 자체의 TLS 클라이언트와 시스템의 신뢰 앵커(macOS에서는 키체인의 신뢰 설정)로 TLS 1.3, 또는 이를 지원하지 않는 서버에는 TLS 1.2로 가져옵니다. OpenSSL도 libcurl도 쓰지 않으며, 요청 전체에 하나의 기한을 두고, 요청하면 http:// 프록시를 씁니다([무엇을 검사하는지](https://noqtis.dev/security/)).
- **다른 프로토콜을 위한 암호와 해시**: nonce가 반복되어도 안전한 AES-SIV(RFC 5297)와 AES-GCM-SIV(RFC 8452), 스트림 암호 ChaCha20(RFC 8439, 인증 없음), KangarooTwelve(RFC 9861)이며, 모두 모든 바인딩에 있고 각자의 RFC와 대조해 검사합니다.
- **실행 시점에 선택되는 벡터 코드**: x86-64에서는 AVX2 경로(ML-KEM과 ML-DSA 변환, Keccak, SHA-256, FrodoKEM, 마스킹)와 SHA 확장 명령어가 모든 빌드에 들어 있으며 프로세서가 지원하면 사용됩니다. arm64에서는 SHA-256 명령어를 씁니다. 이들은 이식 가능한 C와 같은 바이트를 내며, 테스트가 양방향으로 확인합니다. `NOQTIS_NOSIMD=1`로 끌 수 있습니다.
- **임베디드**: `-DNQFREE=ON`은 펌웨어와 커널을 위해 알고리즘만 빌드합니다. 운영체제가 필요 없고, 난수는 호출자가 제공하며, Argon2id를 제외하면 메모리 할당자를 쓰지 않습니다. Argon2id는 호출자에게서 할당자를 받습니다(`nqsetal`).

## 메일, 키 관리, 하드웨어 토큰

같은 키로 사람을 위한 서명과 암호화도 할 수 있으며, 메일 도구와 키 관리 도구가 이미 읽는 형식을 씁니다.

- **여러 수신자, 그리고 서명**: `noqtis box -p ann.pub -p bob.pub -s me`는 파일을 여러 사람에게 한꺼번에 봉인하고 보낸 사람이 서명합니다. 그중 누구든 열 수 있습니다.
- **키 저장소**: `noqtis keys`는 다른 사람의 공개 키를 그 이름으로 보관하고, 인증하며, 이메일 주소로 키를 찾습니다.
- **S/MIME과 CMS**: `noqtis cert`는 noqtis 키용 X.509 인증서를 쓰고, `noqtis smime`은 ML-DSA, SLH-DSA, ML-KEM으로 메일에 서명하고 암호화합니다.
- **OpenPGP**: `noqtis pgp`는 RFC 9980의 양자 내성 알고리즘으로 버전 6 키(RFC 9580)를 만들고, 그 키로 서명, 검증, 암호화, 복호화를 합니다.
- **서명된 저장소, 커밋, 릴리스**: `noqtis gpg`와 `noqtis gpgv`는 git, apt, rpm이 gpg에 넘기는 명령줄을 이 키들로 받아들입니다. `noqtis apt sign`과 `noqtis rpm sign`은 서로 다른 계열의 두 키(ML-DSA-87+Ed448과 SLH-DSA)로 저장소에 서명하고, `noqtis apt hook install`은 apt가 이를 검사하게 합니다([가이드](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **토큰의 키**: `noqtis token`은 PKCS #11 토큰(스마트 카드나 하드웨어 보안 모듈)에 머무는 키로 서명과 역캡슐화를 하고, `noqtis seal --token`은 그런 키로 폴더를 봉인합니다.
- **재설정할 하드웨어 카운터가 없는 디스크와 금고**: `noqtis vault`는 폴더를 어떤 시스템에서든 드라이버 없이 열리는 하나의 암호화 파일에 보관하고, `noqtis luks`는 cryptsetup 토큰 플러그인을 통해 LUKS2 볼륨의 잠금을 풉니다. 둘 다 1 GiB의 Argon2id를 거친 암호 문구와 등록된 모든 요소(FIDO2 hmac-secret, PKCS #11 키, 키 파일)로 열리며, 잠금 카운터만으로 여는 일은 없고, 양자 내성 복구 키(`noqtis recovery`)를 갖습니다. 새 암호 문구는 강도를 추정해 약한 것은 거부합니다([가이드](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **암호 문구로 보호되는 키**: 기본은 Argon2id이고, 규정상 필요한 곳에서는 PBKDF2-HMAC-SHA-256(`--kdf pbkdf2`)을 씁니다. `noqtis passwd`로 암호 문구를 바꿉니다.
- **텍스트 아머(armor)**: `sign -a`와 `box -a`는 서명이나 봉인된 파일을 메시지에 붙여 넣을 수 있는 텍스트(RFC 7468)로 씁니다.

## 데이터 출처

캡슐은 데이터가 어디서 왔고 어떤 형태인지를 데이터 레코드(`noqtis.data.json`)에 기록할 수도 있으며, 봉인은 다른 파일과 마찬가지로 이것도 포함합니다.

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

데이터 계층(`nqd.h`, `-lnqd`)은 코어 밖에 있는, 공개 API 위에 만든 별도의 라이브러리입니다. `noqtis-data(1)`과 `noqtis-data(5)`를 참조하세요.

`noqtis seal --env`는 결과를 만든 컴퓨터(OS 릴리스, 패키지, 커널 설정, 선택한 파일의 해시)도 `noqtis.env.json`으로 기록하고, `noqtis check --env-diff`는 검사하는 컴퓨터가 어떻게 다른지 나열합니다. `noqtis-env(1)`과 [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md)를 참조하세요.

## GitHub Action

이 저장소는 GitHub Action(`action.yml`)이기도 합니다. 자체 소스에서 `noqtis`를 빌드하고(캐시 사용) `PATH`에 넣은 뒤, Linux, macOS, Windows 러너에서 캡슐 폴더를 봉인, 검사하거나 보고서를 만들고, 또는 데이터의 드리프트와 소스의 변경을 검사합니다.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

모든 입력과 출력(`ok`, `status`, `verified`, `changed`, `failed`, `report`, `json` 등)은 [CI 가이드](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md)에 있습니다.

## 설치

패키지로:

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

Java(JDK 22 이상)는 Maven Central에서 `io.github.rootcoder007:noqtis`를 가져옵니다. 라이브러리는 jar 안에 들어 있습니다. 각 릴리스에는 Linux, macOS, Windows용 아카이브도 있고, 그 옆에 `install.sh`와 `install.ps1`이 별도 파일로 있습니다. 스크립트는 알맞은 아카이브를 내려받아 검사한 뒤 설치합니다. 이미 가진 아카이브로 설치하려면 그 안의 `bin/`, `include/`, `lib/`, `share/`를 `/usr/local` 같은 접두 경로로 복사하세요. Fedora COPR와 openSUSE Build Service에 RPM과 deb가 있습니다.

나중에 명령을 업데이트하려면 `noqtis update`를 실행하세요. Homebrew 사본은 brew로 업그레이드하고, 그 밖의 패키지 사본은 그것을 관리하는 패키지 관리자의 이름을 알려 주며, 설치 스크립트로 설치한 사본은 서명된 `SHA256SUMS`와 대조해 검사한 최신 릴리스로 교체합니다. GitHub에 접속할 수 없을 때는 릴리스 파일을 `https://noqtis.dev/rel`(최신 릴리스의 일일 사본)에서도 제공하며, `NOQTIS_BASE=https://noqtis.dev/rel`로 설치 스크립트가 그곳을 가리키게 할 수 있습니다.

이 저장소에서:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void, Wolfi용 레시피는 `packaging/`에, 다른 컬렉션(Nixpkgs, conda-forge, Conan, vcpkg, winget 등)용은 `packaging/community/`에 있습니다. AUR에도 패키지가 있습니다. [설치 페이지](https://noqtis.dev/start/install/)에 모든 배포 채널과 그 상태가 나와 있습니다.

<a id="build"></a>
## 빌드

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF`는 테스트를 건너뛰고, `-DNQFREE=ON`은 알고리즘만 담은 독립형(freestanding) 라이브러리를 빌드합니다(어떤 최적화 수준에서도 많아야 `memcpy`, `memmove`, `memset`, `strcmp`만 필요하며, CI가 x86-64와 arm64에서 GCC와 clang으로 이를 확인합니다. Apple의 clang은 macOS kext용으로 `bzero`를 추가합니다. 난수원은 `nqsetrng`으로, Argon2id용 할당자는 `nqsetal`로 제공하세요). 설치하면 `noqtis` 도구, `libnoqtis`, `noqtis.h`, `noqtis.pc`, CMake 패키지, 매뉴얼 페이지(`-DNQMAN=OFF`로 생략), 그리고 데이터 계층 `libnqd`와 `nqd.h`(`-DNQDATA=OFF`로 생략)가 제공됩니다. 다른 프로젝트는 `pkg-config --cflags --libs noqtis` 또는 `find_package(noqtis CONFIG)`와 `target_link_libraries(... noqtis::noqtis)`로 이 라이브러리에 맞춰 빌드합니다.

같은 봉인과 검사를 C에서 하는 예(`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## 문서

- 사이트: <https://noqtis.dev/>: 시작하기, 가이드, [C](https://noqtis.dev/guides/c/), [Python](https://noqtis.dev/guides/py/), [JavaScript](https://noqtis.dev/guides/js/), [R](https://noqtis.dev/guides/r/), [Rust](https://noqtis.dev/guides/rust/), [Go](https://noqtis.dev/guides/go/), [Java](https://noqtis.dev/guides/java/) 튜토리얼, 캡슐 형식, C, Python, JavaScript, R, Rust, Go, Java API 레퍼런스, 명령줄, 그리고 [왜 지금 양자 내성 출처 증명인가](https://noqtis.dev/explain/why/).
- 라이브러리와 함께 설치되는 매뉴얼 페이지: `man noqtis`, `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`, `man nqsign`, `man noqtis-capsule`(소스는 [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- 캡슐 형식 명세: [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); 데이터 레코드 형식: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- 어떤 키 캡슐화를 고를지(구조 격자 또는 비구조 격자, 부호, 하이브리드)와 나중에 바꾸는 방법: [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- 메인테이너와 사용자를 위한 양자 내성 서명 apt 및 rpm 저장소, 그리고 apt, rpm, dnf의 각 릴리스가 이를 어떻게 처리하는지: [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- 디스크와 금고 암호화, 위협 모델(evil maid, 부트킷, 롤백), 그리고 TPM만 쓰는 BitLocker와의 차이: [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- 실행 가능한 예제: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), CI에서 컴파일하고 실행합니다.

## 기여, 보안, 인용

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): 빌드, 테스트, 커밋 스타일, 코드 규칙. 모두가 [행동 강령](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md)을 따릅니다.
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): 취약점 비공개 보고.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): NOQTIS 인용 방법.

## 감사의 말

NOQTIS는 공개된 표준을 구현하며, 다른 사람들의 작업과 대조해 검사합니다.

- 알고리즘은 CRYSTALS-Kyber, CRYSTALS-Dilithium, SPHINCS+ 팀의 설계를 표준화한 NIST의 FIPS 203(ML-KEM), FIPS 204(ML-DSA), FIPS 205(SLH-DSA)를 따릅니다. HQC는 NIST 공모에 이를 제출한 이들의 것이고, FrodoKEM은 FrodoKEM 팀의 것으로 noqtis는 그 참조 구현의 기지 응답과 일치합니다. X-Wing은 Connolly, Schwabe, Westerbaan의 것이며, SHA-2와 SHA-3(FIPS 180-4, FIPS 202), 그리고 Ed25519(RFC 8032; Bernstein, Duif, Lange, Schwabe, Yang)가 있습니다.
- 테스트 벡터는 NIST의 Automated Cryptographic Validation Protocol에서 나온 것과 Project Wycheproof의 것입니다.
- 검사에는 CBMC(유계 증명), Lean 4와 Mathlib(산술 증명), dudect와 Valgrind(타이밍), libFuzzer와 ClusterFuzzLite(퍼징), OpenSSL 3.5(같은 입력에 대한 일치)를 씁니다.
- 타임스탬프와 증거 레코드는 RFC 3161과 RFC 4998을 따릅니다.

시간을 내어 주신 분들께도 감사드립니다. CRAN의 Uwe Ligges와 동료들, R-universe에 대해 Jeroen Ooms, rOpenSci 심사에서 리뷰와 도구로 이곳의 검사 방식을 만들어 준 Mark Padgham과 Mauro Lepore, COPR와 관련해 도움을 준 Fedora 커뮤니티와 특히 그 시스템 관리자들, 요청에 답하고 검토해 준 CRAN Task Views와 각 배포판 패키지 컬렉션의 메인테이너들, 그리고 이 작업을 검토해 준 모든 분께 감사드립니다.

<a id="licence"></a>
## 라이선스

다음 중 하나의 라이선스로 제공됩니다.

- LLVM exception이 붙은 Apache License, Version 2.0([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), 또는
- MIT license([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) 또는 <https://opensource.org/licenses/MIT>)

어느 것을 택할지는 사용자의 선택입니다(SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

MIT 선택지 덕분에 Apache License만으로는 쓸 수 없는 곳에서도 noqtis를 쓸 수 있습니다. Linux 커널은 MIT를 포함해 GPL 버전 2와 호환되는 라이선스의 코드를 받아들이지만, Apache-2.0만 적용된 코드는 받아들이지 않습니다. 비공개 제품, 다른 커널, 드라이버는 두 라이선스 중 어느 것이든 쓸 수 있습니다. 커널용 빌드(`-DNQKERN=ON`)는 모든 스택 프레임을 1 KiB 이내로 유지하고 작업 메모리를 호출자의 할당자에서 받습니다. [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/)에는 이를 바탕으로 만든 Linux 모듈, Windows 드라이버용 라이브러리, macOS kext가 있습니다. Linux 모듈은 서명(ML-DSA, SLH-DSA, Ed25519)과 X25519/X448을 커널 암호화 API에 등록합니다.

명시적으로 달리 밝히지 않는 한, Apache-2.0 라이선스에 정의된 대로 여러분이 저작물에 포함되도록 의도적으로 제출한 모든 기여는 추가 조건 없이 위와 같이 이중 라이선스가 적용됩니다.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
