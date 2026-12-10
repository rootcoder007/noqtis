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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · **简体中文** · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>本译文可能落后于英文 README；以英文版为准。</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) 用后量子签名封存一个结果背后的确切文件，让任何人日后都能离线核验其中没有任何改动——或者准确看到哪里改动了。**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![一分半钟了解 NOQTIS：生成密钥，固定表格的模式（schema），封存文件夹，核验它，修改一个文件后核验失败，接着是一张不再符合其模式的表格；然后是封存给两个人并签名的报告、保存在密钥库中的密钥、签名邮件和 OpenPGP 签名](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

封存后的文件夹（胶囊，capsule）带有一份列出所有文件的清单（manifest）以及对该清单的签名，因此核验能发现任何被修改、添加或删除的文件，并显示是哪把密钥封存的。NOQTIS 是一个没有任何依赖的 C11 库，外加一个命令行工具。它实现了 ML-DSA (FIPS 204)、SLH-DSA (FIPS 205)、ML-KEM (FIPS 203)、SHA-2 和 SHA-3，与 NIST 测试向量逐字节一致，还实现了 HQC（实验性，与其参考已知答案文件一致）。对于基于普通无结构格的密钥封装，它提供 FrodoKEM（ISO/IEC 18033-2 Amd 2，全部十二个参数集，每一个参考已知答案），以及混合方案 X-Wing（X25519 加 ML-KEM-768）和 X25519 或 X448 加 FrodoKEM。[KEM 指南](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md)说明了该选哪一个。它提供 Python、JavaScript、R、Rust、Go 和 Java 的绑定。

## 声明、测试与审计的范围

NOQTIS 中的密码学实现是为本项目编写的自有 C 代码，不把工作交给 OpenSSL、liboqs 或任何其他库。

每次 push 都会对每个算法运行 NIST 的 ACVP 向量和 Project Wycheproof 的向量；数量列在[安全页面](https://noqtis.dev/security/#test-vectors)上，`ctest --test-dir build` 可在你的机器上运行同样的测试（见[构建](#build)）。与向量一致并不等于通过 FIPS 验证：NOQTIS 没有 CAVP 或 CMVP 证书。同一套 CI 还会在相同输入上将 NOQTIS 与 OpenSSL 3.5 进行比较，针对 NOQTIS 签名的软件仓库直接运行 apt 和 dnf 本身（Ubuntu 24.04、Debian 12、13 和 sid，以及基于 rpm-sequoia 的 Fedora rpm；结果见 [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)），通过 `noqtis gpg` 对 git 提交和标签签名并验证，并在全新的 runner 上第二次构建 Linux 发布归档，只要两次构建相差一个字节就判为失败。

两类证明覆盖了部分代码。[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) 表明，处理不可信字节的解析器（DER、base64、JSON）对不超过指定大小的每一个输入都不会越界，也绝不会溢出。[Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) 证明了 C 代码所依赖的算术：约简、舍入、NTT 和编码。两者都不是对整个 C 程序的证明，各自的 README 写明了证明止于何处。

目前还没有项目之外的任何人审计过这些代码。[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) 为独立审计划定了第一个有限的范围：密钥文件和封存记录的解析、算法标识以及畸形输入，并要求公开方法、为每个发现提供复现用例。

如需私下报告漏洞，请参阅 [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md)。

## 防护措施

以下是 NOQTIS 默认会做、而 OpenSSL 4.1.1、wolfSSL 5.9.4 和 liboqs 0.16.0 不做的事，每一项都对照其源码核实过（[docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) 有完整表格及每个单元格的出处；项目之外尚无人审阅过它）：

| 默认情况下 | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| ML-KEM 解封装和 ML-DSA 签名经过掩码处理（一阶） | 是 | 否 | 否 | 否 |
| 每个签名在返回前都经过验证（故障检查） | 是 | 否 | 可选启用，部分 | 否 |
| CI 中的常数时间检查（valgrind）和 dudect | 每次 push | valgrind 每天 | 未发现 | valgrind 每周 |
| 混合及三部分配置（profile）的 KEM 和签名 | 是 | 用于 TLS 的混合 KEM | 用于 TLS 的混合 KEM | 否 |

防护是有时间代价的：在一台 x86-64 机器上，在 0.3.0 引入更快的掩码和向量代码之前，带掩码的 ML-KEM-768 解封装比不带掩码慢约 18 倍，带掩码且经检查的 ML-DSA-44 签名比两者都不做慢约 10 倍。[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) 说明了原因、此后的变化，以及如何得到与其他库并列的表格；`noqtis speed` 可在你的机器上测量 noqtis。liboqs 所附带的 ML-KEM 和 ML-DSA 代码拥有 NOQTIS 所没有的机器检验证明（对其全部 C 代码使用 CBMC，对其汇编使用 HOL Light）。

## API 与 ABI 稳定性

0.3.0 是第一个 C 接口旨在长期保持不变的版本。从该版本起，`include/noqtis.h` 和 `include/nqd.h` 中的函数、类型和常量保持其含义，共享库保持 soname `libnoqtis.so.0` 和符号版本 `NOQTIS_0`。针对 0.3.0 构建的程序可在之后每个 0.x 版本上运行：后续版本只会扩充接口，不会删除或改变已有内容。CI 会将每次构建的 ABI 与上一个版本比较（libabigail 的 abidiff，`packaging/abi.sh`），遇到不兼容的变更即失败。0.3.0 写出的文件（胶囊、密钥文件、签名）在后续版本中仍可读取。

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## 安全保证

- 封印中列出的每个文件都逐字节存在于文件夹中：大小相同、SHA-256 相同、SHA3-256 相同（要在两个摘要都不变的情况下修改文件，需要同时在 SHA-256 和 SHA3-256 中找到碰撞）。
- 没有文件被添加、删除或重命名，也没有混入任何链接或特殊文件。
- 清单本身与秘密密钥持有者所签署的内容完全一致，所用签名（ML-DSA 或 SLH-DSA）旨在抵御量子计算机的攻击，而量子计算机能够攻破 RSA 和椭圆曲线签名。
- 使用 `-p key.pub` 时，可确认封存者正是该密钥；不使用 `-p` 时，只能确认*有人*封存了它（任何人都能制作一个不带 `-p` 也能通过核验的胶囊），报告会如实说明。
- NOQTIS 无法核验的任何内容都算核验失败，绝不会悄然通过。

它**不**证明结果是正确的，不证明何时封存（除非带有时间戳），也不证明密钥归谁所有：参见[核验能证明什么](https://noqtis.dev/guides/others/)和[威胁模型](https://noqtis.dev/security/)。

## 设计原则

- **比证书活得更久的证据**：`noqtis ers` 在封印旁保存一份 RFC 4998 证据记录（evidence record），并在时间戳机构的证书过期或哈希算法变弱之前续期，使文件夹的封存时间在数十年内仍可证明。
- **一阶掩码**：ML-DSA 签名、ML-KEM 和 HQC 解封装（FrodoKEM 的解封装是常数时间的，未做掩码）、SLH-DSA 的秘密密钥哈希以及 Ed25519 签名，都在密钥的两个随机份额上运算，并在 CI 中通过模拟的一阶功耗分析（TVLA）进行检查；尚未在硬件上做过任何测量。
- **签名在发出前经过检查**：使用第 2 版密钥文件时（`noqtis keygen` 和 `noqtis passwd` 自 0.3.0 起写出此格式），签名密钥任一已存储字节中的单个故障，或签名过程中被跳过的单次检查，都会以 NQEFLT 告终，不会发出任何签名。不在此检查范围内的有：两个协同故障、令牌上的密钥、KEM 密钥，以及第 1 版密钥——其纯随机字段仍可能产生有效签名。
- **自检**：`noqtis selftest`（以及每个绑定中的 `nqselftest()`）针对每个算法族运行已知答案测试（SLH-DSA 仅测试其密钥生成；`nqselftest(3)` 列出全部测试），耗时约十分之一秒。
- **无需其他任何东西的 HTTPS**：`noqtis get` 和 `nqhreq`（除 JavaScript 外的每个绑定）使用库自带的 TLS 客户端和系统的信任锚（在 macOS 上为钥匙串的信任设置），通过 TLS 1.3 获取，对不支持它的服务器则使用 TLS 1.2：不用 OpenSSL，不用 libcurl，整个请求只有一个截止时间，需要时可使用 http:// 代理（[它检查什么](https://noqtis.dev/security/)）。
- **用于其他协议的密码和哈希**：在 nonce 重复时仍保持安全的 AES-SIV (RFC 5297) 和 AES-GCM-SIV (RFC 8452)、ChaCha20 流密码（RFC 8439，无认证）以及 KangarooTwelve (RFC 9861)，每一个都在所有绑定中提供，并对照其 RFC 检查。
- **运行时选择的向量代码**：在 x86-64 上，AVX2 路径（ML-KEM 和 ML-DSA 变换、Keccak、SHA-256、FrodoKEM、掩码）和 SHA 扩展指令包含在每个构建中，处理器支持时即会使用；在 arm64 上则使用 SHA-256 指令。它们输出与可移植 C 代码相同的字节，测试会双向检查这一点；`NOQTIS_NOSIMD=1` 可将其关闭。
- **嵌入式**：`-DNQFREE=ON` 只构建算法本身，用于固件和内核：不需要操作系统，随机数由调用方提供，除 Argon2id 外不使用内存分配器，而 Argon2id 从调用方获取分配器（`nqsetal`）。

## 邮件、密钥管理与硬件令牌

同样的密钥也能为人签名和加密，所用格式是邮件和密钥工具早已能读取的：

- **多个收件人，并且签名**：`noqtis box -p ann.pub -p bob.pub -s me` 将一个文件同时封存给多个人，并由发送者签名；其中任何一人都能打开。
- **密钥库**：`noqtis keys` 以他人的名字保存其公钥，为其认证，并按电子邮件地址查找密钥。
- **S/MIME 与 CMS**：`noqtis cert` 为 noqtis 密钥写出 X.509 证书，`noqtis smime` 使用 ML-DSA、SLH-DSA 和 ML-KEM 对邮件签名和加密。
- **OpenPGP**：`noqtis pgp` 使用 RFC 9980 的后量子算法生成第 6 版密钥（RFC 9580），并用它们签名、验证、加密和解密。
- **签名的软件仓库、提交和发布**：`noqtis gpg` 和 `noqtis gpgv` 接受 git、apt 和 rpm 传给 gpg 的命令行，并使用上述密钥；`noqtis apt sign` 和 `noqtis rpm sign` 用两把不同算法族的密钥（ML-DSA-87+Ed448 和 SLH-DSA）为仓库签名，`noqtis apt hook install` 让 apt 检查这些签名（[指南](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)）。
- **令牌上的密钥**：`noqtis token` 使用保存在 PKCS #11 令牌（智能卡或硬件安全模块）上的密钥进行签名和解封装，`noqtis seal --token` 用这样的密钥封存文件夹。
- **没有可被重置的硬件计数器的磁盘和保险库**：`noqtis vault` 把文件夹保存在一个加密文件中，任何系统无需驱动即可打开；`noqtis luks` 通过 cryptsetup 令牌插件解锁 LUKS2 卷。两者都通过 1 GiB 的 Argon2id 处理口令并结合每个已登记的因素（FIDO2 hmac-secret、PKCS #11 密钥、密钥文件）来打开，绝不只依赖锁定计数器，并配有后量子恢复密钥（`noqtis recovery`）；新口令会被评估强度，弱口令会被拒绝（[指南](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)）。
- **受口令保护的密钥**：默认使用 Argon2id，在规定要求的场合使用 PBKDF2-HMAC-SHA-256（`--kdf pbkdf2`）；`noqtis passwd` 用于修改口令。
- **文本封装（armor）**：`sign -a` 和 `box -a` 将签名或封存文件写成文本（RFC 7468），便于粘贴到消息中。

## 数据来源

胶囊还可以在一份数据记录（`noqtis.data.json`）中说明其数据从何而来、是什么结构，封印会像覆盖其他文件一样覆盖这份记录：

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

数据层（`nqd.h`，`-lnqd`）是构建在公共 API 之上、位于核心之外的独立库；参见 `noqtis-data(1)` 和 `noqtis-data(5)`。

`noqtis seal --env` 还会把生成结果的机器信息（操作系统版本、软件包、内核设置、所选文件的哈希）记录为 `noqtis.env.json`，`noqtis check --env-diff` 则列出核验机器有哪些不同；参见 `noqtis-env(1)` 和 [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md)。

## GitHub Action

本仓库同时也是一个 GitHub Action（`action.yml`）：它从自身源码构建 `noqtis`（带缓存），将其放入 `PATH`，然后在 Linux、macOS 和 Windows runner 上对胶囊文件夹进行封存、核验或生成报告，或者检查其数据是否漂移、其来源是否有变化。

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

所有输入和输出（`ok`、`status`、`verified`、`changed`、`failed`、`report`、`json` 等）都在 [CI 指南](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md)中。

## 安装

通过软件包：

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

Java（JDK 22 或更高版本）从 Maven Central 获取 `io.github.rootcoder007:noqtis`；库就在 jar 包内。每个版本还提供 Linux、macOS 和 Windows 的归档，旁边附有独立的 `install.sh` 和 `install.ps1` 文件：脚本会下载合适的归档，检查后再安装。要从已有的归档安装，将其中的 `bin/`、`include/`、`lib/` 和 `share/` 复制到 `/usr/local` 等前缀目录即可。Fedora COPR 和 openSUSE Build Service 上提供 RPM 和 deb 包。

日后要更新该命令，运行 `noqtis update`：它会用 brew 升级 Homebrew 安装的副本，对其他打包副本说明其所属的包管理器，并将安装脚本安装的副本替换为最新版本，替换前对照已签名的 `SHA256SUMS` 进行检查。无法访问 GitHub 时，发布文件也可从 `https://noqtis.dev/rel` 获取（最新版本的每日副本）；`NOQTIS_BASE=https://noqtis.dev/rel` 可让安装脚本指向那里。

从本仓库：

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Alpine、Arch、Debian、Fedora、Gentoo、Homebrew、Void 和 Wolfi 的打包配方在 `packaging/` 中，其他软件集合（Nixpkgs、conda-forge、Conan、vcpkg、winget 等）的配方在 `packaging/community/` 中。AUR 上有该软件包。[安装页面](https://noqtis.dev/start/install/)列出了每个渠道及其状态。

<a id="build"></a>
## 构建

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` 跳过测试；`-DNQFREE=ON` 构建仅含算法的独立（freestanding）库（在任何优化级别下最多只需要 `memcpy`、`memmove`、`memset` 和 `strcmp`，CI 在 x86-64 和 arm64 上用 GCC 和 clang 检查这一点；Apple 的 clang 会为 macOS kext 额外引入 `bzero`；请用 `nqsetrng` 为它提供随机源，并为 Argon2id 用 `nqsetal` 提供分配器）。安装内容包括 `noqtis` 工具、`libnoqtis`、`noqtis.h`、`noqtis.pc`、一个 CMake 包和手册页（`-DNQMAN=OFF` 可跳过），以及数据层 `libnqd` 和 `nqd.h`（`-DNQDATA=OFF` 可跳过）。其他项目可通过 `pkg-config --cflags --libs noqtis`，或 `find_package(noqtis CONFIG)` 加 `target_link_libraries(... noqtis::noqtis)` 链接它。

用 C 完成同样的封存和核验（`cc prog.c $(pkg-config --cflags --libs noqtis)`）：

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

## 文档

- 网站：<https://noqtis.dev/>：入门、指南，[C](https://noqtis.dev/guides/c/)、[Python](https://noqtis.dev/guides/py/)、[JavaScript](https://noqtis.dev/guides/js/)、[R](https://noqtis.dev/guides/r/)、[Rust](https://noqtis.dev/guides/rust/)、[Go](https://noqtis.dev/guides/go/) 和 [Java](https://noqtis.dev/guides/java/) 教程，胶囊格式，C、Python、JavaScript、R、Rust、Go 和 Java 的 API 参考，命令行，以及[为什么现在就需要后量子来源证明](https://noqtis.dev/explain/why/)。
- 随库安装的手册页：`man noqtis`、`man noqtis-seal`、`man noqtis-inspect`、`man noqtis-timestamp`、`man nqsign`、`man noqtis-capsule`（源文件在 [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)）。
- 胶囊格式规范：[docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md)；数据记录格式：[docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md)。
- 该选择哪种密钥封装（结构化或无结构格、编码、混合方案），以及日后如何更换：[docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md)。
- 面向维护者和用户的后量子签名 apt 和 rpm 仓库，以及 apt、rpm 和 dnf 各版本如何处理它们：[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)。
- 磁盘和保险库加密、威胁模型（evil maid、bootkit、回滚），以及与仅用 TPM 的 BitLocker 的区别：[docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)。
- 可运行的示例：[docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/)，在 CI 中编译并运行。

## 贡献、安全、引用

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md)：构建、测试、提交风格和代码规则。所有人都遵守[行为准则](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md)。
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md)：私下报告漏洞。
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff)：如何引用 NOQTIS。

## 致谢

NOQTIS 实现的是已发布的标准，并对照他人的工作进行检查。

- 算法来自 NIST 的 FIPS 203 (ML-KEM)、FIPS 204 (ML-DSA) 和 FIPS 205 (SLH-DSA)，它们将 CRYSTALS-Kyber、CRYSTALS-Dilithium 和 SPHINCS+ 团队的设计标准化；HQC 来自其在 NIST 征集过程中的提交者；FrodoKEM 来自 FrodoKEM 团队，noqtis 与其参考实现的已知答案一致；X-Wing 来自 Connolly、Schwabe 和 Westerbaan；SHA-2 和 SHA-3（FIPS 180-4、FIPS 202）；以及 Ed25519（RFC 8032；Bernstein、Duif、Lange、Schwabe 和 Yang）。
- 测试向量来自 NIST 的 Automated Cryptographic Validation Protocol，以及 Project Wycheproof。
- 检查运行在 CBMC（有界证明）、Lean 4 和 Mathlib（算术证明）、dudect 和 Valgrind（时序）、libFuzzer 和 ClusterFuzzLite（模糊测试）以及 OpenSSL 3.5（相同输入下的一致性）之上。
- 时间戳和证据记录遵循 RFC 3161 和 RFC 4998。

也感谢付出时间的各位：CRAN 的 Uwe Ligges 及其同事；Jeroen Ooms，感谢 R-universe；在 rOpenSci 评审中的 Mark Padgham 和 Mauro Lepore，他们的评审和工具塑造了这里的检查；Fedora 社区，尤其是其系统管理员，感谢他们在 COPR 方面的帮助；回复并审阅了请求的 CRAN Task Views 和各发行版软件包集合的维护者；以及所有审阅过这项工作的人。

<a id="licence"></a>
## 许可证

可任选以下许可证之一：

- Apache License, Version 2.0，附 LLVM exception（[LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)），或
- MIT license（[LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) 或 <https://opensource.org/licenses/MIT>），

由你选择（SPDX：`MIT OR Apache-2.0 WITH LLVM-exception`）。

MIT 选项使 noqtis 能用于仅凭 Apache License 无法使用的场合：Linux 内核接受采用与 GPL 第 2 版兼容的许可证（其中包括 MIT）的代码，而不接受仅采用 Apache-2.0 的代码。闭源产品、其他内核和驱动程序可以使用两者中的任一许可证。内核构建（`-DNQKERN=ON`）将每个栈帧控制在 1 KiB 以内，并从调用方的分配器获取工作内存；[kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) 中有基于它构建的 Linux 模块、Windows 驱动程序库和 macOS kext。Linux 模块会将其签名算法（ML-DSA、SLH-DSA、Ed25519）以及 X25519/X448 注册到内核加密 API。

除非你明确另有声明，否则你有意提交以纳入本作品的任何贡献（按 Apache-2.0 许可证中的定义）均按上述方式双重许可，不附带任何额外条款或条件。

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
