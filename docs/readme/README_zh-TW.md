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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · **繁體中文** · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>本譯文可能落後於英文 README；以英文版為準。</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) 以後量子簽章封存某個結果背後的確切檔案，讓任何人日後都能離線查驗其中沒有任何變動——或精確看出哪裡變動了。**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![一分半鐘認識 NOQTIS：產生金鑰、固定表格的結構描述（schema）、封存資料夾、查驗它，修改一個檔案後查驗失敗，接著是一張不再符合其結構描述的表格；然後是封存給兩個人並簽章的報告、保存在金鑰庫中的金鑰、簽章郵件與 OpenPGP 簽章](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

封存後的資料夾（膠囊，capsule）帶有一份列出所有檔案的清單（manifest）以及對該清單的簽章，因此查驗能找出任何被修改、新增或刪除的檔案，並顯示是哪一把金鑰封存的。NOQTIS 是一個沒有任何相依套件的 C11 程式庫，外加一個命令列工具。它實作了 ML-DSA (FIPS 204)、SLH-DSA (FIPS 205)、ML-KEM (FIPS 203)、SHA-2 與 SHA-3，與 NIST 測試向量逐位元組一致，也實作了 HQC（實驗性，與其參考已知答案檔案一致）。對於建立在一般無結構晶格上的金鑰封裝，它提供 FrodoKEM（ISO/IEC 18033-2 Amd 2，全部十二組參數集，每一個參考已知答案），以及混合方案 X-Wing（X25519 加 ML-KEM-768）和 X25519 或 X448 加 FrodoKEM。[KEM 指南](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md)說明該選哪一個。它提供 Python、JavaScript、R、Rust、Go 與 Java 的繫結。

## 宣稱、測試與稽核的範圍

NOQTIS 中的密碼學實作是為本專案撰寫的自有 C 程式碼，不把工作交給 OpenSSL、liboqs 或任何其他程式庫。

每次 push 都會對每個演算法執行 NIST 的 ACVP 向量與 Project Wycheproof 的向量；數量列在[安全性頁面](https://noqtis.dev/security/#test-vectors)上，`ctest --test-dir build` 可在你的電腦上執行同樣的測試（見[建置](#build)）。與向量一致並不等於通過 FIPS 驗證：NOQTIS 沒有 CAVP 或 CMVP 證書。同一套 CI 也會在相同輸入上將 NOQTIS 與 OpenSSL 3.5 比較，針對 NOQTIS 簽章的軟體儲存庫直接執行 apt 與 dnf 本身（Ubuntu 24.04、Debian 12、13 與 sid，以及基於 rpm-sequoia 的 Fedora rpm；結果見 [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)），透過 `noqtis gpg` 對 git 提交與標籤簽章並驗證，並在全新的 runner 上第二次建置 Linux 發行封存檔，只要兩次建置相差一個位元組就判定失敗。

兩類證明涵蓋了部分程式碼。[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) 證明，處理不可信位元組的剖析器（DER、base64、JSON）對不超過指定大小的每一個輸入都不會越界，也絕不會溢位。[Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) 證明 C 程式碼所依賴的算術：約化、捨入、NTT 與編碼。兩者都不是對整個 C 程式的證明，各自的 README 寫明了證明止於何處。

目前還沒有專案之外的任何人稽核過這些程式碼。[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) 為獨立稽核劃定了第一個有限的範圍：金鑰檔案與封存紀錄的剖析、演算法識別以及格式錯誤的輸入，並要求公開方法、為每項發現提供重現案例。

如需私下回報漏洞，請參閱 [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md)。

## 防護措施

以下是 NOQTIS 預設會做、而 OpenSSL 4.1.1、wolfSSL 5.9.4 與 liboqs 0.16.0 不做的事，每一項都對照其原始碼確認過（[docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) 有完整表格及每個儲存格的出處；專案之外尚無人審閱過它）：

| 預設情況下 | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| ML-KEM 解封裝與 ML-DSA 簽章經過遮罩處理（一階） | 是 | 否 | 否 | 否 |
| 每個簽章在傳回前都經過驗證（故障檢查） | 是 | 否 | 可選擇啟用，部分 | 否 |
| CI 中的常數時間檢查（valgrind）與 dudect | 每次 push | valgrind 每天 | 未發現 | valgrind 每週 |
| 混合及三部分設定檔（profile）的 KEM 與簽章 | 是 | 用於 TLS 的混合 KEM | 用於 TLS 的混合 KEM | 否 |

防護是有時間代價的：在一台 x86-64 電腦上，在 0.3.0 引入更快的遮罩與向量程式碼之前，有遮罩的 ML-KEM-768 解封裝比沒有遮罩慢約 18 倍，有遮罩且經檢查的 ML-DSA-44 簽章比兩者皆無慢約 10 倍。[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) 說明了原因、此後的變化，以及如何取得與其他程式庫並列的表格；`noqtis speed` 可在你的電腦上量測 noqtis。liboqs 隨附的 ML-KEM 與 ML-DSA 程式碼擁有 NOQTIS 所沒有的機器檢驗證明（對其全部 C 程式碼使用 CBMC，對其組合語言使用 HOL Light）。

## API 與 ABI 穩定性

0.3.0 是第一個 C 介面意在長期維持不變的版本。從該版本起，`include/noqtis.h` 與 `include/nqd.h` 中的函式、型別與常數保持其意義，共享程式庫保持 soname `libnoqtis.so.0` 與符號版本 `NOQTIS_0`。以 0.3.0 建置的程式可在之後每個 0.x 版本上執行：後續版本只會擴充介面，不會移除或改變既有內容。CI 會將每次建置的 ABI 與上一個版本比較（libabigail 的 abidiff，`packaging/abi.sh`），遇到不相容的變更即失敗。0.3.0 寫出的檔案（膠囊、金鑰檔案、簽章）在後續版本中仍可讀取。

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## 安全保證

- 封印中列出的每個檔案都逐位元組存在於資料夾中：大小相同、SHA-256 相同、SHA3-256 相同（要在兩個摘要都不變的情況下修改檔案，需要同時在 SHA-256 與 SHA3-256 中找到碰撞）。
- 沒有檔案被新增、刪除或重新命名，也沒有混入任何連結或特殊檔案。
- 清單本身與秘密金鑰持有者所簽署的內容完全一致，所用簽章（ML-DSA 或 SLH-DSA）的設計目的是抵禦量子電腦的攻擊，而量子電腦能夠破解 RSA 與橢圓曲線簽章。
- 使用 `-p key.pub` 時，可確認封存者正是該金鑰；不使用 `-p` 時，只能確認*有人*封存了它（任何人都能製作一個不帶 `-p` 也能通過查驗的膠囊），報告會如實說明。
- NOQTIS 無法查驗的任何內容都算查驗失敗，絕不會悄悄通過。

它**不**證明結果是正確的，不證明何時封存（除非帶有時間戳記），也不證明金鑰屬於誰：參見[查驗能證明什麼](https://noqtis.dev/guides/others/)與[威脅模型](https://noqtis.dev/security/)。

## 設計原則

- **比憑證活得更久的證據**：`noqtis ers` 在封印旁保存一份 RFC 4998 證據紀錄（evidence record），並在時間戳記機構的憑證到期或雜湊演算法轉弱之前更新，使資料夾的封存時間在數十年內仍可證明。
- **一階遮罩**：ML-DSA 簽章、ML-KEM 與 HQC 解封裝（FrodoKEM 的解封裝是常數時間的，未做遮罩）、SLH-DSA 的秘密金鑰雜湊以及 Ed25519 簽章，都在金鑰的兩個隨機分量上運算，並在 CI 中以模擬的一階功耗分析（TVLA）檢查；尚未在硬體上做過任何量測。
- **簽章在發出前經過檢查**：使用第 2 版金鑰檔案時（`noqtis keygen` 與 `noqtis passwd` 自 0.3.0 起寫出此格式），簽章金鑰任一已儲存位元組中的單一故障，或簽章過程中被略過的單次檢查，都會以 NQEFLT 結束，不會發出任何簽章。不在此檢查範圍內的有：兩個協同故障、權杖上的金鑰、KEM 金鑰，以及第 1 版金鑰——其純隨機欄位仍可能產生有效簽章。
- **自我測試**：`noqtis selftest`（以及每個繫結中的 `nqselftest()`）針對每個演算法家族執行已知答案測試（SLH-DSA 僅測試其金鑰產生；`nqselftest(3)` 列出全部測試），耗時約十分之一秒。
- **不需要其他任何東西的 HTTPS**：`noqtis get` 與 `nqhreq`（除 JavaScript 外的每個繫結）使用程式庫自帶的 TLS 用戶端與系統的信任錨點（在 macOS 上為鑰匙圈的信任設定），透過 TLS 1.3 取得，對不支援它的伺服器則使用 TLS 1.2：不用 OpenSSL，不用 libcurl，整個請求只有一個截止時間，需要時可使用 http:// 代理伺服器（[它檢查什麼](https://noqtis.dev/security/)）。
- **用於其他協定的加密演算法與雜湊**：在 nonce 重複時仍保持安全的 AES-SIV (RFC 5297) 與 AES-GCM-SIV (RFC 8452)、ChaCha20 串流加密（RFC 8439，無鑑別）以及 KangarooTwelve (RFC 9861)，每一個都在所有繫結中提供，並對照其 RFC 檢查。
- **執行時選擇的向量程式碼**：在 x86-64 上，AVX2 路徑（ML-KEM 與 ML-DSA 轉換、Keccak、SHA-256、FrodoKEM、遮罩）與 SHA 延伸指令包含在每個建置中，處理器支援時即會使用；在 arm64 上則使用 SHA-256 指令。它們輸出與可攜 C 程式碼相同的位元組，測試會雙向檢查這一點；`NOQTIS_NOSIMD=1` 可將其關閉。
- **嵌入式**：`-DNQFREE=ON` 只建置演算法本身，用於韌體與核心：不需要作業系統，亂數由呼叫端提供，除 Argon2id 外不使用記憶體配置器，而 Argon2id 從呼叫端取得配置器（`nqsetal`）。

## 郵件、金鑰管理與硬體權杖

同樣的金鑰也能為人簽章與加密，所用格式是郵件與金鑰工具早已能讀取的：

- **多位收件人，並且簽章**：`noqtis box -p ann.pub -p bob.pub -s me` 將一個檔案同時封存給多個人，並由寄件者簽章；其中任何一人都能開啟。
- **金鑰庫**：`noqtis keys` 以他人的名字保存其公開金鑰，為其認證，並依電子郵件地址尋找金鑰。
- **S/MIME 與 CMS**：`noqtis cert` 為 noqtis 金鑰寫出 X.509 憑證，`noqtis smime` 使用 ML-DSA、SLH-DSA 與 ML-KEM 對郵件簽章與加密。
- **OpenPGP**：`noqtis pgp` 使用 RFC 9980 的後量子演算法產生第 6 版金鑰（RFC 9580），並以它們簽章、驗證、加密與解密。
- **簽章的軟體儲存庫、提交與發行版本**：`noqtis gpg` 與 `noqtis gpgv` 接受 git、apt 與 rpm 傳給 gpg 的命令列，並使用上述金鑰；`noqtis apt sign` 與 `noqtis rpm sign` 以兩把不同演算法家族的金鑰（ML-DSA-87+Ed448 與 SLH-DSA）為儲存庫簽章，`noqtis apt hook install` 讓 apt 檢查這些簽章（[指南](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)）。
- **權杖上的金鑰**：`noqtis token` 使用保存在 PKCS #11 權杖（智慧卡或硬體安全模組）上的金鑰進行簽章與解封裝，`noqtis seal --token` 以這樣的金鑰封存資料夾。
- **沒有可被重設之硬體計數器的磁碟與保險庫**：`noqtis vault` 把資料夾保存在一個加密檔案中，任何系統無需驅動程式即可開啟；`noqtis luks` 透過 cryptsetup 權杖外掛解鎖 LUKS2 磁碟區。兩者都透過 1 GiB 的 Argon2id 處理通行短語並結合每個已登錄的因素（FIDO2 hmac-secret、PKCS #11 金鑰、金鑰檔案）來開啟，絕不只依賴鎖定計數器，並配有後量子復原金鑰（`noqtis recovery`）；新通行短語會被評估強度，弱的會被拒絕（[指南](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)）。
- **受通行短語保護的金鑰**：預設使用 Argon2id，在規定要求的場合使用 PBKDF2-HMAC-SHA-256（`--kdf pbkdf2`）；`noqtis passwd` 用於變更通行短語。
- **文字封裝（armor）**：`sign -a` 與 `box -a` 將簽章或封存檔案寫成文字（RFC 7468），方便貼到訊息中。

## 資料來源

膠囊也可以在一份資料紀錄（`noqtis.data.json`）中說明其資料從何而來、是什麼結構，封印會像涵蓋其他檔案一樣涵蓋這份紀錄：

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

資料層（`nqd.h`，`-lnqd`）是建構在公開 API 之上、位於核心之外的獨立程式庫；參見 `noqtis-data(1)` 與 `noqtis-data(5)`。

`noqtis seal --env` 也會把產生結果的電腦資訊（作業系統版本、套件、核心設定、所選檔案的雜湊）記錄為 `noqtis.env.json`，`noqtis check --env-diff` 則列出查驗電腦有哪些不同；參見 `noqtis-env(1)` 與 [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md)。

## GitHub Action

本儲存庫同時也是一個 GitHub Action（`action.yml`）：它從自身原始碼建置 `noqtis`（有快取），將其放入 `PATH`，然後在 Linux、macOS 與 Windows runner 上對膠囊資料夾進行封存、查驗或產生報告，或檢查其資料是否漂移、其來源是否有變化。

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

所有輸入與輸出（`ok`、`status`、`verified`、`changed`、`failed`、`report`、`json` 等）都在 [CI 指南](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md)中。

## 安裝

透過套件：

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

Java（JDK 22 或更新版本）從 Maven Central 取得 `io.github.rootcoder007:noqtis`；程式庫就在 jar 檔內。每個版本也提供 Linux、macOS 與 Windows 的封存檔，旁邊附有獨立的 `install.sh` 與 `install.ps1` 檔案：指令碼會下載合適的封存檔，檢查後再安裝。若要從手邊已有的封存檔安裝，將其中的 `bin/`、`include/`、`lib/` 與 `share/` 複製到 `/usr/local` 等前綴目錄即可。Fedora COPR 與 openSUSE Build Service 上提供 RPM 與 deb 套件。

日後要更新這個命令，請執行 `noqtis update`：它會以 brew 升級 Homebrew 安裝的副本，對其他套件形式的副本說明其所屬的套件管理器，並將安裝指令碼安裝的副本換成最新版本，替換前對照已簽章的 `SHA256SUMS` 檢查。無法連上 GitHub 時，發行檔案也可從 `https://noqtis.dev/rel` 取得（最新版本的每日副本）；`NOQTIS_BASE=https://noqtis.dev/rel` 可讓安裝指令碼指向那裡。

從本儲存庫：

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Alpine、Arch、Debian、Fedora、Gentoo、Homebrew、Void 與 Wolfi 的打包配方在 `packaging/` 中，其他軟體集合（Nixpkgs、conda-forge、Conan、vcpkg、winget 等）的配方在 `packaging/community/` 中。AUR 上有此套件。[安裝頁面](https://noqtis.dev/start/install/)列出了每個管道及其狀態。

<a id="build"></a>
## 建置

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` 略過測試；`-DNQFREE=ON` 建置僅含演算法的獨立（freestanding）程式庫（在任何最佳化等級下最多只需要 `memcpy`、`memmove`、`memset` 與 `strcmp`，CI 在 x86-64 與 arm64 上以 GCC 與 clang 檢查這一點；Apple 的 clang 會為 macOS kext 另外加入 `bzero`；請以 `nqsetrng` 為它提供亂數來源，並為 Argon2id 以 `nqsetal` 提供配置器）。安裝內容包括 `noqtis` 工具、`libnoqtis`、`noqtis.h`、`noqtis.pc`、一個 CMake 套件與手冊頁（`-DNQMAN=OFF` 可略過），以及資料層 `libnqd` 與 `nqd.h`（`-DNQDATA=OFF` 可略過）。其他專案可透過 `pkg-config --cflags --libs noqtis`，或 `find_package(noqtis CONFIG)` 加 `target_link_libraries(... noqtis::noqtis)` 連結它。

以 C 完成同樣的封存與查驗（`cc prog.c $(pkg-config --cflags --libs noqtis)`）：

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

## 文件

- 網站：<https://noqtis.dev/>：入門、指南，[C](https://noqtis.dev/guides/c/)、[Python](https://noqtis.dev/guides/py/)、[JavaScript](https://noqtis.dev/guides/js/)、[R](https://noqtis.dev/guides/r/)、[Rust](https://noqtis.dev/guides/rust/)、[Go](https://noqtis.dev/guides/go/) 與 [Java](https://noqtis.dev/guides/java/) 教學，膠囊格式，C、Python、JavaScript、R、Rust、Go 與 Java 的 API 參考，命令列，以及[為什麼現在就需要後量子來源證明](https://noqtis.dev/explain/why/)。
- 隨程式庫安裝的手冊頁：`man noqtis`、`man noqtis-seal`、`man noqtis-inspect`、`man noqtis-timestamp`、`man nqsign`、`man noqtis-capsule`（原始檔在 [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)）。
- 膠囊格式規格：[docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md)；資料紀錄格式：[docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md)。
- 該選擇哪種金鑰封裝（結構化或無結構晶格、編碼、混合方案），以及日後如何更換：[docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md)。
- 給維護者與使用者的後量子簽章 apt 與 rpm 儲存庫，以及 apt、rpm 與 dnf 各版本如何處理它們：[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)。
- 磁碟與保險庫加密、威脅模型（evil maid、bootkit、回溯），以及與僅用 TPM 的 BitLocker 的差異：[docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)。
- 可執行的範例：[docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/)，在 CI 中編譯並執行。

## 貢獻、安全性、引用

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md)：建置、測試、提交風格與程式碼規則。所有人都遵守[行為準則](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md)。
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md)：私下回報漏洞。
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff)：如何引用 NOQTIS。

## 致謝

NOQTIS 實作的是已發布的標準，並對照他人的成果進行檢查。

- 演算法出自 NIST 的 FIPS 203 (ML-KEM)、FIPS 204 (ML-DSA) 與 FIPS 205 (SLH-DSA)，它們將 CRYSTALS-Kyber、CRYSTALS-Dilithium 與 SPHINCS+ 團隊的設計標準化；HQC 出自其在 NIST 徵選過程中的提交者；FrodoKEM 出自 FrodoKEM 團隊，noqtis 與其參考實作的已知答案一致；X-Wing 出自 Connolly、Schwabe 與 Westerbaan；SHA-2 與 SHA-3（FIPS 180-4、FIPS 202）；以及 Ed25519（RFC 8032；Bernstein、Duif、Lange、Schwabe 與 Yang）。
- 測試向量出自 NIST 的 Automated Cryptographic Validation Protocol，以及 Project Wycheproof。
- 檢查執行於 CBMC（有界證明）、Lean 4 與 Mathlib（算術證明）、dudect 與 Valgrind（時序）、libFuzzer 與 ClusterFuzzLite（模糊測試）以及 OpenSSL 3.5（相同輸入下的一致性）之上。
- 時間戳記與證據紀錄遵循 RFC 3161 與 RFC 4998。

也感謝付出時間的各位：CRAN 的 Uwe Ligges 及其同事；Jeroen Ooms，感謝 R-universe；在 rOpenSci 審查中的 Mark Padgham 與 Mauro Lepore，他們的審查與工具形塑了這裡的檢查；Fedora 社群，尤其是其系統管理員，感謝他們在 COPR 方面的協助；回覆並審閱了請求的 CRAN Task Views 與各發行版套件集合的維護者；以及所有審閱過這項工作的人。

<a id="licence"></a>
## 授權

可任選下列授權之一：

- Apache License, Version 2.0，附 LLVM exception（[LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)），或
- MIT license（[LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) 或 <https://opensource.org/licenses/MIT>），

由你選擇（SPDX：`MIT OR Apache-2.0 WITH LLVM-exception`）。

MIT 選項讓 noqtis 能用於僅憑 Apache License 無法使用的場合：Linux 核心接受採用與 GPL 第 2 版相容之授權（其中包括 MIT）的程式碼，而不接受僅採用 Apache-2.0 的程式碼。封閉原始碼產品、其他核心與驅動程式可以使用兩者中的任一授權。核心建置（`-DNQKERN=ON`）將每個堆疊框架控制在 1 KiB 以內，並從呼叫端的配置器取得工作記憶體；[kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) 中有以它為基礎建置的 Linux 模組、Windows 驅動程式程式庫與 macOS kext。Linux 模組會將其簽章演算法（ML-DSA、SLH-DSA、Ed25519）以及 X25519/X448 註冊到核心加密 API。

除非你明確另有聲明，否則你有意提交以納入本著作的任何貢獻（依 Apache-2.0 授權中的定義）均依上述方式雙重授權，不附帶任何額外條款或條件。

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
