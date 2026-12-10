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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · **日本語** · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>この翻訳は英語版 README より古い場合があります。正本は英語版です。</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) は、ある結果の裏付けとなるファイルそのものを耐量子（ポスト量子）署名で封印します。これにより誰でも後から、オフラインで、何も変わっていないことを確かめられます。変わっていれば、何が変わったのかを正確に確認できます。**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![1 分半でわかる NOQTIS：鍵を作り、表のスキーマを固定し、フォルダーを封印して検査する。ファイルを 1 つ変更すると検査は失敗し、次にスキーマに合わなくなった表を示す。続いて 2 人宛てに封印・署名したレポート、鍵ストアに保管した鍵、署名付きメール、OpenPGP 署名](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

封印されたフォルダー（カプセル、capsule）は、全ファイルのマニフェストとそれに対する署名を持ちます。そのため検査は、変更・追加・削除されたファイルをすべて見つけ、どの鍵で封印されたかを示します。NOQTIS は依存関係のない単一の C11 ライブラリとコマンドラインツールです。ML-DSA (FIPS 204)、SLH-DSA (FIPS 205)、ML-KEM (FIPS 203)、SHA-2、SHA-3 を NIST のテストベクトルとバイト単位で一致する形で実装し、さらに HQC（実験的、参照実装の既知解答ファイルと一致）を実装しています。構造を持たない素の格子による鍵カプセル化には FrodoKEM（ISO/IEC 18033-2 Amd 2、12 個のパラメーターセットすべて、参照実装のすべての既知解答）を備え、ハイブリッド方式として X-Wing（X25519 と ML-KEM-768）および X25519 または X448 と FrodoKEM の組み合わせを備えます。どれを選ぶべきかは [KEM ガイド](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) にあります。Python、JavaScript、R、Rust、Go、Java のバインディングがあります。

## 主張・テスト・監査の範囲

NOQTIS の暗号処理は、このプロジェクトのために書かれた独自の C コードです。OpenSSL や liboqs、その他のライブラリに処理を委ねることはありません。

push のたびに、NIST の ACVP ベクトルと Project Wycheproof のベクトルを各アルゴリズムに対して実行します。件数は[セキュリティのページ](https://noqtis.dev/security/#test-vectors)にあり、`ctest --test-dir build` で同じテストを手元のマシンで実行できます（[ビルド](#build)を参照）。ベクトルとの一致は FIPS 認証ではありません。NOQTIS は CAVP 証明書も CMVP 証明書も持っていません。同じ CI では、同一の入力に対して NOQTIS を OpenSSL 3.5 と比較し、NOQTIS が署名したリポジトリに対して apt と dnf そのものを実行し（Ubuntu 24.04、Debian 12、13、sid、および rpm-sequoia 上の Fedora の rpm。結果は [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did) にあります）、`noqtis gpg` を通じて git のコミットとタグに署名・検証し、Linux 向けリリースアーカイブを新しいランナー上でもう一度ビルドして、2 つのビルドが 1 バイトでも異なれば失敗とします。

コードの一部は 2 種類の証明でカバーされています。[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) は、信頼できないバイト列のパーサー（DER、base64、JSON）が、指定サイズまでのあらゆる入力について境界内にとどまり、決してオーバーフローしないことを示します。[Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) は、C コードが依拠する算術（剰余還元、丸め、NTT、エンコード）を証明します。どちらも C プログラム全体の証明ではなく、各 README に証明の及ぶ範囲が書かれています。

プロジェクト外の第三者による監査はまだ行われていません。[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) は、独立監査の最初の限定的な範囲として、鍵ファイルと封印済みレコードの解析、アルゴリズムの識別、不正な形式の入力を定め、公開された手法と、すべての指摘に対する再現手順を求めています。

脆弱性を非公開で報告するには [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md) を参照してください。

## 保護機能

NOQTIS がデフォルトで行い、OpenSSL 4.1.1、wolfSSL 5.9.4、liboqs 0.16.0 が行わないこと。いずれもそれぞれのソースで確認済みです（[docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) に表の全体と各セルの根拠があります。プロジェクト外の第三者によるレビューは受けていません）。

| デフォルトで | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| ML-KEM のカプセル解除と ML-DSA の署名をマスキング（1 次） | はい | いいえ | いいえ | いいえ |
| すべての署名を返す前に検証（フォールト検査） | はい | いいえ | オプトイン、部分的 | いいえ |
| CI での定数時間チェック（valgrind）と dudect | push ごと | valgrind 毎日 | 見当たらず | valgrind 毎週 |
| ハイブリッドおよび 3 要素プロファイルの KEM と署名 | はい | TLS 用ハイブリッド KEM | TLS 用ハイブリッド KEM | いいえ |

保護機能には時間のコストがあります。ある x86-64 マシンで、0.3.0 の高速化されたマスキングとベクトルコードより前の時点では、マスキングした ML-KEM-768 のカプセル解除はマスキングなしの約 18 倍遅く、マスキングと検査を行う ML-DSA-44 の署名はどちらも行わない場合の約 10 倍遅くなっていました。[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) には、その理由、その後に変わったこと、ほかのライブラリと並べた表の取得方法が書かれており、`noqtis speed` で手元のマシンでの noqtis を計測できます。liboqs が提供する ML-KEM と ML-DSA のコードには、NOQTIS にはない機械検証された証明（C コード全体に対する CBMC、アセンブリに対する HOL Light）があります。

## API と ABI の安定性

0.3.0 は、C インターフェースが長く維持されることを意図した最初のリリースです。これ以降、`include/noqtis.h` と `include/nqd.h` の関数・型・定数は意味を保ち、共有ライブラリは soname `libnoqtis.so.0` とシンボルバージョン `NOQTIS_0` を保ちます。0.3.0 に対してビルドしたプログラムは、それ以降のすべての 0.x リリースで動作します。後続のリリースはインターフェースに追加を行い、既存のものを削除・変更しません。CI は各ビルドの ABI を直前のリリースと比較し（libabigail の abidiff、`packaging/abi.sh`）、互換性のない変更があれば失敗します。0.3.0 が書き出すファイル（カプセル、鍵ファイル、署名）は、以降のリリースでも読めます。

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## セキュリティ上の保証

- 封印に記載されたすべてのファイルがフォルダー内にバイト単位で存在すること：サイズ、SHA-256、SHA3-256 がすべて同じであること（両方のダイジェストを変えずにファイルを変更するには、SHA-256 と SHA3-256 の両方で衝突が必要になります）。
- ファイルの追加・削除・名前変更がなく、リンクや特殊ファイルが紛れ込んでいないこと。
- リスト自体が、秘密鍵の保有者が署名したものと完全に同一であること。署名（ML-DSA または SLH-DSA）は、RSA や楕円曲線の署名を破りうる量子コンピューターによる攻撃に耐えるよう設計されています。
- `-p key.pub` を指定すれば、その鍵で封印されたこと。`-p` がなければ、*誰か* が封印したことだけ（`-p` なしで検査に通るカプセルは誰でも作れます）であり、レポートにもそう書かれます。
- NOQTIS が検査できないものはすべて検査失敗とし、黙って合格にすることは決してありません。

結果が正しいこと、いつ封印されたか（タイムスタンプが付いていない限り）、鍵の所有者が誰かは証明**しません**。[検査で証明されること](https://noqtis.dev/guides/others/)と[脅威モデル](https://noqtis.dev/security/)を参照してください。

## 設計方針

- **証明書より長く残る証拠**：`noqtis ers` は封印の横に RFC 4998 の証拠レコード（evidence record）を保持し、タイムスタンプ局の証明書が失効する前やハッシュが弱くなる前に更新します。これにより、フォルダーがいつ封印されたかを数十年にわたって証明し続けられます。
- **1 次マスキング**：ML-DSA の署名、ML-KEM と HQC のカプセル解除（FrodoKEM のものは定数時間であり、マスキングはしていません）、SLH-DSA の秘密鍵付きハッシュ、Ed25519 の署名は、鍵を 2 つのランダムなシェアに分けて処理し、CI でシミュレーションによる 1 次の電力解析（TVLA）で検査しています。実機での測定は行っていません。
- **公開前に検査される署名**：バージョン 2 の鍵ファイル（`noqtis keygen` と `noqtis passwd` が 0.3.0 から書き出す形式）では、署名鍵の保存済みバイトのどこか 1 か所のフォールト、または署名中の検査の 1 回の飛ばしは NQEFLT となり、署名は出力されません。この検査の対象外は、2 つの協調したフォールト、トークン上の鍵、KEM 鍵、そしてバージョン 1 の鍵です。バージョン 1 の鍵は、乱数のみからなるフィールドからでも有効な署名が得られる可能性があります。
- **セルフテスト**：`noqtis selftest`（および各バインディングの `nqselftest()`）は、すべてのアルゴリズムファミリーの既知解答テスト（SLH-DSA は鍵生成のみ。テストの一覧は `nqselftest(3)`）を約 0.1 秒で実行します。
- **ほかに何も要らない HTTPS**：`noqtis get` と `nqhreq`（JavaScript を除く各バインディング）は、ライブラリ独自の TLS クライアントとシステムのトラストアンカー（macOS ではキーチェーンの信頼設定）を用いて、TLS 1.3、またはそれに対応しないサーバーには TLS 1.2 で取得します。OpenSSL も libcurl も使わず、リクエスト全体に 1 つの期限を設け、要求があれば http:// プロキシを使います（[何を検査するか](https://noqtis.dev/security/)）。
- **ほかのプロトコル向けの暗号とハッシュ**：nonce が繰り返されても安全性を保つ AES-SIV (RFC 5297) と AES-GCM-SIV (RFC 8452)、ストリーム暗号 ChaCha20（RFC 8439、認証なし）、KangarooTwelve (RFC 9861)。いずれも各バインディングにあり、それぞれの RFC に照らして検査されています。
- **実行時に選ばれるベクトルコード**：x86-64 では、AVX2 の経路（ML-KEM と ML-DSA の変換、Keccak、SHA-256、FrodoKEM、マスキング）と SHA 拡張命令がすべてのビルドに含まれ、プロセッサーが対応していれば使われます。arm64 では SHA-256 命令です。これらは移植可能な C と同じバイト列を出力し、テストで双方向に確認しています。`NOQTIS_NOSIMD=1` で無効にできます。
- **組み込み**：`-DNQFREE=ON` はファームウェアやカーネル向けにアルゴリズムだけをビルドします。OS は不要で、乱数は呼び出し側が与え、Argon2id 以外ではメモリアロケーターを使いません。Argon2id は呼び出し側からアロケーターを受け取ります（`nqsetal`）。

## メール、鍵管理、ハードウェアトークン

同じ鍵は、メールや鍵管理ツールがすでに読める形式で、人のための署名と暗号化にも使えます。

- **複数の受信者、署名付き**：`noqtis box -p ann.pub -p bob.pub -s me` は、送信者の署名付きでファイルを複数の人に同時に封印します。そのうちの誰でも開けます。
- **鍵ストア**：`noqtis keys` は他の人の公開鍵をその名前で保管し、認証し、メールアドレスから鍵を見つけます。
- **S/MIME と CMS**：`noqtis cert` は noqtis の鍵用の X.509 証明書を書き出し、`noqtis smime` は ML-DSA、SLH-DSA、ML-KEM でメールに署名し、暗号化します。
- **OpenPGP**：`noqtis pgp` は RFC 9980 の耐量子アルゴリズムを用いたバージョン 6 の鍵（RFC 9580）を作り、それで署名・検証・暗号化・復号を行います。
- **署名付きのリポジトリ、コミット、リリース**：`noqtis gpg` と `noqtis gpgv` は、git、apt、rpm が gpg に渡すコマンドラインを、これらの鍵で受け付けます。`noqtis apt sign` と `noqtis rpm sign` は異なるファミリーの 2 つの鍵（ML-DSA-87+Ed448 と SLH-DSA）でリポジトリに署名し、`noqtis apt hook install` で apt にそれを検査させます（[ガイド](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)）。
- **トークン上の鍵**：`noqtis token` は PKCS #11 トークン（スマートカードやハードウェアセキュリティモジュール）上にとどまる鍵で署名とカプセル解除を行い、`noqtis seal --token` はその鍵でフォルダーを封印します。
- **リセットされるハードウェアカウンターに頼らないディスクと保管庫**：`noqtis vault` はフォルダーを 1 つの暗号化ファイルに保管し、どのシステムでもドライバーなしで開けます。`noqtis luks` は cryptsetup のトークンプラグインを通じて LUKS2 ボリュームのロックを解除します。どちらも 1 GiB の Argon2id を通したパスフレーズと、登録済みのすべての要素（FIDO2 hmac-secret、PKCS #11 鍵、鍵ファイル）で開き、ロックアウトカウンターだけに頼ることはありません。耐量子の回復鍵（`noqtis recovery`）もあります。新しいパスフレーズは強度が推定され、弱いものは拒否されます（[ガイド](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)）。
- **パスフレーズで保護された鍵**：デフォルトは Argon2id、規則で求められる場合は PBKDF2-HMAC-SHA-256（`--kdf pbkdf2`）。`noqtis passwd` でパスフレーズを変更できます。
- **テキスト形式（armor）**：`sign -a` と `box -a` は、署名や封印済みファイルをメッセージに貼り付けられるテキスト（RFC 7468）として書き出します。

## データの来歴

カプセルは、データの出所と形をデータレコード（`noqtis.data.json`）に記録することもできます。封印はほかのファイルと同様にこれもカバーします。

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

データ層（`nqd.h`、`-lnqd`）は、公開 API の上に作られたコア外の独立したライブラリです。`noqtis-data(1)` と `noqtis-data(5)` を参照してください。

`noqtis seal --env` は、結果を作ったマシン（OS リリース、パッケージ、カーネル設定、選んだファイルのハッシュ）も `noqtis.env.json` として記録し、`noqtis check --env-diff` は検査するマシンとの違いを一覧にします。`noqtis-env(1)` と [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md) を参照してください。

## GitHub Action

このリポジトリは GitHub Action（`action.yml`）でもあります。自身のソースから `noqtis` をビルドし（キャッシュあり）、`PATH` に置き、Linux、macOS、Windows のランナー上でカプセルフォルダーの封印・検査・レポートを行うか、データのドリフトとソースの変更を検査します。

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

すべての入力と出力（`ok`、`status`、`verified`、`changed`、`failed`、`report`、`json` など）は [CI ガイド](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md) にあります。

## インストール

パッケージから：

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

Java（JDK 22 以降）は Maven Central から `io.github.rootcoder007:noqtis` を取得します。ライブラリは jar に含まれています。各リリースには Linux、macOS、Windows 向けのアーカイブもあり、その横に `install.sh` と `install.ps1` が別ファイルとして置かれています。スクリプトは適切なアーカイブをダウンロードし、検査してからインストールします。手元にあるアーカイブからインストールするには、その `bin/`、`include/`、`lib/`、`share/` を `/usr/local` などのプレフィックスにコピーしてください。Fedora COPR と openSUSE Build Service に RPM と deb があります。

後からコマンドを更新するには `noqtis update` を実行します。Homebrew のコピーは brew でアップグレードし、ほかのパッケージ版はそれを管理するパッケージマネージャーの名前を示し、インストールスクリプトで入れたコピーは、署名付きの `SHA256SUMS` で検査した最新リリースに置き換えます。GitHub に接続できない場合、リリースファイルは `https://noqtis.dev/rel`（最新リリースの日次コピー）からも配布されており、`NOQTIS_BASE=https://noqtis.dev/rel` でインストールスクリプトの取得先をそこに向けられます。

このリポジトリから：

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Alpine、Arch、Debian、Fedora、Gentoo、Homebrew、Void、Wolfi のレシピは `packaging/` に、ほかのコレクション（Nixpkgs、conda-forge、Conan、vcpkg、winget など）のレシピは `packaging/community/` にあります。AUR にもパッケージがあります。[インストールのページ](https://noqtis.dev/start/install/)に、すべての配布経路とその状況が載っています。

<a id="build"></a>
## ビルド

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` でテストを省略し、`-DNQFREE=ON` でアルゴリズムのみのフリースタンディング（freestanding）なライブラリをビルドします（必要なのは多くとも `memcpy`、`memmove`、`memset`、`strcmp` だけで、どの最適化レベルでもそうであることを CI が x86-64 と arm64 上の GCC と clang で確認しています。Apple の clang は macOS の kext 向けに `bzero` を加えます。乱数源は `nqsetrng` で、Argon2id 用のアロケーターは `nqsetal` で与えてください）。インストールされるのは、`noqtis` ツール、`libnoqtis`、`noqtis.h`、`noqtis.pc`、CMake パッケージ、マニュアルページ（`-DNQMAN=OFF` で省略）、そしてデータ層の `libnqd` と `nqd.h`（`-DNQDATA=OFF` で省略）です。ほかのプロジェクトは `pkg-config --cflags --libs noqtis`、または `find_package(noqtis CONFIG)` と `target_link_libraries(... noqtis::noqtis)` でこれに対してビルドできます。

同じ封印と検査を C から行う例（`cc prog.c $(pkg-config --cflags --libs noqtis)`）：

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

## ドキュメント

- サイト：<https://noqtis.dev/>。入門、ガイド、[C](https://noqtis.dev/guides/c/)・[Python](https://noqtis.dev/guides/py/)・[JavaScript](https://noqtis.dev/guides/js/)・[R](https://noqtis.dev/guides/r/)・[Rust](https://noqtis.dev/guides/rust/)・[Go](https://noqtis.dev/guides/go/)・[Java](https://noqtis.dev/guides/java/) のチュートリアル、カプセル形式、C・Python・JavaScript・R・Rust・Go・Java の API リファレンス、コマンドライン、そして[なぜ今、耐量子の来歴証明なのか](https://noqtis.dev/explain/why/)。
- ライブラリと一緒にインストールされるマニュアルページ：`man noqtis`、`man noqtis-seal`、`man noqtis-inspect`、`man noqtis-timestamp`、`man nqsign`、`man noqtis-capsule`（ソースは [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)）。
- カプセル形式の仕様：[docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md)。データレコードの形式：[docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md)。
- どの鍵カプセル化を選ぶか（構造化格子か非構造化格子か、符号、ハイブリッド）と、後からの切り替え方：[docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md)。
- 耐量子署名付きの apt と rpm のリポジトリ。メンテナーと利用者向けで、apt、rpm、dnf の各リリースがそれをどう扱うかを含みます：[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)。
- ディスクと保管庫の暗号化、脅威モデル（evil maid、ブートキット、ロールバック）、TPM のみの BitLocker との違い：[docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)。
- 実行できるサンプル：[docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/)。CI でコンパイルして実行しています。

## 貢献、セキュリティ、引用

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md)：ビルド、テスト、コミットのスタイル、コードの規則。全員が[行動規範](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md)に従います。
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md)：脆弱性の非公開報告。
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff)：NOQTIS の引用方法。

## 謝辞

NOQTIS は公開された標準を実装し、他の人々の成果に照らして検査されています。

- アルゴリズムは NIST の FIPS 203 (ML-KEM)、FIPS 204 (ML-DSA)、FIPS 205 (SLH-DSA) によるもので、これらは CRYSTALS-Kyber、CRYSTALS-Dilithium、SPHINCS+ の各チームの設計を標準化したものです。HQC は NIST の選定プロセスへの提案者によるもの、FrodoKEM は FrodoKEM チームによるもので、noqtis はその参照実装の既知解答と一致します。X-Wing は Connolly、Schwabe、Westerbaan によるもの、SHA-2 と SHA-3（FIPS 180-4、FIPS 202）、そして Ed25519（RFC 8032。Bernstein、Duif、Lange、Schwabe、Yang）です。
- テストベクトルは、NIST の Automated Cryptographic Validation Protocol によるものと、Project Wycheproof によるものです。
- 検査には、CBMC（有界証明）、Lean 4 と Mathlib（算術の証明）、dudect と Valgrind（タイミング）、libFuzzer と ClusterFuzzLite（ファジング）、OpenSSL 3.5（同一入力での一致）を使っています。
- タイムスタンプと証拠レコードは RFC 3161 と RFC 4998 に従います。

時間を割いてくださった方々にも感謝します。CRAN の Uwe Ligges 氏と同僚の皆さん。R-universe の Jeroen Ooms 氏。rOpenSci のレビューで、そのレビューとツールがここでの検査の形を決めた Mark Padgham 氏と Mauro Lepore 氏。COPR について助けてくださった Fedora コミュニティ、とりわけそのシステム管理者の皆さん。依頼に応え、審査してくださった CRAN Task Views と各ディストリビューションのパッケージコレクションのメンテナーの皆さん。そしてこの成果をレビューしてくださったすべての方々。

<a id="licence"></a>
## ライセンス

次のいずれかのライセンスで提供されます。

- Apache License, Version 2.0（LLVM exception 付き）（[LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)）、または
- MIT license（[LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) または <https://opensource.org/licenses/MIT>）

どちらを選ぶかは利用者の任意です（SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`）。

MIT の選択肢があることで、Apache License だけでは使えない場面でも noqtis を使えます。Linux カーネルは GPL バージョン 2 と互換性のあるライセンス（MIT を含む）のコードを受け入れますが、Apache-2.0 のみのコードは受け入れません。クローズドな製品、ほかのカーネル、ドライバーはどちらのライセンスでも使えます。カーネル向けビルド（`-DNQKERN=ON`）はすべてのスタックフレームを 1 KiB 以内に収め、作業用メモリを呼び出し側のアロケーターから得ます。[kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) には、これを基にした Linux モジュール、Windows ドライバー用ライブラリ、macOS の kext があります。Linux モジュールは署名（ML-DSA、SLH-DSA、Ed25519）と X25519/X448 をカーネルの暗号 API に登録します。

明示的に別段の表明をしない限り、Apache-2.0 ライセンスの定義に従ってあなたが本著作物に含めることを意図して提出したすべての貢献は、追加の条項や条件なしに、上記のとおりデュアルライセンスとなります。

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
