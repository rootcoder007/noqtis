# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="Logo hexagonal do NOQTIS" />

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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · **Português (Brasil)** · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Esta tradução pode estar atrás do README em inglês; a versão em inglês é a que prevalece.</sub>

</div>

</div>

**O NOQTIS (nɑːktɪs) sela exatamente os arquivos por trás de um resultado com
uma assinatura pós-quântica, para que qualquer pessoa possa verificar depois,
offline, que nada mudou — ou ver exatamente o que mudou.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![O NOQTIS em um minuto e meio: criar uma chave, fixar o esquema de uma tabela, selar uma pasta, verificá-la, alterar um arquivo, a verificação falha, depois uma tabela que não se encaixa mais no seu esquema; em seguida o relatório selado para duas pessoas e assinado, uma chave guardada no repositório de chaves, e-mail assinado e uma assinatura OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Uma pasta selada (uma cápsula, em inglês capsule) traz um manifesto de
todos os arquivos e uma assinatura sobre ele, de modo que uma verificação
encontra qualquer arquivo que tenha sido alterado, adicionado ou removido, e
mostra qual chave a selou. O NOQTIS é uma única biblioteca C11 sem
dependências, e uma ferramenta de linha de comando. Ele implementa ML-DSA
(FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 e SHA-3, idênticos
byte a byte aos vetores de teste do NIST, e HQC (experimental, conforme seus
arquivos de respostas conhecidas de referência). Para encapsulamento de
chaves em reticulados simples, não estruturados, ele tem o FrodoKEM (ISO/IEC
18033-2 Amd 2, todos os doze conjuntos de parâmetros, todas as respostas
conhecidas de referência), e os híbridos X-Wing (X25519 com ML-KEM-768) e
X25519 ou X448 com FrodoKEM. O
[guia de KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) diz qual escolher. Ele tem
bindings para Python, JavaScript, R, Rust, Go e Java.

## O que é afirmado, testado e auditado

A criptografia do NOQTIS é seu próprio código C, escrito para este projeto.
Ele não repassa o trabalho ao OpenSSL, ao liboqs nem a nenhuma outra
biblioteca.

Cada push executa os vetores ACVP do NIST e os do Project Wycheproof contra
cada algoritmo; as contagens estão na
[página de segurança](https://noqtis.dev/security/#test-vectors), e
`ctest --test-dir build` executa os mesmos testes na sua máquina (veja
[Compilação](#build)). Corresponder aos vetores não é validação FIPS: o
NOQTIS não tem certificado CAVP nem CMVP. A mesma CI compara o NOQTIS com o
OpenSSL 3.5 nas mesmas entradas, executa o próprio apt e o próprio dnf contra
repositórios que o NOQTIS assinou (Ubuntu 24.04, Debian 12, 13 e sid, e o
rpm do Fedora sobre rpm-sequoia; os resultados estão em
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)),
assina e verifica commits e tags do git por meio de `noqtis gpg`, e compila
os arquivos de release para Linux uma segunda vez em um runner novo,
falhando se as duas compilações diferirem em um único byte.

Dois tipos de prova cobrem partes do código.
[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) mostra que os parsers de bytes não confiáveis
(DER, base64, JSON) permanecem dentro dos limites e nunca transbordam, para
toda entrada até um tamanho declarado. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) prova a
aritmética em que o C se apoia: as reduções, os arredondamentos, a NTT e as
codificações. Nenhum dos dois é uma prova do programa C inteiro, e cada
README diz onde suas provas terminam.

Ninguém de fora do projeto auditou o código ainda.
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) define um primeiro escopo,
delimitado, para uma auditoria independente: parsing de arquivos de chave e
de registros selados, identidade de algoritmos e entradas malformadas, com
um método publicado e um reprodutor para cada achado.

Para relatar uma vulnerabilidade de forma privada, veja
[SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Proteções

O que o NOQTIS faz por padrão e o OpenSSL 4.1.1, o wolfSSL 5.9.4 e o
liboqs 0.16.0 não fazem, cada item conferido nos códigos-fonte deles
([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) tem a tabela completa e de onde
vem cada célula; ninguém de fora do projeto a revisou):

| Por padrão | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Desencapsulamento ML-KEM e assinatura ML-DSA mascarados (primeira ordem) | sim | não | não | não |
| Toda assinatura verificada antes de ser devolvida (verificação de falhas, fault check) | sim | não | opcional, parcial | não |
| Verificação de tempo constante (valgrind) e dudect na CI | todo push | valgrind diário | não encontrado | valgrind semanal |
| KEMs e assinaturas híbridos e de perfil em três partes | sim | KEMs híbridos para TLS | KEMs híbridos para TLS | não |

As proteções custam tempo: em uma máquina x86-64, antes do mascaramento mais
rápido e do código vetorial da 0.3.0, o desencapsulamento ML-KEM-768
mascarado rodava cerca de 18 vezes mais devagar que o não mascarado, e a
assinatura ML-DSA-44 mascarada e verificada cerca de 10 vezes mais devagar
que sem nenhuma das duas.
[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) explica por quê, o que mudou desde então e
como obter a tabela ao lado de outras bibliotecas, e `noqtis speed` mede o
noqtis na sua máquina. O código ML-KEM e ML-DSA que o liboqs distribui tem
provas verificadas por máquina (CBMC sobre todo o seu C, HOL Light para o
seu assembly) que o NOQTIS não tem.

## Estabilidade de API e ABI

A 0.3.0 é o primeiro release cuja interface C foi feita para durar. A
partir dela, as funções, os tipos e as constantes de `include/noqtis.h` e
`include/nqd.h` mantêm seu significado, e a biblioteca compartilhada mantém
o soname `libnoqtis.so.0` e a versão de símbolos `NOQTIS_0`. Um programa
compilado contra a 0.3.0 roda com todo release 0.x posterior: os releases
posteriores acrescentam à interface e não removem nem alteram o que já está
nela. A CI compara a ABI de cada build com o último release (o abidiff do
libabigail, `packaging/abi.sh`) e falha em uma mudança incompatível.
Arquivos que a 0.3.0 grava (cápsulas, arquivos de chave, assinaturas)
continuam legíveis pelos releases posteriores.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Garantias de segurança

- Todo arquivo listado no selo está na pasta, byte a byte: mesmo tamanho,
  mesmo SHA-256 e mesmo SHA3-256 (alterar um arquivo sem alterar os dois
  resumos exigiria uma colisão no SHA-256 e no SHA3-256).
- Nenhum arquivo foi adicionado, removido ou renomeado, e nenhum link ou
  arquivo especial foi inserido às escondidas.
- A própria lista é exatamente o que o detentor da chave secreta assinou,
  com uma assinatura (ML-DSA ou SLH-DSA) projetada para resistir a ataques
  de computadores quânticos, que quebrariam assinaturas RSA e de curvas
  elípticas.
- Com `-p key.pub`, foi essa chave que a selou; sem `-p`, apenas que
  *alguém* a selou (qualquer pessoa pode criar uma cápsula que passa na
  verificação sem `-p`), e o relatório diz isso.
- Tudo o que o NOQTIS não consegue verificar é uma verificação com falha,
  nunca uma aprovação silenciosa.

Ele **não** prova que um resultado está correto, quando foi selado (a menos
que traga um carimbo de tempo) nem quem é o dono de uma chave: veja
[o que uma verificação prova](https://noqtis.dev/guides/others/)
e o [modelo de ameaças](https://noqtis.dev/security/).

## Princípios de projeto

- **Evidências que sobrevivem aos seus certificados**: `noqtis ers` mantém
  um registro de evidências RFC 4998 ao lado do selo, renovado antes que o
  certificado de uma autoridade de carimbo de tempo expire ou que um hash
  se enfraqueça, de modo que o momento em que uma pasta foi selada continua
  comprovável por décadas.
- **Mascaramento de primeira ordem**: a assinatura ML-DSA, o
  desencapsulamento ML-KEM e HQC (o do FrodoKEM é de tempo constante, não
  mascarado), o hash com chave secreta do SLH-DSA e a assinatura Ed25519
  operam sobre duas partes (shares) aleatórias da chave, verificadas por uma
  análise de potência de primeira ordem simulada (TVLA) na CI; nenhuma
  medição em hardware foi feita.
- **Assinaturas verificadas antes da liberação**: com um arquivo de chave
  da versão 2 (`noqtis keygen` e `noqtis passwd` a gravam desde a 0.3.0),
  uma única falha em qualquer byte armazenado de uma chave de assinatura,
  ou uma única verificação pulada durante a assinatura, termina em NQEFLT e
  nenhuma assinatura é liberada. Ficam fora dessa verificação duas falhas
  coordenadas, chaves em um token, chaves de KEM e chaves da versão 1, cujos
  campos apenas de aleatoriedade ainda podem dar uma assinatura válida.
- **Um autoteste**: `noqtis selftest` (e `nqselftest()` em todo binding)
  executa respostas conhecidas para cada família de algoritmos (o SLH-DSA
  apenas pela geração de chaves; `nqselftest(3)` lista os testes) em cerca
  de um décimo de segundo.
- **HTTPS sem mais nada**: `noqtis get` e `nqhreq` (em todo binding exceto
  JavaScript) buscam por TLS 1.3, ou TLS 1.2 para um servidor que não o
  tenha, com o cliente TLS da própria biblioteca e as âncoras de confiança
  do sistema (no macOS, as configurações de confiança do Keychain): sem
  OpenSSL, sem libcurl, um único prazo para a requisição inteira, um proxy
  http:// quando solicitado ([o que ele verifica](https://noqtis.dev/security/)).
- **Cifras e hashes para outros protocolos**: AES-SIV (RFC 5297) e
  AES-GCM-SIV (RFC 8452), que continuam seguros quando um nonce se repete,
  a cifra de fluxo ChaCha20 (RFC 8439, sem autenticação) e o KangarooTwelve
  (RFC 9861), cada um em todo binding e verificado contra sua RFC.
- **Código vetorial escolhido em tempo de execução**: em x86-64, caminhos
  AVX2 (transformadas de ML-KEM e ML-DSA, Keccak, SHA-256, FrodoKEM, o
  mascaramento) e as extensões SHA estão em todo build e são usados quando
  o processador os tem; em arm64, as instruções SHA-256. Eles produzem os
  mesmos bytes que o C portável, o que os testes verificam nos dois
  sentidos; `NOQTIS_NOSIMD=1` os desativa.
- **Embarcados**: `-DNQFREE=ON` compila apenas os algoritmos, para firmware
  e kernels: sem sistema operacional, aleatoriedade fornecida pelo chamador
  e nenhum alocador, exceto para o Argon2id, que recebe um do chamador
  (`nqsetal`).

## E-mail, gerenciamento de chaves e tokens de hardware

As mesmas chaves também assinam e cifram para pessoas, nos formatos que as
ferramentas de e-mail e de chaves já leem:

- **Vários destinatários, e assinado**: `noqtis box -p ann.pub -p bob.pub -s me`
  sela um arquivo para várias pessoas de uma vez, assinado pelo remetente;
  qualquer uma delas pode abri-lo.
- **Um repositório de chaves**: `noqtis keys` guarda as chaves públicas de
  outras pessoas sob seus nomes, certifica-as e encontra uma chave pelo seu
  endereço de e-mail.
- **S/MIME e CMS**: `noqtis cert` grava certificados X.509 para chaves do
  noqtis, e `noqtis smime` assina e cifra e-mails com ML-DSA, SLH-DSA e
  ML-KEM.
- **OpenPGP**: `noqtis pgp` cria chaves da versão 6 (RFC 9580) com os
  algoritmos pós-quânticos da RFC 9980, e
  assina, verifica, cifra e decifra com elas.
- **Repositórios, commits e releases assinados**: `noqtis gpg` e
  `noqtis gpgv` aceitam as linhas de comando que git, apt e rpm passam ao
  gpg, com essas chaves; `noqtis apt sign` e `noqtis rpm sign` assinam um
  repositório com duas chaves de famílias diferentes (ML-DSA-87+Ed448 e
  SLH-DSA), e `noqtis apt hook install` faz o apt verificá-las
  ([guia](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Chaves em um token**: `noqtis token` assina e desencapsula com chaves
  que permanecem em um token PKCS #11 (um smart card ou um módulo de
  segurança de hardware, HSM), e `noqtis seal --token` sela uma pasta com
  uma delas.
- **Discos e cofres sem um contador de hardware a ser zerado**:
  `noqtis vault` guarda pastas em um único arquivo cifrado que todo sistema
  abre sem driver, e `noqtis luks` desbloqueia volumes LUKS2 por meio de um
  plugin de token do cryptsetup. Ambos abrem com uma frase secreta via
  Argon2id a 1 GiB e com todo fator cadastrado (FIDO2 hmac-secret, uma
  chave PKCS #11, um arquivo de chave), nunca apenas por um contador de
  bloqueio, com uma chave de recuperação pós-quântica (`noqtis recovery`);
  novas frases secretas têm sua força estimada e as fracas são recusadas
  ([guia](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Chaves protegidas por frase secreta**: Argon2id por padrão, ou
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) onde as normas exigirem;
  `noqtis passwd` troca a frase secreta.
- **Armadura de texto (armor)**: `sign -a` e `box -a` gravam uma assinatura
  ou um arquivo selado como texto (RFC 7468), para colar em uma mensagem.

## Proveniência de dados

Uma cápsula também pode dizer de onde vieram seus dados e que formato eles
têm, em um registro de dados (`noqtis.data.json`) que o selo cobre como
qualquer outro arquivo:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

A camada de dados (`nqd.h`, `-lnqd`) é uma biblioteca separada na API
pública, fora do núcleo; veja `noqtis-data(1)` e
`noqtis-data(5)`.

`noqtis seal --env` também registra a máquina em que os resultados foram
gerados (versão do sistema, pacotes, configurações do kernel, hashes de
arquivos escolhidos) como `noqtis.env.json`, e `noqtis check --env-diff`
lista em que a máquina que verifica difere; veja `noqtis-env(1)` e
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

O repositório também é uma GitHub Action (`action.yml`): ela compila o
`noqtis` a partir do próprio código-fonte (com cache), coloca-o no `PATH`
e sela, verifica ou gera relatório sobre uma pasta de cápsula, ou verifica
se os dados dela derivaram e se as fontes dela mudaram, em runners Linux,
macOS e Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Todas as entradas e saídas (`ok`, `status`, `verified`, `changed`,
`failed`, `report`, `json`, ...) estão no [guia de CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Instalação

A partir de um pacote:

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

Java (JDK 22 ou posterior) obtém `io.github.rootcoder007:noqtis` do Maven
Central; a biblioteca está dentro do jar. Cada release também tem arquivos
compactados para Linux, macOS e Windows, com `install.sh` e `install.ps1`
como arquivos separados ao lado deles: os scripts baixam o arquivo certo,
verificam-no e o instalam. Para instalar a partir de um arquivo que você já
tem, copie seus `bin/`, `include/`, `lib/` e `share/` para um prefixo como
`/usr/local`. Há RPMs e debs no Fedora COPR e no openSUSE Build Service.

Para atualizar o comando depois, execute `noqtis update`: ele atualiza uma
cópia do Homebrew com o brew, informa o gerenciador de pacotes dono de
qualquer outra cópia empacotada, e substitui uma cópia feita pelos scripts
de instalação pelo release mais recente, verificado contra seu `SHA256SUMS`
assinado. Quando o GitHub não pode ser acessado, os arquivos do release
também são servidos em `https://noqtis.dev/rel` (uma cópia diária do
release mais recente); `NOQTIS_BASE=https://noqtis.dev/rel`
aponta os scripts de instalação para lá.

A partir deste repositório:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

As receitas para Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void e
Wolfi estão em `packaging/`, e as de outras coleções (Nixpkgs, conda-forge,
Conan, vcpkg, winget e outras) em `packaging/community/`. O AUR tem o
pacote. A [página de instalação](https://noqtis.dev/start/install/) lista
todos os canais com seu status.

<a id="build"></a>
## Compilação

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` pula os testes; `-DNQFREE=ON` compila a biblioteca
freestanding, apenas com os algoritmos (ela precisa no máximo de `memcpy`,
`memmove`, `memset` e `strcmp`, em todo nível de otimização, o que a CI
verifica com GCC e clang em x86-64 e arm64; o clang da Apple acrescenta
`bzero` para uma kext do macOS; forneça a ela uma fonte de aleatoriedade com
`nqsetrng` e, para o Argon2id, um alocador com `nqsetal`). A instalação
fornece a ferramenta `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, um
pacote CMake e as páginas de manual (`-DNQMAN=OFF` as pula), e a camada de
dados `libnqd` e `nqd.h` (`-DNQDATA=OFF` as pula). Outros projetos compilam
com ela usando `pkg-config --cflags --libs noqtis` ou
`find_package(noqtis CONFIG)` e `target_link_libraries(... noqtis::noqtis)`.

A mesma selagem e verificação a partir de C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Documentação

- O site: <https://noqtis.dev/>: primeiros passos, guias, um tutorial para
  [C](https://noqtis.dev/guides/c/),
  [Python](https://noqtis.dev/guides/py/),
  [JavaScript](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rust](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/) e
  [Java](https://noqtis.dev/guides/java/), o formato da cápsula,
  as referências de API para C, Python, JavaScript, R, Rust, Go e Java, a
  linha de comando, e
  [por que proveniência pós-quântica agora](https://noqtis.dev/explain/why/).
- Páginas de manual, instaladas com a biblioteca: `man noqtis`,
  `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (fontes em [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- A especificação do formato da cápsula:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); o formato do registro de
  dados: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Qual encapsulamento de chaves escolher (reticulados estruturados ou não
  estruturados, códigos, híbridos), e como trocá-lo depois:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Repositórios apt e rpm com assinatura pós-quântica, para mantenedores e
  usuários, com o que cada release do apt, do rpm e do dnf faz com eles:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Cifragem de disco e de cofre, o modelo de ameaças (evil maid, bootkits,
  rollback) e em que ele difere de um BitLocker apenas com TPM:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Exemplos executáveis: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), compilados e
  executados na CI.

## Contribuição, segurança, citação

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): compilação, testes, estilo de commits
  e as regras para o código. Todos seguem o
  [Código de Conduta](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): relate uma vulnerabilidade de forma privada.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): como citar o NOQTIS.

## Agradecimentos

O NOQTIS implementa padrões publicados e é verificado contra o trabalho de
outras pessoas.

- Os algoritmos são os das FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) e FIPS 205
  (SLH-DSA) do NIST, que padronizam os projetos das equipes
  CRYSTALS-Kyber, CRYSTALS-Dilithium e SPHINCS+; o HQC, de seus autores na
  submissão ao processo do NIST; o FrodoKEM, da equipe FrodoKEM, cujas
  respostas conhecidas da implementação de referência o noqtis reproduz; o
  X-Wing, de Connolly, Schwabe e Westerbaan; SHA-2 e SHA-3 (FIPS 180-4,
  FIPS 202); e o Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe e
  Yang).
- Os vetores de teste são os do NIST, do Automated Cryptographic Validation
  Protocol, e os do Project Wycheproof.
- As verificações rodam sobre CBMC (provas limitadas), Lean 4 e Mathlib
  (provas da aritmética), dudect e Valgrind (tempo), libFuzzer e
  ClusterFuzzLite (fuzzing) e OpenSSL 3.5 (concordância nas mesmas
  entradas).
- Carimbos de tempo e registros de evidências seguem as RFC 3161 e
  RFC 4998.

Obrigado, também, às pessoas que dedicaram seu tempo: Uwe Ligges e seus
colegas do CRAN; Jeroen Ooms, pelo R-universe; Mark Padgham e Mauro
Lepore, na revisão da rOpenSci, cujas revisões e ferramentas moldaram as
verificações daqui; à comunidade Fedora, e especialmente aos seus
administradores de sistemas, pela ajuda com o COPR; aos mantenedores das
CRAN Task Views e das coleções de pacotes das distribuições, que
responderam e revisaram os pedidos; e a todos que revisaram este trabalho.

## Licença

Licenciado sob qualquer uma das licenças a seguir:

- a Apache License, Version 2.0, com a exceção LLVM (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), ou
- a licença MIT ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) ou
  <https://opensource.org/licenses/MIT>),

à sua escolha (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

A opção MIT torna o noqtis utilizável onde a Apache License sozinha não é:
o kernel Linux aceita código sob licenças compatíveis com a GPL versão 2,
entre elas a MIT, e não sob a Apache-2.0 sozinha. Produtos fechados, outros
kernels e drivers podem usar qualquer uma das licenças. O build para kernel
(`-DNQKERN=ON`) mantém cada quadro de pilha dentro de 1 KiB e obtém sua
memória de trabalho do alocador do chamador; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) tem um
módulo Linux, uma biblioteca para drivers Windows e uma kext do macOS
construídos sobre ele. O módulo para Linux registra suas assinaturas (ML-DSA, SLH-DSA, Ed25519) e X25519/X448 na API criptográfica do kernel.

Salvo declaração explícita em contrário, qualquer contribuição submetida
intencionalmente por você para inclusão no trabalho, conforme definido na
licença Apache-2.0, será licenciada duplamente como acima, sem quaisquer
termos ou condições adicionais.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
