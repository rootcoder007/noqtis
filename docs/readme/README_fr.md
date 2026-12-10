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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · **Français** · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Cette traduction peut être en retard sur le README anglais ; la version anglaise fait foi.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) scelle les fichiers exacts qui sous-tendent un résultat avec une signature post-quantique, afin que chacun puisse vérifier plus tard, hors ligne, que rien n’a changé — ou voir exactement ce qui a changé.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS en une minute et demie : créer une clé, fixer le schéma d’une table, sceller un dossier, le vérifier, modifier un fichier, la vérification échoue, puis une table qui ne correspond plus à son schéma ; ensuite le rapport scellé pour deux personnes et signé, une clé conservée dans le magasin de clés, un courriel signé et une signature OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Un dossier scellé (une capsule) porte un manifeste de tous ses fichiers et une signature sur ce manifeste, si bien qu’une vérification repère tout fichier modifié, ajouté ou supprimé, et indique quelle clé l’a scellé. NOQTIS est une bibliothèque C11 sans dépendances, accompagnée d’un outil en ligne de commande. Elle implémente ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 et SHA-3, identiques à l’octet près aux vecteurs de test du NIST, ainsi que HQC (expérimental, conforme à ses fichiers de réponses connues de référence). Pour l’encapsulation de clés sur des réseaux euclidiens simples, non structurés, elle propose FrodoKEM (ISO/IEC 18033-2 Amd 2, les douze jeux de paramètres, toutes les réponses connues de référence), ainsi que les hybrides X-Wing (X25519 avec ML-KEM-768) et X25519 ou X448 avec FrodoKEM. Le [guide des KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) indique lequel choisir. Elle dispose de bindings pour Python, JavaScript, R, Rust, Go et Java.

## Ce qui est affirmé, testé et audité

La cryptographie de NOQTIS est son propre code C, écrit pour ce projet. Elle ne délègue pas le travail à OpenSSL, à liboqs ni à aucune autre bibliothèque.

Chaque push exécute les vecteurs ACVP du NIST et ceux de Project Wycheproof sur chaque algorithme ; les décomptes figurent sur la [page sécurité](https://noqtis.dev/security/#test-vectors), et `ctest --test-dir build` exécute les mêmes tests sur votre machine (voir [Compilation](#build)). Être conforme aux vecteurs n’est pas une validation FIPS : NOQTIS n’a aucun certificat CAVP ni CMVP. La même CI compare NOQTIS à OpenSSL 3.5 sur les mêmes entrées, fait tourner apt et dnf eux-mêmes sur des dépôts signés par NOQTIS (Ubuntu 24.04, Debian 12, 13 et sid, et le rpm de Fedora sur rpm-sequoia ; les résultats sont dans [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)), signe et vérifie des commits et des étiquettes git via `noqtis gpg`, et recompile les archives de publication Linux une seconde fois sur un runner neuf, en échouant si les deux compilations diffèrent d’un seul octet.

Deux types de preuves couvrent des parties du code. [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) montre que les analyseurs d’octets non fiables (DER, base64, JSON) restent dans leurs bornes et ne débordent jamais, pour toute entrée jusqu’à une taille indiquée. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) prouve l’arithmétique sur laquelle repose le C : les réductions, les arrondis, la NTT et les encodages. Aucune des deux n’est une preuve du programme C entier, et chaque README indique où s’arrêtent ses preuves.

Personne d’extérieur au projet n’a encore audité le code. [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) définit un premier périmètre, borné, pour un audit indépendant : l’analyse des fichiers de clés et des enregistrements scellés, l’identité des algorithmes et les entrées malformées, avec une méthode publiée et un cas reproductible pour chaque constat.

Pour signaler une vulnérabilité en privé, voir [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Protections

Ce que NOQTIS fait par défaut et qu’OpenSSL 4.1.1, wolfSSL 5.9.4 et liboqs 0.16.0 ne font pas, chaque point vérifié dans leurs sources ([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) contient le tableau complet et l’origine de chaque cellule ; personne d’extérieur au projet ne l’a relu) :

| Par défaut | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Désencapsulation ML-KEM et signature ML-DSA masquées (premier ordre) | oui | non | non | non |
| Chaque signature vérifiée avant d’être renvoyée (contrôle des fautes) | oui | non | optionnel, partiel | non |
| Contrôle du temps constant (valgrind) et dudect en CI | à chaque push | valgrind quotidien | non trouvé | valgrind hebdomadaire |
| KEM et signatures hybrides et à profil en trois parties | oui | KEM hybrides pour TLS | KEM hybrides pour TLS | non |

Les protections coûtent du temps : sur une machine x86-64, avant le masquage plus rapide et le code vectoriel de 0.3.0, la désencapsulation ML-KEM-768 masquée était environ 18 fois plus lente que sans masquage, et la signature ML-DSA-44 masquée et vérifiée environ 10 fois plus lente que sans l’un ni l’autre. [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) explique pourquoi, ce qui a changé depuis et comment obtenir le tableau face à d’autres bibliothèques, et `noqtis speed` mesure noqtis sur votre machine. Le code ML-KEM et ML-DSA que distribue liboqs a des preuves vérifiées par machine (CBMC sur tout son C, HOL Light pour son assembleur) que NOQTIS n’a pas.

## Stabilité de l’API et de l’ABI

0.3.0 est la première version dont l’interface C est conçue pour durer. À partir d’elle, les fonctions, types et constantes de `include/noqtis.h` et `include/nqd.h` gardent leur sens, et la bibliothèque partagée garde le soname `libnoqtis.so.0` et la version de symboles `NOQTIS_0`. Un programme compilé avec 0.3.0 fonctionne avec toutes les versions 0.x ultérieures : les versions ultérieures ajoutent à l’interface et ne retirent ni ne modifient ce qui existe. La CI compare l’ABI de chaque compilation avec la dernière version (abidiff de libabigail, `packaging/abi.sh`) et échoue sur tout changement incompatible. Les fichiers qu’écrit 0.3.0 (capsules, fichiers de clés, signatures) restent lisibles par les versions ultérieures.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Garanties de sécurité

- Chaque fichier que liste le sceau est dans le dossier, octet pour octet : même taille, même SHA-256 et même SHA3-256 (modifier un fichier sans changer les deux empreintes exigerait une collision dans SHA-256 et dans SHA3-256).
- Aucun fichier n’a été ajouté, supprimé ou renommé, et aucun lien ni fichier spécial n’a été glissé dans le dossier.
- La liste elle-même est exactement ce que le détenteur de la clé secrète a signé, avec une signature (ML-DSA ou SLH-DSA) conçue pour résister aux attaques par ordinateur quantique, qui casseraient les signatures RSA et à courbes elliptiques.
- Avec `-p key.pub`, c’est cette clé qui l’a scellé ; sans `-p`, seulement que *quelqu’un* l’a fait (n’importe qui peut créer une capsule dont la vérification réussit sans `-p`), et le rapport le dit.
- Tout ce que NOQTIS ne peut pas vérifier est une vérification en échec, jamais une réussite silencieuse.

Il ne prouve **pas** qu’un résultat est correct, quand il a été scellé (sauf s’il porte un horodatage), ni à qui appartient une clé : voir [ce que prouve une vérification](https://noqtis.dev/guides/others/) et le [modèle de menace](https://noqtis.dev/security/).

## Principes de conception

- **Des preuves qui survivent à leurs certificats** : `noqtis ers` conserve à côté du sceau un enregistrement de preuve RFC 4998 (evidence record), renouvelé avant qu’expire le certificat d’une autorité d’horodatage ou qu’une fonction de hachage s’affaiblisse, de sorte que le moment où un dossier a été scellé reste prouvable pendant des décennies.
- **Masquage du premier ordre** : la signature ML-DSA, la désencapsulation ML-KEM et HQC (celle de FrodoKEM est en temps constant, non masquée), le hachage à clé secrète de SLH-DSA et la signature Ed25519 opèrent sur deux parts aléatoires de la clé, contrôlés par une analyse de consommation simulée du premier ordre (TVLA) en CI ; aucune mesure sur matériel n’a été faite.
- **Signatures vérifiées avant d’être délivrées** : avec un fichier de clé de version 2 (`noqtis keygen` et `noqtis passwd` l’écrivent depuis 0.3.0), une seule faute dans n’importe quel octet stocké d’une clé de signature, ou un seul contrôle sauté pendant la signature, aboutit à NQEFLT et aucune signature n’est délivrée. Échappent à ce contrôle deux fautes coordonnées, les clés sur un jeton, les clés KEM et les clés de version 1, dont les champs purement aléatoires peuvent encore donner une signature valide.
- **Un autotest** : `noqtis selftest` (et `nqselftest()` dans chaque binding) exécute des réponses connues pour chaque famille d’algorithmes (SLH-DSA par sa seule génération de clés ; `nqselftest(3)` liste les tests) en un dixième de seconde environ.
- **HTTPS sans rien d’autre** : `noqtis get` et `nqhreq` (dans chaque binding sauf JavaScript) récupèrent par TLS 1.3, ou TLS 1.2 pour un serveur qui ne le prend pas en charge, avec le client TLS propre à la bibliothèque et les ancres de confiance du système (sous macOS, les réglages de confiance du Trousseau) : ni OpenSSL, ni libcurl, un seul délai pour toute la requête, un proxy http:// sur demande ([ce qu’il vérifie](https://noqtis.dev/security/)).
- **Chiffrements et fonctions de hachage pour d’autres protocoles** : AES-SIV (RFC 5297) et AES-GCM-SIV (RFC 8452), qui restent sûrs quand un nonce se répète, le chiffrement par flot ChaCha20 (RFC 8439, non authentifié) et KangarooTwelve (RFC 9861), chacun dans chaque binding et vérifié par rapport à sa RFC.
- **Code vectoriel choisi à l’exécution** : sur x86-64, les chemins AVX2 (transformées de ML-KEM et ML-DSA, Keccak, SHA-256, FrodoKEM, le masquage) et les extensions SHA sont présents dans chaque compilation et utilisés quand le processeur les possède ; sur arm64, les instructions SHA-256. Ils produisent les mêmes octets que le C portable, ce que les tests vérifient dans les deux sens ; `NOQTIS_NOSIMD=1` les désactive.
- **Embarqué** : `-DNQFREE=ON` compile les algorithmes seuls, pour les micrologiciels et les noyaux : pas de système d’exploitation, l’aléa fourni par l’appelant, et aucun allocateur sauf pour Argon2id, qui en reçoit un de l’appelant (`nqsetal`).

## Courriel, gestion des clés et jetons matériels

Les mêmes clés signent et chiffrent aussi pour des personnes, dans les formats que lisent déjà les outils de courriel et de clés :

- **Plusieurs destinataires, et signé** : `noqtis box -p ann.pub -p bob.pub -s me` scelle un fichier pour plusieurs personnes à la fois, signé par son expéditeur ; n’importe laquelle d’entre elles peut l’ouvrir.
- **Un magasin de clés** : `noqtis keys` conserve les clés publiques d’autres personnes sous leur nom, les certifie et retrouve une clé par son adresse électronique.
- **S/MIME et CMS** : `noqtis cert` écrit des certificats X.509 pour des clés noqtis, et `noqtis smime` signe et chiffre des courriels avec ML-DSA, SLH-DSA et ML-KEM.
- **OpenPGP** : `noqtis pgp` crée des clés de version 6 (RFC 9580) avec les algorithmes post-quantiques de la RFC 9980, et signe, vérifie, chiffre et déchiffre avec elles.
- **Dépôts, commits et versions signés** : `noqtis gpg` et `noqtis gpgv` acceptent les lignes de commande que git, apt et rpm passent à gpg, avec ces clés ; `noqtis apt sign` et `noqtis rpm sign` signent un dépôt avec deux clés de familles différentes (ML-DSA-87+Ed448 et SLH-DSA), et `noqtis apt hook install` fait vérifier ces signatures par apt ([guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Clés sur un jeton** : `noqtis token` signe et désencapsule avec des clés qui restent sur un jeton PKCS #11 (une carte à puce ou un module matériel de sécurité), et `noqtis seal --token` scelle un dossier avec l’une d’elles.
- **Disques et coffres sans compteur matériel à réinitialiser** : `noqtis vault` conserve des dossiers dans un seul fichier chiffré que tout système ouvre sans pilote, et `noqtis luks` déverrouille des volumes LUKS2 via un greffon de jeton cryptsetup. Les deux s’ouvrent avec une phrase de passe via Argon2id à 1 GiB et chaque facteur enregistré (FIDO2 hmac-secret, une clé PKCS #11, un fichier de clé), jamais par un seul compteur de verrouillage, avec une clé de récupération post-quantique (`noqtis recovery`) ; les nouvelles phrases de passe sont évaluées et les faibles refusées ([guide](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Clés protégées par phrase de passe** : Argon2id par défaut, ou PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) là où des règles l’exigent ; `noqtis passwd` change la phrase de passe.
- **Armure texte** : `sign -a` et `box -a` écrivent une signature ou un fichier scellé sous forme de texte (RFC 7468), à coller dans un message.

## Provenance des données

Une capsule peut aussi dire d’où viennent ses données et quelle forme elles ont, dans un enregistrement de données (`noqtis.data.json`) que le sceau couvre comme tout autre fichier :

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

La couche de données (`nqd.h`, `-lnqd`) est une bibliothèque distincte, bâtie sur l’API publique, hors du cœur ; voir `noqtis-data(1)` et `noqtis-data(5)`.

`noqtis seal --env` enregistre aussi la machine sur laquelle les résultats ont été produits (version du système, paquets, réglages du noyau, empreintes de fichiers choisis) sous la forme de `noqtis.env.json`, et `noqtis check --env-diff` liste ce qui diffère sur la machine qui vérifie ; voir `noqtis-env(1)` et [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Le dépôt est aussi une GitHub Action (`action.yml`) : elle compile `noqtis` à partir de ses propres sources (avec cache), le place dans le `PATH`, et scelle, vérifie ou produit un rapport sur un dossier de capsule, ou contrôle la dérive de ses données et les changements de ses sources, sur des runners Linux, macOS et Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Toutes les entrées et sorties (`ok`, `status`, `verified`, `changed`, `failed`, `report`, `json`, ...) sont décrites dans le [guide CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Installation

Depuis un paquet :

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

Java (JDK 22 ou ultérieur) récupère `io.github.rootcoder007:noqtis` sur Maven Central ; la bibliothèque est dans le jar. Chaque version fournit aussi des archives pour Linux, macOS et Windows, avec `install.sh` et `install.ps1` comme fichiers distincts à côté : les scripts téléchargent la bonne archive, la vérifient et l’installent. Pour installer à partir d’une archive que vous avez déjà, copiez ses `bin/`, `include/`, `lib/` et `share/` dans un préfixe tel que `/usr/local`. Des RPM et des deb sont disponibles sur Fedora COPR et l’openSUSE Build Service.

Pour mettre à jour la commande plus tard, lancez `noqtis update` : elle met à niveau une copie Homebrew avec brew, nomme le gestionnaire de paquets auquel appartient toute autre copie empaquetée, et remplace une copie installée par les scripts d’installation par la dernière version, vérifiée par rapport à ses `SHA256SUMS` signés. Quand GitHub est injoignable, les fichiers de la version sont aussi servis à `https://noqtis.dev/rel` (une copie quotidienne de la dernière version) ; `NOQTIS_BASE=https://noqtis.dev/rel` y dirige les scripts d’installation.

Depuis ce dépôt :

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Les recettes pour Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void et Wolfi sont dans `packaging/`, et celles pour d’autres collections (Nixpkgs, conda-forge, Conan, vcpkg, winget et d’autres) dans `packaging/community/`. L’AUR propose le paquet. La [page d’installation](https://noqtis.dev/start/install/) liste chaque canal avec son état.

<a id="build"></a>
## Compilation

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` saute les tests ; `-DNQFREE=ON` compile la bibliothèque autonome (freestanding), réduite aux algorithmes (elle n’a besoin au plus que de `memcpy`, `memmove`, `memset` et `strcmp`, à tous les niveaux d’optimisation, ce que la CI vérifie avec GCC et clang sur x86-64 et arm64 ; le clang d’Apple ajoute `bzero` pour une kext macOS ; donnez-lui une source d’aléa avec `nqsetrng` et, pour Argon2id, un allocateur avec `nqsetal`). L’installation fournit l’outil `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, un paquet CMake et les pages de manuel (`-DNQMAN=OFF` les omet), ainsi que la couche de données `libnqd` et `nqd.h` (`-DNQDATA=OFF` les omet). D’autres projets se compilent contre elle avec `pkg-config --cflags --libs noqtis` ou `find_package(noqtis CONFIG)` et `target_link_libraries(... noqtis::noqtis)`.

Le même scellement et la même vérification en C (`cc prog.c $(pkg-config --cflags --libs noqtis)`) :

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

- Le site : <https://noqtis.dev/> : prise en main, guides, un tutoriel pour [C](https://noqtis.dev/guides/c/), [Python](https://noqtis.dev/guides/py/), [JavaScript](https://noqtis.dev/guides/js/), [R](https://noqtis.dev/guides/r/), [Rust](https://noqtis.dev/guides/rust/), [Go](https://noqtis.dev/guides/go/) et [Java](https://noqtis.dev/guides/java/), le format de capsule, les références d’API C, Python, JavaScript, R, Rust, Go et Java, la ligne de commande et [pourquoi la provenance post-quantique maintenant](https://noqtis.dev/explain/why/).
- Pages de manuel, installées avec la bibliothèque : `man noqtis`, `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`, `man nqsign`, `man noqtis-capsule` (sources dans [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- La spécification du format de capsule : [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md) ; le format de l’enregistrement de données : [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Quelle encapsulation de clés choisir (réseaux structurés ou non structurés, codes, hybrides), et comment en changer plus tard : [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Dépôts apt et rpm à signature post-quantique, pour les mainteneurs et les utilisateurs, avec ce que chaque version d’apt, rpm et dnf en fait : [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Chiffrement des disques et des coffres, le modèle de menace (evil maid, bootkits, retour en arrière) et ce qui le distingue d’un BitLocker reposant sur le seul TPM : [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Exemples exécutables : [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), compilés et exécutés en CI.

## Contribuer, sécurité, citer

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md) : compilation, tests, style des commits et règles pour le code. Tout le monde suit le [Code de conduite](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md) : signaler une vulnérabilité en privé.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff) : comment citer NOQTIS.

## Remerciements

NOQTIS implémente des normes publiées et est vérifié par rapport au travail d’autres personnes.

- Les algorithmes sont ceux des FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) et FIPS 205 (SLH-DSA) du NIST, qui normalisent les conceptions des équipes CRYSTALS-Kyber, CRYSTALS-Dilithium et SPHINCS+ ; HQC, de ses auteurs dans le processus du NIST ; FrodoKEM, de l’équipe FrodoKEM, dont noqtis reproduit les réponses connues de l’implémentation de référence ; X-Wing, de Connolly, Schwabe et Westerbaan ; SHA-2 et SHA-3 (FIPS 180-4, FIPS 202) ; et Ed25519 (RFC 8032 ; Bernstein, Duif, Lange, Schwabe et Yang).
- Les vecteurs de test sont ceux du NIST, issus de l’Automated Cryptographic Validation Protocol, et ceux de Project Wycheproof.
- Les contrôles reposent sur CBMC (preuves bornées), Lean 4 et Mathlib (preuves de l’arithmétique), dudect et Valgrind (temps d’exécution), libFuzzer et ClusterFuzzLite (fuzzing) et OpenSSL 3.5 (concordance sur les mêmes entrées).
- Les horodatages et les enregistrements de preuve suivent les RFC 3161 et RFC 4998.

Merci aussi aux personnes qui ont donné de leur temps : Uwe Ligges et ses collègues du CRAN ; Jeroen Ooms, pour R-universe ; Mark Padgham et Mauro Lepore, dans la revue de rOpenSci, dont les revues et les outils ont façonné les contrôles d’ici ; la communauté Fedora, et en particulier ses administrateurs système, pour leur aide avec COPR ; les mainteneurs des CRAN Task Views et des collections de paquets des distributions qui ont répondu aux demandes et les ont examinées ; et tous ceux qui ont relu ce travail.

<a id="licence"></a>
## Licence

Sous licence selon l’une ou l’autre de :

- l’Apache License, Version 2.0, avec la LLVM exception ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), ou
- la MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) ou <https://opensource.org/licenses/MIT>),

à votre choix (SPDX : `MIT OR Apache-2.0 WITH LLVM-exception`).

L’option MIT rend noqtis utilisable là où l’Apache License seule ne l’est pas : le noyau Linux accepte du code sous des licences compatibles avec la GPL version 2, dont MIT, et non sous la seule Apache-2.0. Les produits fermés, les autres noyaux et les pilotes peuvent utiliser l’une ou l’autre licence. La compilation pour le noyau (`-DNQKERN=ON`) garde chaque cadre de pile dans la limite de 1 KiB et prend sa mémoire de travail dans l’allocateur de l’appelant ; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) contient un module Linux, une bibliothèque pour pilotes Windows et une kext macOS construite dessus. Le module Linux enregistre ses signatures (ML-DSA, SLH-DSA, Ed25519) et X25519/X448 auprès de l’API cryptographique du noyau.

Sauf mention explicite contraire de votre part, toute contribution que vous soumettez intentionnellement en vue de son inclusion dans l’œuvre, au sens de la licence Apache-2.0, sera placée sous la double licence ci-dessus, sans conditions supplémentaires.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
