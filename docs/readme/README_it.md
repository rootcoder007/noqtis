# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="Logo esagonale di NOQTIS" />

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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · [Deutsch](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_de.md) · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · **Italiano**
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Questa traduzione può essere in ritardo rispetto al README inglese; fa fede la versione inglese.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) sigilla esattamente i file da cui nasce un risultato con
una firma post-quantistica, così che chiunque possa verificare in seguito,
offline, che nulla è cambiato — o vedere esattamente che cosa è cambiato.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS in un minuto e mezzo: creare una chiave, fissare lo schema di una tabella, sigillare una cartella, verificarla, modificare un file, la verifica fallisce, poi una tabella che non rispetta più il suo schema; quindi il report sigillato per due persone e firmato, una chiave conservata nell'archivio delle chiavi, posta firmata e una firma OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Una cartella sigillata (una capsula, in inglese capsule) contiene un
manifesto di ogni file e una firma su di esso, così una verifica trova ogni
file modificato, aggiunto o rimosso, e mostra quale chiave l'ha sigillata.
NOQTIS è un'unica libreria C11 senza dipendenze, più uno strumento a riga di
comando. Implementa ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM
(FIPS 203), SHA-2 e SHA-3, identici byte per byte ai vettori di test del
NIST, e HQC (sperimentale, conforme ai suoi file di risposte note di
riferimento). Per l'incapsulamento di chiavi su reticoli semplici, non
strutturati, ha FrodoKEM (ISO/IEC 18033-2 Amd 2, tutti e dodici i set di
parametri, ogni risposta nota di riferimento), e gli ibridi X-Wing (X25519
con ML-KEM-768) e X25519 o X448 con FrodoKEM. La
[guida ai KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) dice quale scegliere. Ha binding
per Python, JavaScript, R, Rust, Go e Java.

## Che cosa si dichiara, si testa e si sottopone ad audit

La crittografia di NOQTIS è codice C proprio, scritto per questo progetto.
Non delega il lavoro a OpenSSL, a liboqs né a nessun'altra libreria.

Ogni push esegue i vettori ACVP del NIST e quelli di Project Wycheproof su
ciascun algoritmo; i conteggi sono nella
[pagina sulla sicurezza](https://noqtis.dev/security/#test-vectors), e
`ctest --test-dir build` esegue gli stessi test sulla tua macchina (vedi
[Compilazione](#build)). Corrispondere ai vettori non è una validazione
FIPS: NOQTIS non ha alcun certificato CAVP o CMVP. La stessa CI confronta
NOQTIS con OpenSSL 3.5 sugli stessi input, esegue apt e dnf veri e propri
su repository firmati da NOQTIS (Ubuntu 24.04, Debian 12, 13 e sid, e l'rpm
di Fedora su rpm-sequoia; i risultati sono in
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)),
firma e verifica commit e tag git tramite `noqtis gpg`, e compila gli
archivi di release per Linux una seconda volta su un runner nuovo,
fallendo se le due build differiscono anche di un solo byte.

Due tipi di prova coprono parti del codice.
[CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) mostra che i parser di byte non fidati (DER,
base64, JSON) restano nei limiti e non vanno mai in overflow, per ogni input
fino a una dimensione dichiarata. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) dimostra
l'aritmetica su cui si basa il C: le riduzioni, gli arrotondamenti, la NTT e
le codifiche. Nessuna delle due è una prova dell'intero programma C, e ogni
README dice dove si fermano le sue prove.

Nessuno esterno al progetto ha ancora sottoposto il codice ad audit.
[docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) definisce un primo ambito,
delimitato, per un audit indipendente: parsing dei file di chiave e dei
record sigillati, identità degli algoritmi e input malformati, con un metodo
pubblicato e un riproduttore per ogni rilievo.

Per segnalare una vulnerabilità in modo riservato, vedi
[SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Protezioni

Che cosa fa NOQTIS per impostazione predefinita e OpenSSL 4.1.1, wolfSSL
5.9.4 e liboqs 0.16.0 non fanno, ogni voce verificata sui loro sorgenti
([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) ha la tabella completa e la
provenienza di ogni cella; nessuno esterno al progetto l'ha revisionata):

| Per impostazione predefinita | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Decapsulamento ML-KEM e firma ML-DSA mascherati (primo ordine) | sì | no | no | no |
| Ogni firma verificata prima di essere restituita (controllo dei guasti, fault check) | sì | no | su richiesta, parziale | no |
| Controllo del tempo costante (valgrind) e dudect in CI | ogni push | valgrind ogni giorno | non trovato | valgrind ogni settimana |
| KEM e firme ibridi e a profilo in tre parti | sì | KEM ibridi per TLS | KEM ibridi per TLS | no |

Le protezioni costano tempo: su una macchina x86-64, prima del
mascheramento più veloce e del codice vettoriale della 0.3.0, il
decapsulamento ML-KEM-768 mascherato era circa 18 volte più lento di quello
non mascherato, e la firma ML-DSA-44 mascherata e verificata circa 10 volte
più lenta di quella senza nessuna delle due.
[docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) spiega perché, che cosa è cambiato da allora e
come ottenere la tabella accanto ad altre librerie, e `noqtis speed` misura
noqtis sulla tua macchina. Il codice ML-KEM e ML-DSA distribuito da liboqs
ha prove verificate da macchina (CBMC su tutto il suo C, HOL Light per il
suo assembly) che NOQTIS non ha.

## Stabilità di API e ABI

La 0.3.0 è la prima release la cui interfaccia C è pensata per durare. Da
essa in poi, le funzioni, i tipi e le costanti di `include/noqtis.h` e
`include/nqd.h` mantengono il loro significato, e la libreria condivisa
mantiene il soname `libnoqtis.so.0` e la versione dei simboli `NOQTIS_0`.
Un programma compilato con la 0.3.0 funziona con ogni release 0.x
successiva: le release successive aggiungono all'interfaccia e non
rimuovono né modificano ciò che c'è già. La CI confronta l'ABI di ogni build
con l'ultima release (abidiff di libabigail, `packaging/abi.sh`) e fallisce
in caso di modifica incompatibile. I file scritti dalla 0.3.0 (capsule, file
di chiave, firme) restano leggibili dalle release successive.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Garanzie di sicurezza

- Ogni file elencato nel sigillo è nella cartella, byte per byte: stessa
  dimensione, stesso SHA-256 e stesso SHA3-256 (modificare un file senza
  cambiare entrambi i digest richiederebbe una collisione in SHA-256 e in
  SHA3-256).
- Nessun file è stato aggiunto, rimosso o rinominato, e nessun link o file
  speciale è stato infilato.
- L'elenco stesso è esattamente ciò che il detentore della chiave segreta
  ha firmato, con una firma (ML-DSA o SLH-DSA) progettata per resistere agli
  attacchi dei computer quantistici, che romperebbero le firme RSA e su
  curve ellittiche.
- Con `-p key.pub`, è stata quella chiave a sigillarla; senza `-p`, solo
  che *qualcuno* l'ha fatto (chiunque può creare una capsula che supera la
  verifica senza `-p`), e il report lo dice.
- Tutto ciò che NOQTIS non può verificare è una verifica fallita, mai un
  esito positivo silenzioso.

**Non** dimostra che un risultato sia corretto, quando sia stato sigillato
(a meno che non porti una marca temporale), né chi possieda una chiave:
vedi [che cosa dimostra una verifica](https://noqtis.dev/guides/others/)
e il [modello delle minacce](https://noqtis.dev/security/).

## Principi di progettazione

- **Prove che sopravvivono ai loro certificati**: `noqtis ers` conserva un
  evidence record RFC 4998 accanto al sigillo, rinnovato prima che il
  certificato di un'autorità di marcatura temporale scada o che un hash si
  indebolisca, così il momento in cui una cartella è stata sigillata resta
  dimostrabile per decenni.
- **Mascheramento del primo ordine**: la firma ML-DSA, il decapsulamento
  ML-KEM e HQC (quello di FrodoKEM è a tempo costante, non mascherato),
  l'hash con chiave segreta di SLH-DSA e la firma Ed25519 operano su due
  quote (share) casuali della chiave, verificate in CI da un'analisi di
  potenza del primo ordine simulata (TVLA); non è stata fatta alcuna misura
  su hardware.
- **Firme verificate prima del rilascio**: con un file di chiave della
  versione 2 (`noqtis keygen` e `noqtis passwd` la scrivono dalla 0.3.0), un
  singolo guasto in un qualsiasi byte memorizzato di una chiave di firma, o
  un singolo controllo saltato durante la firma, termina in NQEFLT e nessuna
  firma viene rilasciata. Restano fuori da questo controllo due guasti
  coordinati, le chiavi su token, le chiavi KEM e le chiavi della versione
  1, i cui campi di sola casualità possono ancora dare una firma valida.
- **Un autotest**: `noqtis selftest` (e `nqselftest()` in ogni binding)
  esegue risposte note per ogni famiglia di algoritmi (SLH-DSA solo con la
  generazione delle chiavi; `nqselftest(3)` elenca i test) in circa un
  decimo di secondo.
- **HTTPS senza nient'altro**: `noqtis get` e `nqhreq` (in ogni binding
  tranne JavaScript) scaricano tramite TLS 1.3, o TLS 1.2 per un server che
  non lo supporta, con il client TLS della libreria stessa e i trust anchor
  del sistema (su macOS le impostazioni di attendibilità del Portachiavi):
  niente OpenSSL, niente libcurl, un'unica scadenza per l'intera richiesta,
  un proxy http:// su richiesta
  ([che cosa verifica](https://noqtis.dev/security/)).
- **Cifrari e hash per altri protocolli**: AES-SIV (RFC 5297) e
  AES-GCM-SIV (RFC 8452), che restano sicuri quando un nonce si ripete, il
  cifrario a flusso ChaCha20 (RFC 8439, non autenticato) e KangarooTwelve
  (RFC 9861), ciascuno in ogni binding e verificato rispetto alla sua RFC.
- **Codice vettoriale scelto a runtime**: su x86-64, i percorsi AVX2
  (trasformate ML-KEM e ML-DSA, Keccak, SHA-256, FrodoKEM, il
  mascheramento) e le estensioni SHA sono in ogni build e vengono usati
  quando il processore li ha; su arm64, le istruzioni SHA-256. Producono gli
  stessi byte del C portabile, cosa che i test verificano in entrambe le
  direzioni; `NOQTIS_NOSIMD=1` li disattiva.
- **Embedded**: `-DNQFREE=ON` compila i soli algoritmi, per firmware e
  kernel: nessun sistema operativo, casualità fornita dal chiamante e
  nessun allocatore tranne che per Argon2id, che ne riceve uno dal
  chiamante (`nqsetal`).

## Posta, gestione delle chiavi e token hardware

Le stesse chiavi firmano e cifrano anche per le persone, nei formati che gli
strumenti di posta e di gestione delle chiavi già leggono:

- **Più destinatari, e firmato**: `noqtis box -p ann.pub -p bob.pub -s me`
  sigilla un file per più persone in una volta, firmato dal mittente;
  ognuna di loro può aprirlo.
- **Un archivio di chiavi**: `noqtis keys` conserva le chiavi pubbliche
  delle altre persone sotto i loro nomi, le certifica e trova una chiave in
  base all'indirizzo e-mail.
- **S/MIME e CMS**: `noqtis cert` scrive certificati X.509 per le chiavi
  noqtis, e `noqtis smime` firma e cifra la posta con ML-DSA, SLH-DSA e
  ML-KEM.
- **OpenPGP**: `noqtis pgp` crea chiavi della versione 6 (RFC 9580) con gli
  algoritmi post-quantistici della RFC 9980, e
  firma, verifica, cifra e decifra con esse.
- **Repository, commit e release firmati**: `noqtis gpg` e `noqtis gpgv`
  accettano le righe di comando che git, apt e rpm passano a gpg, con
  quelle chiavi; `noqtis apt sign` e `noqtis rpm sign` firmano un repository
  con due chiavi di famiglie diverse (ML-DSA-87+Ed448 e SLH-DSA), e
  `noqtis apt hook install` fa sì che apt le verifichi
  ([guida](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Chiavi su un token**: `noqtis token` firma e decapsula con chiavi che
  restano su un token PKCS #11 (una smart card o un modulo di sicurezza
  hardware, HSM), e `noqtis seal --token` sigilla una cartella con una di
  esse.
- **Dischi e cassaforti senza un contatore hardware da azzerare**:
  `noqtis vault` conserva cartelle in un unico file cifrato che ogni sistema
  apre senza driver, e `noqtis luks` sblocca i volumi LUKS2 tramite un
  plugin token di cryptsetup. Entrambi si aprono con una passphrase tramite
  Argon2id a 1 GiB e con ogni fattore registrato (FIDO2 hmac-secret, una
  chiave PKCS #11, un file di chiave), mai tramite il solo contatore di
  blocco, con una chiave di recupero post-quantistica (`noqtis recovery`);
  la robustezza delle nuove passphrase viene stimata e quelle deboli
  vengono rifiutate ([guida](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Chiavi protette da passphrase**: Argon2id per impostazione predefinita,
  oppure PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) dove le norme lo richiedono;
  `noqtis passwd` cambia la passphrase.
- **Armatura testuale (armor)**: `sign -a` e `box -a` scrivono una firma o
  un file sigillato come testo (RFC 7468), da incollare in un messaggio.

## Provenienza dei dati

Una capsula può anche dire da dove vengono i suoi dati e che forma hanno, in
un record dei dati (`noqtis.data.json`) che il sigillo copre come qualsiasi
altro file:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Lo strato dei dati (`nqd.h`, `-lnqd`) è una libreria separata sull'API
pubblica, fuori dal nucleo; vedi `noqtis-data(1)` e
`noqtis-data(5)`.

`noqtis seal --env` registra anche la macchina su cui sono stati prodotti i
risultati (release del sistema operativo, pacchetti, impostazioni del
kernel, hash di file scelti) come `noqtis.env.json`, e
`noqtis check --env-diff` elenca in che cosa differisce la macchina che
verifica; vedi `noqtis-env(1)` e
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Il repository è anche una GitHub Action (`action.yml`): compila `noqtis`
dal proprio sorgente (con cache), lo mette nel `PATH` e sigilla, verifica o
produce un report su una cartella capsula, oppure ne verifica i dati per
individuare derive e le fonti per individuare modifiche, su runner Linux,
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

Ogni input e output (`ok`, `status`, `verified`, `changed`, `failed`,
`report`, `json`, ...) è nella [guida alla CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Installazione

Da un pacchetto:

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

Java (JDK 22 o successivo) prende `io.github.rootcoder007:noqtis` da Maven
Central; la libreria è dentro il jar. Ogni release ha anche archivi per
Linux, macOS e Windows, con `install.sh` e `install.ps1` come file separati
accanto: gli script scaricano l'archivio giusto, lo verificano e lo
installano. Per installare da un archivio che hai già, copia i suoi `bin/`,
`include/`, `lib/` e `share/` in un prefisso come `/usr/local`. Ci sono RPM
e deb su Fedora COPR e sull'openSUSE Build Service.

Per aggiornare il comando in seguito, esegui `noqtis update`: aggiorna una
copia Homebrew con brew, indica il gestore di pacchetti a cui appartiene
qualsiasi altra copia pacchettizzata, e sostituisce una copia creata dagli
script di installazione con la release più recente, verificata rispetto al
suo `SHA256SUMS` firmato. Quando GitHub non è raggiungibile, i file della
release sono serviti anche su `https://noqtis.dev/rel` (una copia
giornaliera dell'ultima release); `NOQTIS_BASE=https://noqtis.dev/rel`
indirizza lì gli script di installazione.

Da questo repository:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Le ricette per Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void e
Wolfi sono in `packaging/`, e quelle per altre raccolte (Nixpkgs,
conda-forge, Conan, vcpkg, winget e altre) in `packaging/community/`.
L'AUR ha il pacchetto. La
[pagina di installazione](https://noqtis.dev/start/install/) elenca ogni
canale con il suo stato.

<a id="build"></a>
## Compilazione

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` salta i test; `-DNQFREE=ON` compila la libreria
freestanding con i soli algoritmi (richiede al massimo `memcpy`,
`memmove`, `memset` e `strcmp`, a ogni livello di ottimizzazione, cosa che
la CI verifica con GCC e clang su x86-64 e arm64; il clang di Apple aggiunge
`bzero` per una kext macOS; forniscile una sorgente di casualità con
`nqsetrng` e, per Argon2id, un allocatore con `nqsetal`). L'installazione
fornisce lo strumento `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, un
pacchetto CMake e le pagine di manuale (`-DNQMAN=OFF` le salta), e lo strato
dei dati `libnqd` e `nqd.h` (`-DNQDATA=OFF` li salta). Altri progetti
compilano con essa tramite `pkg-config --cflags --libs noqtis` oppure
`find_package(noqtis CONFIG)` e `target_link_libraries(... noqtis::noqtis)`.

Lo stesso sigillo e la stessa verifica da C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Documentazione

- Il sito: <https://noqtis.dev/>: primi passi, guide, un tutorial per
  [C](https://noqtis.dev/guides/c/),
  [Python](https://noqtis.dev/guides/py/),
  [JavaScript](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rust](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/) e
  [Java](https://noqtis.dev/guides/java/), il formato della capsula,
  i riferimenti API per C, Python, JavaScript, R, Rust, Go e Java, la riga
  di comando, e
  [perché la provenienza post-quantistica adesso](https://noqtis.dev/explain/why/).
- Pagine di manuale, installate con la libreria: `man noqtis`,
  `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (sorgenti in [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- La specifica del formato della capsula:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); il formato del record dei
  dati: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Quale incapsulamento di chiavi scegliere (reticoli strutturati o non
  strutturati, codici, ibridi), e come cambiarlo in seguito:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Repository apt e rpm con firma post-quantistica, per manutentori e
  utenti, con ciò che ogni release di apt, rpm e dnf fa con essi:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Cifratura di dischi e cassaforti, il modello delle minacce (evil maid,
  bootkit, rollback) e in che cosa differisce da un BitLocker basato sul
  solo TPM:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Esempi eseguibili: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), compilati ed
  eseguiti in CI.

## Contribuire, sicurezza, citazione

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): compilazione, test, stile dei commit
  e le regole per il codice. Tutti seguono il
  [Codice di condotta](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): segnala una vulnerabilità in modo riservato.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): come citare NOQTIS.

## Ringraziamenti

NOQTIS implementa standard pubblicati ed è verificato rispetto al lavoro di
altre persone.

- Gli algoritmi sono quelli delle FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) e
  FIPS 205 (SLH-DSA) del NIST, che standardizzano i progetti dei team
  CRYSTALS-Kyber, CRYSTALS-Dilithium e SPHINCS+; HQC, dei suoi proponenti
  nel processo del NIST; FrodoKEM, del team FrodoKEM, le cui risposte note
  dell'implementazione di riferimento noqtis riproduce; X-Wing, di
  Connolly, Schwabe e Westerbaan; SHA-2 e SHA-3 (FIPS 180-4, FIPS 202); ed
  Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe e Yang).
- I vettori di test sono quelli del NIST, dall'Automated Cryptographic
  Validation Protocol, e quelli di Project Wycheproof.
- I controlli si basano su CBMC (prove limitate), Lean 4 e Mathlib (prove
  dell'aritmetica), dudect e Valgrind (temporizzazione), libFuzzer e
  ClusterFuzzLite (fuzzing) e OpenSSL 3.5 (concordanza sugli stessi input).
- Marche temporali ed evidence record seguono la RFC 3161 e la RFC 4998.

Grazie, inoltre, alle persone che hanno dedicato il loro tempo: Uwe Ligges
e i suoi colleghi di CRAN; Jeroen Ooms, per R-universe; Mark Padgham e
Mauro Lepore, nella revisione di rOpenSci, le cui revisioni e i cui
strumenti hanno dato forma ai controlli qui presenti; la comunità Fedora, e
in particolare i suoi amministratori di sistema, per l'aiuto con COPR; i
manutentori delle CRAN Task Views e delle raccolte di pacchetti delle
distribuzioni che hanno risposto alle richieste e le hanno esaminate; e
tutti coloro che hanno revisionato questo lavoro.

## Licenza

Distribuito sotto una delle seguenti licenze:

- la Apache License, Version 2.0, con l'eccezione LLVM (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), oppure
- la licenza MIT ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) o
  <https://opensource.org/licenses/MIT>),

a tua scelta (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

L'opzione MIT rende noqtis utilizzabile dove la sola Apache License non lo
è: il kernel Linux accetta codice con licenze compatibili con la GPL
versione 2, tra cui la MIT, e non con la sola Apache-2.0. Prodotti chiusi,
altri kernel e driver possono usare l'una o l'altra licenza. La build per
kernel (`-DNQKERN=ON`) mantiene ogni stack frame entro 1 KiB e prende la
memoria di lavoro dall'allocatore del chiamante; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) contiene
un modulo Linux, una libreria per driver Windows e una kext macOS costruiti
su di essa. Il modulo Linux registra le sue firme (ML-DSA, SLH-DSA, Ed25519) e X25519/X448 presso l'API crittografica del kernel.

Salvo tua esplicita dichiarazione contraria, qualsiasi contributo da te
inviato intenzionalmente per l'inclusione nell'opera, come definito nella
licenza Apache-2.0, sarà concesso in doppia licenza come sopra, senza alcun
termine o condizione aggiuntivi.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
