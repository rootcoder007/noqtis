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

[English](https://github.com/rootcoder007/noqtis/blob/main/README.md) · [简体中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh.md) · [繁體中文](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_zh-TW.md) · [日本語](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ja.md) · [한국어](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ko.md) · [Türkçe](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_tr.md) · [Русский](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ru.md) · [Tiếng Việt](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_vi.md) · [ไทย](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_th.md) · **Deutsch** · [Español](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_es.md) · [Français](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fr.md) · [Українська](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_uk.md) · [Polski](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pl.md) · [Português (Brasil)](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_pt-BR.md) · [العربية](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ar.md) · [فارسی](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_fa.md) · [Bahasa Indonesia](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_id.md) · [Italiano](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_it.md)
· [Ελληνικά](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_el.md) · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Diese Übersetzung kann hinter der englischen README zurückliegen; maßgeblich ist die englische Fassung.</sub>

</div>

</div>

**NOQTIS (nɑːktɪs) versiegelt die genauen Dateien hinter einem Ergebnis mit einer Post-Quanten-Signatur, sodass jeder später, auch offline, prüfen kann, dass sich nichts geändert hat – oder genau sehen kann, was sich geändert hat.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![NOQTIS in anderthalb Minuten: einen Schlüssel erzeugen, ein Tabellenschema festlegen, einen Ordner versiegeln, ihn prüfen, eine Datei ändern, die Prüfung schlägt fehl, dann eine Tabelle, die nicht mehr zu ihrem Schema passt; danach der Bericht, für zwei Personen versiegelt und signiert, ein Schlüssel im Schlüsselspeicher, signierte E-Mail und eine OpenPGP-Signatur](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Ein versiegelter Ordner (eine Kapsel, „capsule“) trägt ein Manifest aller Dateien und eine Signatur darüber, sodass eine Prüfung jede Datei findet, die geändert, hinzugefügt oder entfernt wurde, und zeigt, welcher Schlüssel ihn versiegelt hat. NOQTIS ist eine C11-Bibliothek ohne Abhängigkeiten sowie ein Kommandozeilenwerkzeug. Sie implementiert ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 und SHA-3, byte-identisch mit den NIST-Testvektoren, sowie HQC (experimentell, übereinstimmend mit seinen Referenzdateien bekannter Antworten). Für die Schlüsselkapselung auf einfachen, unstrukturierten Gittern enthält sie FrodoKEM (ISO/IEC 18033-2 Amd 2, alle zwölf Parametersätze, jede bekannte Referenzantwort) sowie die Hybride X-Wing (X25519 mit ML-KEM-768) und X25519 oder X448 mit FrodoKEM. Der [KEM-Leitfaden](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) sagt, welches man wählen sollte. Es gibt Bindings für Python, JavaScript, R, Rust, Go und Java.

## Was behauptet, getestet und auditiert ist

Die Kryptografie in NOQTIS ist eigener C-Code, für dieses Projekt geschrieben. Sie gibt die Arbeit nicht an OpenSSL, liboqs oder eine andere Bibliothek ab.

Jeder Push führt die ACVP-Vektoren des NIST und die von Project Wycheproof gegen jeden Algorithmus aus; die Zahlen stehen auf der [Sicherheitsseite](https://noqtis.dev/security/#test-vectors), und `ctest --test-dir build` führt dieselben Tests auf Ihrem Rechner aus (siehe [Bauen](#build)). Die Übereinstimmung mit den Vektoren ist keine FIPS-Validierung: NOQTIS hat kein CAVP- oder CMVP-Zertifikat. Dieselbe CI vergleicht NOQTIS mit OpenSSL 3.5 auf denselben Eingaben, lässt apt und dnf selbst gegen Repositorys laufen, die NOQTIS signiert hat (Ubuntu 24.04, Debian 12, 13 und sid sowie Fedoras rpm auf rpm-sequoia; die Ergebnisse stehen in [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)), signiert und verifiziert Git-Commits und -Tags über `noqtis gpg` und baut die Linux-Release-Archive ein zweites Mal auf einem frischen Runner, wobei sie fehlschlägt, wenn sich die beiden Builds um ein Byte unterscheiden.

Zwei Arten von Beweisen decken Teile des Codes ab. [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) zeigt, dass die Parser für nicht vertrauenswürdige Bytes (DER, base64, JSON) für jede Eingabe bis zu einer angegebenen Größe in ihren Grenzen bleiben und nie überlaufen. [Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) beweist die Arithmetik, auf die sich der C-Code stützt: die Reduktionen, Rundungen, die NTT und die Kodierungen. Keiner von beiden ist ein Beweis des gesamten C-Programms, und jede README sagt, wo ihre Beweise enden.

Niemand außerhalb des Projekts hat den Code bisher auditiert. [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) legt einen ersten, begrenzten Umfang für ein unabhängiges Audit fest: das Parsen von Schlüsseldateien und versiegelten Datensätzen, die Identität der Algorithmen und fehlerhafte Eingaben, mit einer veröffentlichten Methode und einem Reproduktionsfall für jeden Befund.

Um eine Schwachstelle vertraulich zu melden, siehe [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Schutzmaßnahmen

Was NOQTIS standardmäßig tut und OpenSSL 4.1.1, wolfSSL 5.9.4 und liboqs 0.16.0 nicht, jeweils an deren Quellen geprüft ([docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) enthält die ganze Tabelle und woher jede Zelle stammt; niemand außerhalb des Projekts hat sie überprüft):

| Standardmäßig | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| ML-KEM-Dekapselung und ML-DSA-Signieren maskiert (erster Ordnung) | ja | nein | nein | nein |
| Jede Signatur vor der Herausgabe verifiziert (Fehlerprüfung) | ja | nein | optional, teilweise | nein |
| Konstantzeit-Prüfung (valgrind) und dudect in der CI | bei jedem Push | valgrind täglich | nicht gefunden | valgrind wöchentlich |
| Hybride und dreiteilige Profil-KEMs und -Signaturen | ja | hybride KEMs für TLS | hybride KEMs für TLS | nein |

Die Schutzmaßnahmen kosten Zeit: Auf einer x86-64-Maschine lief, vor der schnelleren Maskierung und dem Vektorcode von 0.3.0, die maskierte ML-KEM-768-Dekapselung etwa 18-mal langsamer als die unmaskierte, und das maskierte, geprüfte ML-DSA-44-Signieren etwa 10-mal langsamer als ohne beides. [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) sagt, warum, was sich seitdem geändert hat und wie man die Tabelle neben anderen Bibliotheken erhält, und `noqtis speed` misst noqtis auf Ihrem Rechner. Der ML-KEM- und ML-DSA-Code, den liboqs ausliefert, hat maschinengeprüfte Beweise (CBMC über seinen gesamten C-Code, HOL Light für sein Assembly), die NOQTIS nicht hat.

## API- und ABI-Stabilität

0.3.0 ist die erste Version, deren C-Schnittstelle dauerhaft sein soll. Ab ihr behalten die Funktionen, Typen und Konstanten von `include/noqtis.h` und `include/nqd.h` ihre Bedeutung, und die gemeinsame Bibliothek behält den Soname `libnoqtis.so.0` und die Symbolversion `NOQTIS_0`. Ein gegen 0.3.0 gebautes Programm läuft mit jeder späteren 0.x-Version: Spätere Versionen erweitern die Schnittstelle und entfernen oder ändern nichts Vorhandenes. Die CI vergleicht die ABI jedes Builds mit der letzten Version (abidiff von libabigail, `packaging/abi.sh`) und schlägt bei einer inkompatiblen Änderung fehl. Dateien, die 0.3.0 schreibt (Kapseln, Schlüsseldateien, Signaturen), bleiben für spätere Versionen lesbar.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Sicherheitsgarantien

- Jede Datei, die das Siegel aufführt, ist Byte für Byte im Ordner: gleiche Größe, gleiches SHA-256 und gleiches SHA3-256 (eine Datei zu ändern, ohne beide Digests zu ändern, erfordert eine Kollision in SHA-256 und in SHA3-256).
- Keine Datei wurde hinzugefügt, entfernt oder umbenannt, und kein Link und keine Spezialdatei wurde eingeschleust.
- Die Liste selbst ist genau das, was der Inhaber des geheimen Schlüssels signiert hat, mit einer Signatur (ML-DSA oder SLH-DSA), die so entworfen ist, dass sie Angriffen durch Quantencomputer standhält, die RSA- und Elliptische-Kurven-Signaturen brechen würden.
- Mit `-p key.pub` war es dieser Schlüssel, der sie versiegelt hat; ohne `-p` nur, dass es *irgendjemand* getan hat (jeder kann eine Kapsel erstellen, deren Prüfung ohne `-p` gelingt), und der Bericht sagt das.
- Alles, was NOQTIS nicht prüfen kann, ist eine fehlgeschlagene Prüfung, niemals ein stilles Bestehen.

Es beweist **nicht**, dass ein Ergebnis korrekt ist, wann es versiegelt wurde (sofern es keinen Zeitstempel trägt) oder wem ein Schlüssel gehört: siehe [was eine Prüfung beweist](https://noqtis.dev/guides/others/) und das [Bedrohungsmodell](https://noqtis.dev/security/).

## Gestaltungsprinzipien

- **Nachweise, die ihre Zertifikate überdauern**: `noqtis ers` hält neben dem Siegel einen Evidence Record nach RFC 4998, der erneuert wird, bevor das Zertifikat eines Zeitstempeldienstes abläuft oder ein Hash schwächer wird, sodass der Zeitpunkt der Versiegelung eines Ordners über Jahrzehnte beweisbar bleibt.
- **Maskierung erster Ordnung**: ML-DSA-Signieren, ML-KEM- und HQC-Dekapselung (die von FrodoKEM ist konstantzeitig, nicht maskiert), der Hash mit geheimem Schlüssel von SLH-DSA und Ed25519-Signieren arbeiten auf zwei zufälligen Anteilen des Schlüssels, geprüft durch eine simulierte Leistungsanalyse erster Ordnung (TVLA) in der CI; eine Messung auf Hardware wurde nicht durchgeführt.
- **Signaturen vor der Herausgabe geprüft**: Mit einer Schlüsseldatei der Version 2 (`noqtis keygen` und `noqtis passwd` schreiben sie ab 0.3.0) endet ein einzelner Fehler in einem beliebigen gespeicherten Byte eines Signaturschlüssels oder eine einzelne übersprungene Prüfung während des Signierens in NQEFLT, und keine Signatur wird herausgegeben. Außerhalb dieser Prüfung liegen zwei koordinierte Fehler, Schlüssel auf einem Token, KEM-Schlüssel und Schlüssel der Version 1, deren nur aus Zufall bestehende Felder noch eine gültige Signatur ergeben können.
- **Ein Selbsttest**: `noqtis selftest` (und `nqselftest()` in jedem Binding) führt bekannte Antworten für jede Algorithmenfamilie aus (SLH-DSA nur über seine Schlüsselerzeugung; `nqselftest(3)` listet die Tests auf), in etwa einer Zehntelsekunde.
- **HTTPS ohne alles andere**: `noqtis get` und `nqhreq` (in jedem Binding außer JavaScript) laden über TLS 1.3, oder TLS 1.2 bei einem Server ohne es, mit dem eigenen TLS-Client der Bibliothek und den Vertrauensankern des Systems (unter macOS den Vertrauenseinstellungen des Schlüsselbunds): kein OpenSSL, kein libcurl, eine Frist über die gesamte Anfrage, ein http://-Proxy auf Wunsch ([was er prüft](https://noqtis.dev/security/)).
- **Chiffren und Hashes für andere Protokolle**: AES-SIV (RFC 5297) und AES-GCM-SIV (RFC 8452), die sicher bleiben, wenn sich eine Nonce wiederholt, die Stromchiffre ChaCha20 (RFC 8439, nicht authentifiziert) und KangarooTwelve (RFC 9861), jeweils in jedem Binding und gegen ihren RFC geprüft.
- **Vektorcode zur Laufzeit gewählt**: Auf x86-64 sind AVX2-Pfade (ML-KEM- und ML-DSA-Transformationen, Keccak, SHA-256, FrodoKEM, die Maskierung) und die SHA-Erweiterungen in jedem Build enthalten und werden genutzt, wenn der Prozessor sie hat; auf arm64 die SHA-256-Instruktionen. Sie liefern dieselben Bytes wie das portable C, was die Tests in beide Richtungen prüfen; `NOQTIS_NOSIMD=1` schaltet sie ab.
- **Eingebettet**: `-DNQFREE=ON` baut nur die Algorithmen, für Firmware und Kernel: kein Betriebssystem, Zufall vom Aufrufer und kein Allokator außer für Argon2id, das einen vom Aufrufer übernimmt (`nqsetal`).

## E-Mail, Schlüsselverwaltung und Hardware-Token

Dieselben Schlüssel signieren und verschlüsseln auch für Menschen, in den Formaten, die E-Mail- und Schlüsselwerkzeuge bereits lesen:

- **Mehrere Empfänger, und signiert**: `noqtis box -p ann.pub -p bob.pub -s me` versiegelt eine Datei für mehrere Personen zugleich, signiert von ihrem Absender; jede von ihnen kann sie öffnen.
- **Ein Schlüsselspeicher**: `noqtis keys` verwahrt die öffentlichen Schlüssel anderer Personen unter deren Namen, zertifiziert sie und findet einen Schlüssel über seine E-Mail-Adresse.
- **S/MIME und CMS**: `noqtis cert` schreibt X.509-Zertifikate für noqtis-Schlüssel, und `noqtis smime` signiert und verschlüsselt E-Mail mit ML-DSA, SLH-DSA und ML-KEM.
- **OpenPGP**: `noqtis pgp` erzeugt Schlüssel der Version 6 (RFC 9580) mit den Post-Quanten-Algorithmen aus RFC 9980 und signiert, verifiziert, verschlüsselt und entschlüsselt mit ihnen.
- **Signierte Repositorys, Commits und Releases**: `noqtis gpg` und `noqtis gpgv` nehmen die Kommandozeilen an, die git, apt und rpm an gpg übergeben, mit diesen Schlüsseln; `noqtis apt sign` und `noqtis rpm sign` signieren ein Repository mit zwei Schlüsseln aus verschiedenen Familien (ML-DSA-87+Ed448 und SLH-DSA), und `noqtis apt hook install` lässt apt sie prüfen ([Leitfaden](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Schlüssel auf einem Token**: `noqtis token` signiert und dekapselt mit Schlüsseln, die auf einem PKCS #11-Token bleiben (einer Smartcard oder einem Hardware-Sicherheitsmodul), und `noqtis seal --token` versiegelt einen Ordner mit einem solchen.
- **Datenträger und Tresore ohne zurückzusetzenden Hardware-Zähler**: `noqtis vault` hält Ordner in einer verschlüsselten Datei, die jedes System ohne Treiber öffnet, und `noqtis luks` entsperrt LUKS2-Volumes über ein cryptsetup-Token-Plugin. Beide öffnen mit einer Passphrase über Argon2id mit 1 GiB und jedem eingetragenen Faktor (FIDO2 hmac-secret, ein PKCS #11-Schlüssel, eine Schlüsseldatei), nie allein über einen Sperrzähler, mit einem Post-Quanten-Wiederherstellungsschlüssel (`noqtis recovery`); neue Passphrasen werden abgeschätzt und schwache abgelehnt ([Leitfaden](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Passphrasengeschützte Schlüssel**: standardmäßig Argon2id, oder PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`), wo Vorschriften es verlangen; `noqtis passwd` ändert die Passphrase.
- **Text-Armor**: `sign -a` und `box -a` schreiben eine Signatur oder eine versiegelte Datei als Text (RFC 7468), zum Einfügen in eine Nachricht.

## Datenherkunft

Eine Kapsel kann auch angeben, woher ihre Daten stammen und welche Form sie haben, in einem Datensatz (`noqtis.data.json`), den das Siegel wie jede andere Datei abdeckt:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Die Datenschicht (`nqd.h`, `-lnqd`) ist eine eigene Bibliothek auf der öffentlichen API, außerhalb des Kerns; siehe `noqtis-data(1)` und `noqtis-data(5)`.

`noqtis seal --env` zeichnet auch die Maschine auf, auf der die Ergebnisse entstanden sind (OS-Release, Pakete, Kernel-Einstellungen, Hashes ausgewählter Dateien), als `noqtis.env.json`, und `noqtis check --env-diff` listet auf, worin sich die prüfende Maschine unterscheidet; siehe `noqtis-env(1)` und [docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Das Repository ist auch eine GitHub Action (`action.yml`): Sie baut `noqtis` aus seinen eigenen Quellen (zwischengespeichert), legt es in den `PATH` und versiegelt, prüft oder berichtet über einen Kapselordner, oder prüft seine Daten auf Drift und seine Quellen auf Änderungen, auf Linux-, macOS- und Windows-Runnern.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Jede Ein- und Ausgabe (`ok`, `status`, `verified`, `changed`, `failed`, `report`, `json`, ...) steht im [CI-Leitfaden](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Installation

Aus einem Paket:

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

Java (JDK 22 oder neuer) bezieht `io.github.rootcoder007:noqtis` von Maven Central; die Bibliothek steckt im jar. Jede Version hat außerdem Archive für Linux, macOS und Windows, mit `install.sh` und `install.ps1` als separaten Dateien daneben: Die Skripte laden das passende Archiv herunter, prüfen es und installieren es. Um aus einem bereits vorhandenen Archiv zu installieren, kopieren Sie dessen `bin/`, `include/`, `lib/` und `share/` in ein Präfix wie `/usr/local`. RPMs und debs gibt es auf Fedora COPR und im openSUSE Build Service.

Um das Kommando später zu aktualisieren, führen Sie `noqtis update` aus: Es aktualisiert eine Homebrew-Kopie mit brew, nennt den Paketmanager, dem jede andere paketierte Kopie gehört, und ersetzt eine von den Installationsskripten angelegte Kopie durch die neueste Version, geprüft gegen deren signierte `SHA256SUMS`. Wenn GitHub nicht erreichbar ist, werden die Release-Dateien auch unter `https://noqtis.dev/rel` bereitgestellt (eine tägliche Kopie der neuesten Version); `NOQTIS_BASE=https://noqtis.dev/rel` lässt die Installationsskripte dorthin zeigen.

Aus diesem Repository:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Die Rezepte für Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void und Wolfi liegen in `packaging/`, die für andere Sammlungen (Nixpkgs, conda-forge, Conan, vcpkg, winget und weitere) in `packaging/community/`. Das AUR hat das Paket. Die [Installationsseite](https://noqtis.dev/start/install/) listet jeden Kanal mit seinem Status.

<a id="build"></a>
## Bauen

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

`-DNQTESTS=OFF` überspringt die Tests; `-DNQFREE=ON` baut die freistehende Bibliothek, die nur die Algorithmen enthält (sie braucht höchstens `memcpy`, `memmove`, `memset` und `strcmp`, auf jeder Optimierungsstufe, was die CI mit GCC und clang auf x86-64 und arm64 prüft; Apples clang fügt für eine macOS-kext `bzero` hinzu; geben Sie ihr eine Zufallsquelle mit `nqsetrng` und, für Argon2id, einen Allokator mit `nqsetal`). Die Installation liefert das Werkzeug `noqtis`, `libnoqtis`, `noqtis.h`, `noqtis.pc`, ein CMake-Paket und die Handbuchseiten (`-DNQMAN=OFF` überspringt sie) sowie die Datenschicht `libnqd` und `nqd.h` (`-DNQDATA=OFF` überspringt sie). Andere Projekte bauen dagegen mit `pkg-config --cflags --libs noqtis` oder `find_package(noqtis CONFIG)` und `target_link_libraries(... noqtis::noqtis)`.

Dasselbe Versiegeln und Prüfen in C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Dokumentation

- Die Website: <https://noqtis.dev/>: Einstieg, Leitfäden, ein Tutorial für [C](https://noqtis.dev/guides/c/), [Python](https://noqtis.dev/guides/py/), [JavaScript](https://noqtis.dev/guides/js/), [R](https://noqtis.dev/guides/r/), [Rust](https://noqtis.dev/guides/rust/), [Go](https://noqtis.dev/guides/go/) und [Java](https://noqtis.dev/guides/java/), das Kapselformat, die API-Referenzen für C, Python, JavaScript, R, Rust, Go und Java, die Kommandozeile und [warum Post-Quanten-Herkunftsnachweise jetzt](https://noqtis.dev/explain/why/).
- Handbuchseiten, mit der Bibliothek installiert: `man noqtis`, `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`, `man nqsign`, `man noqtis-capsule` (Quellen in [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- Die Spezifikation des Kapselformats: [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md); das Format des Datensatzes: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Welche Schlüsselkapselung man wählt (strukturierte oder unstrukturierte Gitter, Codes, Hybride) und wie man sie später wechselt: [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Post-quantensicher signierte apt- und rpm-Repositorys, für Maintainer und Nutzer, mit dem, was jede Version von apt, rpm und dnf damit macht: [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Datenträger- und Tresorverschlüsselung, das Bedrohungsmodell (Evil Maid, Bootkits, Rollback) und der Unterschied zu einem reinen TPM-BitLocker: [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Lauffähige Beispiele: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/), in der CI kompiliert und ausgeführt.

## Mitwirken, Sicherheit, Zitieren

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): Bauen, Tests, Commit-Stil und die Regeln für den Code. Alle halten sich an den [Verhaltenskodex](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): eine Schwachstelle vertraulich melden.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): wie man NOQTIS zitiert.

## Danksagungen

NOQTIS implementiert veröffentlichte Standards und wird gegen die Arbeit anderer geprüft.

- Die Algorithmen sind die aus FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) und FIPS 205 (SLH-DSA) des NIST, die die Entwürfe der Teams von CRYSTALS-Kyber, CRYSTALS-Dilithium und SPHINCS+ standardisieren; HQC, von seinen Einreichern beim NIST-Verfahren; FrodoKEM, vom FrodoKEM-Team, mit dessen bekannten Antworten der Referenzimplementierung noqtis übereinstimmt; X-Wing, von Connolly, Schwabe und Westerbaan; SHA-2 und SHA-3 (FIPS 180-4, FIPS 202); und Ed25519 (RFC 8032; Bernstein, Duif, Lange, Schwabe und Yang).
- Die Testvektoren sind die des NIST, aus dem Automated Cryptographic Validation Protocol, und die von Project Wycheproof.
- Die Prüfungen laufen auf CBMC (beschränkte Beweise), Lean 4 und Mathlib (Beweise der Arithmetik), dudect und Valgrind (Laufzeitverhalten), libFuzzer und ClusterFuzzLite (Fuzzing) sowie OpenSSL 3.5 (Übereinstimmung auf denselben Eingaben).
- Zeitstempel und Evidence Records folgen RFC 3161 und RFC 4998.

Dank auch an die Menschen, die ihre Zeit gegeben haben: Uwe Ligges und seinen Kolleginnen und Kollegen bei CRAN; Jeroen Ooms für R-universe; Mark Padgham und Mauro Lepore im Review von rOpenSci, deren Reviews und Werkzeuge die Prüfungen hier geprägt haben; der Fedora-Community und besonders ihren Systemadministratoren für ihre Hilfe mit COPR; den Maintainern der CRAN Task Views und der Paketsammlungen der Distributionen, die die Anfragen beantwortet und geprüft haben; und allen, die diese Arbeit begutachtet haben.

<a id="licence"></a>
## Lizenz

Lizenziert unter einer der folgenden Lizenzen:

- der Apache License, Version 2.0, mit der LLVM exception ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), oder
- der MIT license ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) oder <https://opensource.org/licenses/MIT>),

nach Ihrer Wahl (SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Die MIT-Option macht noqtis dort nutzbar, wo die Apache License allein es nicht ist: Der Linux-Kernel nimmt Code unter Lizenzen auf, die mit der GPL Version 2 kompatibel sind, darunter MIT, und nicht allein unter Apache-2.0. Geschlossene Produkte, andere Kernel und Treiber können jede der beiden Lizenzen verwenden. Der Kernel-Build (`-DNQKERN=ON`) hält jeden Stack-Frame innerhalb von 1 KiB und bezieht seinen Arbeitsspeicher vom Allokator des Aufrufers; [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) enthält ein Linux-Modul, eine Bibliothek für Windows-Treiber und eine darauf aufbauende macOS-kext. Das Linux-Modul registriert seine Signaturen (ML-DSA, SLH-DSA, Ed25519) sowie X25519/X448 bei der Krypto-API des Kernels.

Sofern Sie nicht ausdrücklich etwas anderes erklären, wird jeder Beitrag, den Sie absichtlich zur Aufnahme in das Werk einreichen, wie in der Apache-2.0-Lizenz definiert, wie oben doppelt lizenziert, ohne zusätzliche Bedingungen.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
