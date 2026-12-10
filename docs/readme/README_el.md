# NOQTIS <img src="https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/logo/noqtis-hex.svg" align="right" height="139" alt="Εξαγωνικό λογότυπο του NOQTIS" />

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
· **Ελληνικά** · [മലയാളം](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ml.md) · [Roman Urdu](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ur-Latn.md) · [Română](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_ro.md) · [Български](https://github.com/rootcoder007/noqtis/blob/main/docs/readme/README_bg.md)

<sub>Αυτή η μετάφραση μπορεί να υστερεί σε σχέση με το αγγλικό README· η αγγλική έκδοση είναι η έγκυρη.</sub>

</div>

</div>

**Το NOQTIS (nɑːktɪs) σφραγίζει ακριβώς τα αρχεία πίσω από ένα αποτέλεσμα με
μια μετα-κβαντική υπογραφή, ώστε οποιοσδήποτε να μπορεί αργότερα, εκτός
σύνδεσης, να ελέγξει ότι τίποτα δεν άλλαξε — ή να δει τι ακριβώς άλλαξε.**

**N**otary **o**f **Q**uantum-Safe **T**raceable **I**nputs and **S**eals.

![Το NOQTIS σε ενάμισι λεπτό: δημιουργία κλειδιού, καθορισμός του σχήματος ενός πίνακα, σφράγιση ενός φακέλου, έλεγχός του, αλλαγή ενός αρχείου, ο έλεγχος αποτυγχάνει, έπειτα ένας πίνακας που δεν ταιριάζει πια στο σχήμα του· στη συνέχεια η αναφορά σφραγισμένη για δύο άτομα και υπογεγραμμένη, ένα κλειδί στην αποθήκη κλειδιών, υπογεγραμμένο ηλεκτρονικό ταχυδρομείο και μια υπογραφή OpenPGP](https://raw.githubusercontent.com/rootcoder007/noqtis/main/docs/demo.svg)

Ένας σφραγισμένος φάκελος (μια κάψουλα, στα αγγλικά capsule) περιέχει ένα
δηλωτικό (manifest) κάθε αρχείου και μια υπογραφή πάνω του, ώστε ένας
έλεγχος να εντοπίζει κάθε αρχείο που άλλαξε, προστέθηκε ή αφαιρέθηκε και να
δείχνει ποιο κλειδί τον σφράγισε. Το NOQTIS είναι μία βιβλιοθήκη C11 χωρίς
εξαρτήσεις, και ένα εργαλείο γραμμής εντολών. Υλοποιεί τα ML-DSA (FIPS
204), SLH-DSA (FIPS 205), ML-KEM (FIPS 203), SHA-2 και SHA-3, πανομοιότυπα
byte προς byte με τα διανύσματα ελέγχου του NIST, και το HQC (πειραματικά,
σύμφωνα με τα αρχεία γνωστών απαντήσεων αναφοράς του). Για ενθυλάκωση
κλειδιών σε απλά, μη δομημένα πλέγματα διαθέτει το FrodoKEM (ISO/IEC
18033-2 Amd 2, και τα δώδεκα σύνολα παραμέτρων, κάθε γνωστή απάντηση
αναφοράς), καθώς και τα υβριδικά X-Wing (X25519 με ML-KEM-768) και X25519 ή
X448 με FrodoKEM. Ο [οδηγός KEM](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md) λέει ποιο να
επιλέξετε. Διαθέτει bindings για Python, JavaScript, R, Rust, Go και Java.

## Τι δηλώνεται, τι ελέγχεται και τι έχει ελεγχθεί από τρίτους

Η κρυπτογραφία του NOQTIS είναι δικός του κώδικας C, γραμμένος για αυτό το
έργο. Δεν αναθέτει τη δουλειά στο OpenSSL, στο liboqs ή σε οποιαδήποτε άλλη
βιβλιοθήκη.

Κάθε push εκτελεί τα διανύσματα ACVP του NIST και εκείνα του Project
Wycheproof για κάθε αλγόριθμο· οι αριθμοί βρίσκονται στη
[σελίδα ασφάλειας](https://noqtis.dev/security/#test-vectors), και το
`ctest --test-dir build` εκτελεί τους ίδιους ελέγχους στο μηχάνημά σας
(δείτε [Μεταγλώττιση](#build)). Η αντιστοιχία με τα διανύσματα δεν είναι
επικύρωση FIPS: το NOQTIS δεν έχει πιστοποιητικό CAVP ή CMVP. Το ίδιο CI
συγκρίνει το NOQTIS με το OpenSSL 3.5 στις ίδιες εισόδους, εκτελεί τα ίδια
τα apt και dnf σε αποθετήρια που υπέγραψε το NOQTIS (Ubuntu 24.04, Debian
12, 13 και sid, και το rpm του Fedora πάνω στο rpm-sequoia· τα
αποτελέσματα βρίσκονται στο
[docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md#what-each-client-did)),
υπογράφει και επαληθεύει commits και tags του git μέσω του `noqtis gpg`,
και μεταγλωττίζει τα αρχεία έκδοσης για Linux δεύτερη φορά σε έναν καινούριο
runner, αποτυγχάνοντας αν οι δύο μεταγλωττίσεις διαφέρουν έστω και κατά ένα
byte.

Δύο είδη αποδείξεων καλύπτουν τμήματα του κώδικα.
Το [CBMC](https://github.com/rootcoder007/noqtis/blob/main/proofs/cbmc/README.md) δείχνει ότι οι αναλυτές (parsers) μη
αξιόπιστων bytes (DER, base64, JSON) παραμένουν εντός ορίων και δεν
υπερχειλίζουν ποτέ, για κάθε είσοδο έως ένα δηλωμένο μέγεθος. Το
[Lean](https://github.com/rootcoder007/noqtis/blob/main/proofs/lean/README.md) αποδεικνύει την αριθμητική στην οποία
στηρίζεται ο κώδικας C: τις αναγωγές, τις στρογγυλοποιήσεις, τον NTT και
τις κωδικοποιήσεις. Κανένα από τα δύο δεν είναι απόδειξη ολόκληρου του
προγράμματος C, και κάθε README λέει πού σταματούν οι αποδείξεις του.

Κανείς εκτός του έργου δεν έχει ακόμη ελέγξει (audit) τον κώδικα.
Το [docs/review/scope.md](https://github.com/rootcoder007/noqtis/blob/main/docs/review/scope.md) ορίζει ένα πρώτο,
περιορισμένο πεδίο για έναν ανεξάρτητο έλεγχο: ανάλυση αρχείων κλειδιών και
σφραγισμένων εγγραφών, ταυτότητα αλγορίθμων και κακοσχηματισμένες εισόδους,
με δημοσιευμένη μέθοδο και αναπαραγωγό για κάθε εύρημα.

Για να αναφέρετε ιδιωτικά μια ευπάθεια, δείτε το [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md).

## Προστασίες

Τι κάνει το NOQTIS εξ ορισμού που δεν κάνουν τα OpenSSL 4.1.1, wolfSSL
5.9.4 και liboqs 0.16.0, το καθένα ελεγμένο στον πηγαίο κώδικά τους
(το [docs/protections.md](https://github.com/rootcoder007/noqtis/blob/main/docs/protections.md) έχει ολόκληρο τον πίνακα και
από πού προέρχεται κάθε κελί· κανείς εκτός του έργου δεν τον έχει
εξετάσει):

| Εξ ορισμού | NOQTIS | OpenSSL | wolfSSL | liboqs |
|---|---|---|---|---|
| Αποενθυλάκωση ML-KEM και υπογραφή ML-DSA με απόκρυψη (masking, πρώτης τάξης) | ναι | όχι | όχι | όχι |
| Κάθε υπογραφή επαληθεύεται πριν επιστραφεί (έλεγχος σφαλμάτων, fault check) | ναι | όχι | προαιρετικά, μερικώς | όχι |
| Έλεγχος σταθερού χρόνου (valgrind) και dudect στο CI | κάθε push | valgrind ημερησίως | δεν βρέθηκε | valgrind εβδομαδιαίως |
| Υβριδικά και τριμερή προφίλ KEM και υπογραφών | ναι | υβριδικά KEM για TLS | υβριδικά KEM για TLS | όχι |

Οι προστασίες κοστίζουν χρόνο: σε ένα μηχάνημα x86-64, πριν από την
ταχύτερη απόκρυψη και τον διανυσματικό κώδικα της 0.3.0, η αποενθυλάκωση
ML-KEM-768 με απόκρυψη ήταν περίπου 18 φορές πιο αργή από χωρίς απόκρυψη,
και η υπογραφή ML-DSA-44 με απόκρυψη και έλεγχο περίπου 10 φορές πιο αργή
από χωρίς κανένα από τα δύο.
Το [docs/perf.md](https://github.com/rootcoder007/noqtis/blob/main/docs/perf.md) εξηγεί γιατί, τι άλλαξε από τότε και πώς να
πάρετε τον πίνακα δίπλα σε άλλες βιβλιοθήκες, και το `noqtis speed` μετρά
το noqtis στο μηχάνημά σας. Ο κώδικας ML-KEM και ML-DSA που διανέμει το
liboqs έχει αποδείξεις ελεγμένες από μηχανή (CBMC σε όλο τον κώδικα C του,
HOL Light για τη συμβολική του γλώσσα) που το NOQTIS δεν έχει.

## Σταθερότητα API και ABI

Η 0.3.0 είναι η πρώτη έκδοση της οποίας η διεπαφή C προορίζεται να
διαρκέσει. Από αυτήν και έπειτα, οι συναρτήσεις, οι τύποι και οι σταθερές
των `include/noqtis.h` και `include/nqd.h` διατηρούν τη σημασία τους, και η
κοινόχρηστη βιβλιοθήκη διατηρεί το soname `libnoqtis.so.0` και την έκδοση
συμβόλων `NOQTIS_0`. Ένα πρόγραμμα μεταγλωττισμένο με την 0.3.0 εκτελείται
με κάθε μεταγενέστερη έκδοση 0.x: οι μεταγενέστερες εκδόσεις προσθέτουν
στη διεπαφή και δεν αφαιρούν ούτε αλλάζουν ό,τι υπάρχει ήδη. Το CI
συγκρίνει το ABI κάθε μεταγλώττισης με την τελευταία έκδοση (abidiff του
libabigail, `packaging/abi.sh`) και αποτυγχάνει σε μη συμβατή αλλαγή. Τα
αρχεία που γράφει η 0.3.0 (κάψουλες, αρχεία κλειδιών, υπογραφές)
παραμένουν αναγνώσιμα από τις μεταγενέστερες εκδόσεις.

```sh
noqtis keygen -a ML-DSA-65 -o me        # me (secret key), me.pub (public key)
noqtis seal -k me results/              # writes results/noqtis.json and noqtis.sig
noqtis check -p me.pub results/         # exit 0: every file is exactly as sealed
echo oops >> results/report.txt
noqtis check -p me.pub results/         # exit 1: "report.txt: size differs"
```

## Εγγυήσεις ασφάλειας

- Κάθε αρχείο που αναφέρει η σφραγίδα βρίσκεται στον φάκελο, byte προς
  byte: ίδιο μέγεθος, ίδιο SHA-256 και ίδιο SHA3-256 (για να αλλάξει ένα
  αρχείο χωρίς να αλλάξουν και οι δύο κατακερματισμοί θα χρειαζόταν
  σύγκρουση στο SHA-256 και στο SHA3-256).
- Κανένα αρχείο δεν προστέθηκε, αφαιρέθηκε ή μετονομάστηκε, και δεν
  παρεμβλήθηκε κανένας σύνδεσμος ή ειδικό αρχείο.
- Η ίδια η λίστα είναι ακριβώς αυτό που υπέγραψε ο κάτοχος του μυστικού
  κλειδιού, με μια υπογραφή (ML-DSA ή SLH-DSA) σχεδιασμένη να αντέχει σε
  επιθέσεις κβαντικών υπολογιστών, που θα έσπαγαν τις υπογραφές RSA και
  ελλειπτικών καμπυλών.
- Με `-p key.pub`, ήταν αυτό το κλειδί που τη σφράγισε· χωρίς `-p`, μόνο ότι
  *κάποιος* το έκανε (οποιοσδήποτε μπορεί να φτιάξει μια κάψουλα που περνά
  τον έλεγχο χωρίς `-p`), και η αναφορά το λέει.
- Οτιδήποτε δεν μπορεί να ελέγξει το NOQTIS είναι αποτυχημένος έλεγχος,
  ποτέ σιωπηλή επιτυχία.

**Δεν** αποδεικνύει ότι ένα αποτέλεσμα είναι σωστό, πότε σφραγίστηκε (εκτός
αν φέρει χρονοσφραγίδα) ή σε ποιον ανήκει ένα κλειδί: δείτε
[τι αποδεικνύει ένας έλεγχος](https://noqtis.dev/guides/others/)
και το [μοντέλο απειλών](https://noqtis.dev/security/).

## Αρχές σχεδιασμού

- **Αποδεικτικά στοιχεία που ζουν περισσότερο από τα πιστοποιητικά τους**:
  το `noqtis ers` διατηρεί δίπλα στη σφραγίδα μια εγγραφή αποδεικτικών
  στοιχείων RFC 4998, που ανανεώνεται πριν λήξει το πιστοποιητικό μιας
  αρχής χρονοσήμανσης ή αποδυναμωθεί ένας κατακερματισμός, ώστε το πότε
  σφραγίστηκε ένας φάκελος να παραμένει αποδείξιμο για δεκαετίες.
- **Απόκρυψη πρώτης τάξης**: η υπογραφή ML-DSA, η αποενθυλάκωση ML-KEM και
  HQC (του FrodoKEM είναι σταθερού χρόνου, χωρίς απόκρυψη), ο
  κατακερματισμός με μυστικό κλειδί του SLH-DSA και η υπογραφή Ed25519
  λειτουργούν σε δύο τυχαία μερίδια (shares) του κλειδιού, ελεγμένα στο CI
  με προσομοιωμένη ανάλυση ισχύος πρώτης τάξης (TVLA)· δεν έχει γίνει
  καμία μέτρηση σε υλικό.
- **Υπογραφές ελεγμένες πριν την αποδέσμευση**: με αρχείο κλειδιού έκδοσης
  2 (τα `noqtis keygen` και `noqtis passwd` το γράφουν από την 0.3.0), ένα
  μεμονωμένο σφάλμα σε οποιοδήποτε αποθηκευμένο byte ενός κλειδιού
  υπογραφής, ή ένας μεμονωμένος παραλειφθείς έλεγχος κατά την υπογραφή,
  καταλήγει σε NQEFLT και καμία υπογραφή δεν αποδεσμεύεται. Εκτός αυτού του
  ελέγχου βρίσκονται δύο συντονισμένα σφάλματα, κλειδιά σε token, κλειδιά
  KEM και κλειδιά έκδοσης 1, των οποίων τα πεδία που περιέχουν μόνο
  τυχαιότητα μπορούν ακόμη να δώσουν έγκυρη υπογραφή.
- **Αυτοέλεγχος**: το `noqtis selftest` (και το `nqselftest()` σε κάθε
  binding) εκτελεί γνωστές απαντήσεις για κάθε οικογένεια αλγορίθμων (το
  SLH-DSA μόνο μέσω της παραγωγής κλειδιών του· το `nqselftest(3)`
  απαριθμεί τους ελέγχους) σε περίπου ένα δέκατο του δευτερολέπτου.
- **HTTPS χωρίς τίποτε άλλο**: τα `noqtis get` και `nqhreq` (σε κάθε binding
  εκτός από τη JavaScript) ανακτούν μέσω TLS 1.3, ή TLS 1.2 για διακομιστή
  χωρίς αυτό, με τον δικό της πελάτη TLS της βιβλιοθήκης και τις άγκυρες
  εμπιστοσύνης του συστήματος (στο macOS τις ρυθμίσεις εμπιστοσύνης της
  Κλειδοθήκης)· χωρίς OpenSSL, χωρίς libcurl, μία προθεσμία για ολόκληρο το
  αίτημα, ένας διακομιστής μεσολάβησης http:// όταν ζητηθεί
  ([τι ελέγχει](https://noqtis.dev/security/)).
- **Κρυπταλγόριθμοι και κατακερματισμοί για άλλα πρωτόκολλα**: AES-SIV
  (RFC 5297) και AES-GCM-SIV (RFC 8452), που παραμένουν ασφαλείς όταν ένα
  nonce επαναλαμβάνεται, ο κρυπταλγόριθμος ροής ChaCha20 (RFC 8439, χωρίς
  αυθεντικοποίηση) και το KangarooTwelve (RFC 9861), το καθένα σε κάθε
  binding και ελεγμένο έναντι του RFC του.
- **Διανυσματικός κώδικας που επιλέγεται κατά την εκτέλεση**: σε x86-64,
  οι διαδρομές AVX2 (μετασχηματισμοί ML-KEM και ML-DSA, Keccak, SHA-256,
  FrodoKEM, η απόκρυψη) και οι επεκτάσεις SHA υπάρχουν σε κάθε
  μεταγλώττιση και χρησιμοποιούνται όταν ο επεξεργαστής τις διαθέτει· σε
  arm64, οι εντολές SHA-256. Δίνουν τα ίδια bytes με τον φορητό κώδικα C,
  κάτι που οι έλεγχοι επαληθεύουν και προς τις δύο κατευθύνσεις· το
  `NOQTIS_NOSIMD=1` τις απενεργοποιεί.
- **Ενσωματωμένα συστήματα**: το `-DNQFREE=ON` μεταγλωττίζει μόνο τους
  αλγορίθμους, για υλικολογισμικό και πυρήνες: χωρίς λειτουργικό σύστημα,
  με τυχαιότητα από τον καλούντα και χωρίς εκχωρητή μνήμης εκτός από το
  Argon2id, που λαμβάνει έναν από τον καλούντα (`nqsetal`).

## Ηλεκτρονικό ταχυδρομείο, διαχείριση κλειδιών και υλικά tokens

Τα ίδια κλειδιά υπογράφουν και κρυπτογραφούν και για ανθρώπους, στις μορφές
που ήδη διαβάζουν τα εργαλεία ταχυδρομείου και κλειδιών:

- **Πολλοί παραλήπτες, και υπογεγραμμένο**: το `noqtis box -p ann.pub -p bob.pub -s me`
  σφραγίζει ένα αρχείο για πολλά άτομα ταυτόχρονα, υπογεγραμμένο από τον
  αποστολέα του· οποιοσδήποτε από αυτούς μπορεί να το ανοίξει.
- **Αποθήκη κλειδιών**: το `noqtis keys` διατηρεί τα δημόσια κλειδιά άλλων
  ανθρώπων υπό τα ονόματά τους, τα πιστοποιεί και βρίσκει ένα κλειδί από τη
  διεύθυνση ηλεκτρονικού ταχυδρομείου του.
- **S/MIME και CMS**: το `noqtis cert` γράφει πιστοποιητικά X.509 για
  κλειδιά noqtis, και το `noqtis smime` υπογράφει και κρυπτογραφεί
  αλληλογραφία με ML-DSA, SLH-DSA και ML-KEM.
- **OpenPGP**: το `noqtis pgp` δημιουργεί κλειδιά έκδοσης 6 (RFC 9580) με
  τους μετα-κβαντικούς αλγορίθμους του RFC 9980, και
  υπογράφει, επαληθεύει, κρυπτογραφεί και αποκρυπτογραφεί με αυτά.
- **Υπογεγραμμένα αποθετήρια, commits και εκδόσεις**: τα `noqtis gpg` και
  `noqtis gpgv` δέχονται τις γραμμές εντολών που δίνουν στο gpg το git, το
  apt και το rpm, με αυτά τα κλειδιά· τα `noqtis apt sign` και
  `noqtis rpm sign` υπογράφουν ένα αποθετήριο με δύο κλειδιά από
  διαφορετικές οικογένειες (ML-DSA-87+Ed448 και SLH-DSA), και το
  `noqtis apt hook install` κάνει το apt να τα ελέγχει
  ([οδηγός](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md)).
- **Κλειδιά σε token**: το `noqtis token` υπογράφει και αποενθυλακώνει με
  κλειδιά που παραμένουν σε ένα token PKCS #11 (μια έξυπνη κάρτα ή μια
  μονάδα ασφαλείας υλικού, HSM), και το `noqtis seal --token` σφραγίζει
  έναν φάκελο με ένα τέτοιο κλειδί.
- **Δίσκοι και θησαυροφυλάκια χωρίς υλικό μετρητή προς μηδενισμό**:
  το `noqtis vault` διατηρεί φακέλους σε ένα κρυπτογραφημένο αρχείο που
  κάθε σύστημα ανοίγει χωρίς πρόγραμμα οδήγησης, και το `noqtis luks`
  ξεκλειδώνει τόμους LUKS2 μέσω ενός πρόσθετου token του cryptsetup. Και τα
  δύο ανοίγουν με φράση πρόσβασης μέσω Argon2id στο 1 GiB και με κάθε
  εγγεγραμμένο παράγοντα (FIDO2 hmac-secret, κλειδί PKCS #11, αρχείο
  κλειδιού), ποτέ μόνο μέσω ενός μετρητή κλειδώματος, με ένα μετα-κβαντικό
  κλειδί ανάκτησης (`noqtis recovery`)· η ισχύς των νέων φράσεων πρόσβασης
  εκτιμάται και οι αδύναμες απορρίπτονται
  ([οδηγός](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md)).
- **Κλειδιά προστατευμένα με φράση πρόσβασης**: Argon2id εξ ορισμού, ή
  PBKDF2-HMAC-SHA-256 (`--kdf pbkdf2`) όπου το απαιτούν οι κανόνες· το
  `noqtis passwd` αλλάζει τη φράση πρόσβασης.
- **Θωράκιση κειμένου (armor)**: τα `sign -a` και `box -a` γράφουν μια
  υπογραφή ή ένα σφραγισμένο αρχείο ως κείμενο (RFC 7468), για επικόλληση
  σε ένα μήνυμα.

## Προέλευση δεδομένων

Μια κάψουλα μπορεί επίσης να λέει από πού προήλθαν τα δεδομένα της και τι
μορφή έχουν, σε μια εγγραφή δεδομένων (`noqtis.data.json`) που η σφραγίδα
καλύπτει όπως κάθε άλλο αρχείο:

```sh
noqtis data add --url https://example.org/a.csv --retrieved now results data/a.csv
noqtis seal -k me results/
noqtis data check results/              # exit 1 when a file no longer matches its record
```

Το επίπεδο δεδομένων (`nqd.h`, `-lnqd`) είναι μια ξεχωριστή βιβλιοθήκη πάνω
στο δημόσιο API, εκτός του πυρήνα· δείτε `noqtis-data(1)` και
`noqtis-data(5)`.

Το `noqtis seal --env` καταγράφει επίσης το μηχάνημα στο οποίο προέκυψαν τα
αποτελέσματα (έκδοση λειτουργικού, πακέτα, ρυθμίσεις πυρήνα,
κατακερματισμοί επιλεγμένων αρχείων) ως `noqtis.env.json`, και το
`noqtis check --env-diff` απαριθμεί σε τι διαφέρει το μηχάνημα που
ελέγχει· δείτε `noqtis-env(1)` και
[docs/guides/env.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/env.md).

## GitHub Action

Το αποθετήριο είναι επίσης ένα GitHub Action (`action.yml`): μεταγλωττίζει
το `noqtis` από τον δικό του πηγαίο κώδικα (με προσωρινή αποθήκευση), το
βάζει στο `PATH` και σφραγίζει, ελέγχει ή συντάσσει αναφορά για έναν φάκελο
κάψουλας, ή ελέγχει τα δεδομένα του για απόκλιση (drift) και τις πηγές του
για αλλαγές, σε runners Linux, macOS και Windows.

```yaml
- id: check
  uses: rootcoder007/noqtis@v0.3.0
  with:
    mode: check                # seal, check, report, drift, refresh or install
    dir: results
    pub: keys/release.pub      # the key the seal must carry
- run: echo "${{ steps.check.outputs.verified }} files match the seal"
```

Κάθε είσοδος και έξοδος (`ok`, `status`, `verified`, `changed`, `failed`,
`report`, `json`, ...) βρίσκεται στον [οδηγό CI](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/ci.md).

## Εγκατάσταση

Από πακέτο:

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

Η Java (JDK 22 ή νεότερο) παίρνει το `io.github.rootcoder007:noqtis` από
το Maven Central· η βιβλιοθήκη βρίσκεται μέσα στο jar. Κάθε έκδοση έχει
επίσης αρχεία για Linux, macOS και Windows, με τα `install.sh` και
`install.ps1` ως ξεχωριστά αρχεία δίπλα τους: τα σενάρια κατεβάζουν το
σωστό αρχείο, το ελέγχουν και το εγκαθιστούν. Για εγκατάσταση από αρχείο
που έχετε ήδη, αντιγράψτε τα `bin/`, `include/`, `lib/` και `share/` του σε
ένα πρόθεμα όπως `/usr/local`. Υπάρχουν RPM και deb στο Fedora COPR και στο
openSUSE Build Service.

Για να ενημερώσετε την εντολή αργότερα, εκτελέστε `noqtis update`:
αναβαθμίζει ένα αντίγραφο Homebrew με το brew, κατονομάζει τον διαχειριστή
πακέτων στον οποίο ανήκει κάθε άλλο πακεταρισμένο αντίγραφο, και
αντικαθιστά ένα αντίγραφο που έφτιαξαν τα σενάρια εγκατάστασης με τη
νεότερη έκδοση, ελεγμένη έναντι του υπογεγραμμένου `SHA256SUMS` της. Όταν το
GitHub δεν είναι προσβάσιμο, τα αρχεία της έκδοσης διατίθενται επίσης στο
`https://noqtis.dev/rel` (ημερήσιο αντίγραφο της τελευταίας έκδοσης)· το
`NOQTIS_BASE=https://noqtis.dev/rel`
στρέφει εκεί τα σενάρια εγκατάστασης.

Από αυτό το αποθετήριο:

```sh
docker build -t noqtis .             # container
nix build                            # Nix (flake.nix)
pip install ./bindings/py            # Python
R CMD INSTALL bindings/r             # R
sh bindings/npm/build.sh             # JavaScript (needs wasi-sdk)
sh bindings/java/build.sh            # Java (FFM, no JNI)
sh packaging/pkgtest.sh arch         # one distribution recipe (see the script)
```

Οι συνταγές για Alpine, Arch, Debian, Fedora, Gentoo, Homebrew, Void και
Wolfi βρίσκονται στο `packaging/`, και εκείνες για άλλες συλλογές (Nixpkgs,
conda-forge, Conan, vcpkg, winget και άλλες) στο `packaging/community/`.
Το AUR έχει το πακέτο. Η
[σελίδα εγκατάστασης](https://noqtis.dev/start/install/) απαριθμεί κάθε
κανάλι με την κατάστασή του.

<a id="build"></a>
## Μεταγλώττιση

```sh
cmake -S . -B build                  # static library; -DNQSHARED=ON for shared
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix ~/.local
```

Το `-DNQTESTS=OFF` παραλείπει τους ελέγχους· το `-DNQFREE=ON` μεταγλωττίζει
την αυτόνομη (freestanding) βιβλιοθήκη μόνο με τους αλγορίθμους (χρειάζεται
το πολύ τα `memcpy`, `memmove`, `memset` και `strcmp`, σε κάθε επίπεδο
βελτιστοποίησης, κάτι που το CI ελέγχει με GCC και clang σε x86-64 και
arm64· το clang της Apple προσθέτει το `bzero` για ένα kext του macOS·
δώστε της μια πηγή τυχαιότητας με `nqsetrng` και, για το Argon2id, έναν
εκχωρητή με `nqsetal`). Η εγκατάσταση δίνει το εργαλείο `noqtis`, τα
`libnoqtis`, `noqtis.h`, `noqtis.pc`, ένα πακέτο CMake και τις σελίδες
εγχειριδίου (το `-DNQMAN=OFF` τις παραλείπει), καθώς και το επίπεδο
δεδομένων `libnqd` και `nqd.h` (το `-DNQDATA=OFF` τα παραλείπει). Άλλα έργα
μεταγλωττίζονται με αυτήν μέσω `pkg-config --cflags --libs noqtis` ή
`find_package(noqtis CONFIG)` και `target_link_libraries(... noqtis::noqtis)`.

Η ίδια σφράγιση και ο ίδιος έλεγχος από C (`cc prog.c $(pkg-config --cflags --libs noqtis)`):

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

## Τεκμηρίωση

- Ο ιστότοπος: <https://noqtis.dev/>: πρώτα βήματα, οδηγοί, εκπαιδευτικό
  υλικό για
  [C](https://noqtis.dev/guides/c/),
  [Python](https://noqtis.dev/guides/py/),
  [JavaScript](https://noqtis.dev/guides/js/),
  [R](https://noqtis.dev/guides/r/),
  [Rust](https://noqtis.dev/guides/rust/),
  [Go](https://noqtis.dev/guides/go/) και
  [Java](https://noqtis.dev/guides/java/), η μορφή της κάψουλας,
  οι αναφορές API για C, Python, JavaScript, R, Rust, Go και Java, η
  γραμμή εντολών, και
  [γιατί μετα-κβαντική προέλευση τώρα](https://noqtis.dev/explain/why/).
- Σελίδες εγχειριδίου, εγκατεστημένες με τη βιβλιοθήκη: `man noqtis`,
  `man noqtis-seal`, `man noqtis-inspect`, `man noqtis-timestamp`,
  `man nqsign`, `man noqtis-capsule` (πηγές στο [man/](https://github.com/rootcoder007/noqtis/tree/main/man/)).
- Η προδιαγραφή της μορφής της κάψουλας:
  [docs/spec/capsule.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/capsule.md)· η μορφή της εγγραφής
  δεδομένων: [docs/spec/data.md](https://github.com/rootcoder007/noqtis/blob/main/docs/spec/data.md).
- Ποια ενθυλάκωση κλειδιών να επιλέξετε (δομημένα ή μη δομημένα πλέγματα,
  κώδικες, υβριδικά), και πώς να την αλλάξετε αργότερα:
  [docs/guides/kem-choice.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/kem-choice.md).
- Αποθετήρια apt και rpm με μετα-κβαντική υπογραφή, για συντηρητές και
  χρήστες, με το τι κάνει με αυτά κάθε έκδοση των apt, rpm και dnf:
  [docs/guides/pq-repo-signing.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/pq-repo-signing.md).
- Κρυπτογράφηση δίσκων και θησαυροφυλακίων, το μοντέλο απειλών (evil maid,
  bootkits, επαναφορά σε παλαιότερη έκδοση/rollback) και σε τι διαφέρει από
  ένα BitLocker μόνο με TPM:
  [docs/guides/disk-and-vault.md](https://github.com/rootcoder007/noqtis/blob/main/docs/guides/disk-and-vault.md).
- Εκτελέσιμα παραδείγματα: [docs/examples/](https://github.com/rootcoder007/noqtis/tree/main/docs/examples/),
  μεταγλωττισμένα και εκτελεσμένα στο CI.

## Συνεισφορά, ασφάλεια, παραπομπή

- [CONTRIBUTING.md](https://github.com/rootcoder007/noqtis/blob/main/CONTRIBUTING.md): μεταγλώττιση, έλεγχοι, ύφος των
  commits και οι κανόνες για τον κώδικα. Όλοι τηρούν τον
  [Κώδικα Δεοντολογίας](https://github.com/rootcoder007/noqtis/blob/main/CODE_OF_CONDUCT.md).
- [SECURITY.md](https://github.com/rootcoder007/noqtis/blob/main/SECURITY.md): αναφέρετε ιδιωτικά μια ευπάθεια.
- [CITATION.cff](https://github.com/rootcoder007/noqtis/blob/main/CITATION.cff): πώς να παραπέμψετε στο NOQTIS.

## Ευχαριστίες

Το NOQTIS υλοποιεί δημοσιευμένα πρότυπα και ελέγχεται έναντι της δουλειάς
άλλων ανθρώπων.

- Οι αλγόριθμοι είναι εκείνοι των FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) και
  FIPS 205 (SLH-DSA) του NIST, που τυποποιούν τους σχεδιασμούς των ομάδων
  CRYSTALS-Kyber, CRYSTALS-Dilithium και SPHINCS+· το HQC, των
  υποβαλλόντων του στη διαδικασία του NIST· το FrodoKEM, της ομάδας
  FrodoKEM, με τις γνωστές απαντήσεις της υλοποίησης αναφοράς της οποίας
  συμφωνεί το noqtis· το X-Wing, των Connolly, Schwabe και Westerbaan· τα
  SHA-2 και SHA-3 (FIPS 180-4, FIPS 202)· και το Ed25519 (RFC 8032·
  Bernstein, Duif, Lange, Schwabe και Yang).
- Τα διανύσματα ελέγχου είναι του NIST, από το Automated Cryptographic
  Validation Protocol, και του Project Wycheproof.
- Οι έλεγχοι βασίζονται στα CBMC (φραγμένες αποδείξεις), Lean 4 και
  Mathlib (αποδείξεις της αριθμητικής), dudect και Valgrind (χρονισμός),
  libFuzzer και ClusterFuzzLite (fuzzing) και OpenSSL 3.5 (συμφωνία στις
  ίδιες εισόδους).
- Οι χρονοσφραγίδες και οι εγγραφές αποδεικτικών στοιχείων ακολουθούν τα
  RFC 3161 και RFC 4998.

Ευχαριστούμε επίσης τους ανθρώπους που αφιέρωσαν τον χρόνο τους: τον Uwe
Ligges και τους συναδέλφους του στο CRAN· τον Jeroen Ooms, για το
R-universe· τον Mark Padgham και τον Mauro Lepore, στην αξιολόγηση του
rOpenSci, των οποίων οι αξιολογήσεις και τα εργαλεία διαμόρφωσαν τους
ελέγχους εδώ· την κοινότητα του Fedora, και ιδιαίτερα τους διαχειριστές
συστημάτων της, για τη βοήθειά τους με το COPR· τους συντηρητές των CRAN
Task Views και των συλλογών πακέτων των διανομών που απάντησαν στα αιτήματα
και τα εξέτασαν· και όλους όσοι εξέτασαν αυτή τη δουλειά.

## Άδεια χρήσης

Διατίθεται, κατ' επιλογή σας, υπό μία από τις εξής άδειες:

- την Apache License, Version 2.0, με την εξαίρεση LLVM (LLVM exception)
  ([LICENSE-APACHE](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-APACHE)), ή
- την άδεια MIT ([LICENSE-MIT](https://github.com/rootcoder007/noqtis/blob/main/LICENSE-MIT) ή
  <https://opensource.org/licenses/MIT>),

(SPDX: `MIT OR Apache-2.0 WITH LLVM-exception`).

Η επιλογή MIT κάνει το noqtis χρησιμοποιήσιμο εκεί όπου η Apache License
μόνη της δεν είναι: ο πυρήνας Linux δέχεται κώδικα υπό άδειες συμβατές με
τη GPL έκδοση 2, ανάμεσά τους η MIT, και όχι υπό την Apache-2.0 μόνη της.
Κλειστά προϊόντα, άλλοι πυρήνες και προγράμματα οδήγησης μπορούν να
χρησιμοποιούν οποιαδήποτε από τις δύο άδειες. Η μεταγλώττιση για πυρήνα
(`-DNQKERN=ON`) κρατά κάθε πλαίσιο στοίβας εντός 1 KiB και παίρνει τη μνήμη
εργασίας της από τον εκχωρητή του καλούντα· το [kernel/](https://github.com/rootcoder007/noqtis/tree/main/kernel/) περιέχει
ένα άρθρωμα Linux, μια βιβλιοθήκη για προγράμματα οδήγησης Windows και ένα
kext του macOS χτισμένα πάνω της. Η μονάδα για Linux καταχωρίζει τις υπογραφές της (ML-DSA, SLH-DSA, Ed25519) και τα X25519/X448 στο κρυπτογραφικό API του πυρήνα.

Εκτός αν δηλώσετε ρητά κάτι διαφορετικό, κάθε συνεισφορά που υποβάλλετε
σκόπιμα για συμπερίληψη στο έργο, όπως ορίζεται στην άδεια Apache-2.0, θα
διατίθεται υπό διπλή άδεια όπως παραπάνω, χωρίς πρόσθετους όρους ή
προϋποθέσεις.

<!-- source: README.md SHA256 67d0fda34b96880176f6f93e7e82d7f45ac4b6c11de01eedefee56e36fa8433c -->
