---
name: noqtis
description: >-
  Post-quantum file signing, encryption and verification with the noqtis
  command-line tool (ML-DSA, SLH-DSA, ML-KEM, HQC; OpenPGP v6): hash files,
  make keys, sign and verify files, seal a folder into a signed capsule and
  check it, OpenPGP sign/verify/encrypt/decrypt, and KEM encrypt/decrypt.
  Use when a task asks to sign, verify, hash, encrypt, decrypt or prove a
  folder unchanged with noqtis.
---

# noqtis

`noqtis` is the command-line tool of a C11 post-quantum cryptography
library. Every command is `noqtis <command> [options] [args]`. It never
prompts: a passphrase is only ever read from a descriptor or a variable
(`--pass-fd <n>`, `--pass-env <NAME>`), so it is safe to run with no
terminal.

This skill covers noqtis 0.3.0 (the `main` branch). Release 0.2.2 lacks
`pgp`, `help --json`, the `--json` options of `hash`, `verify`, `keygen`,
`algs` and `version`, and `NOQTIS_ERRORS`. Features that exist only on
unreleased branches (`--profile`, `noqtis gpg`/`gpgv`/`apt`/`rpm`,
ML-DSA-87+Ed448 OpenPGP keys, group messaging) are not in this skill; do
not use them.

## Install

```bash
brew install rootcoder007/noqtis/noqtis      # macOS, Linux
scoop bucket add noqtis https://github.com/rootcoder007/scoop-noqtis
scoop install noqtis/noqtis                  # Windows
docker pull ghcr.io/rootcoder007/noqtis      # container
noqtis --version                             # check: noqtis 0.3.0
```

## Rules for agents

1. **Exit status is the answer.** 0 success (a signature or capsule
   verified), 1 verification failed (bad signature, changed file, digest
   differs), 2 usage, file or library error, 3 a warning (`drift check`,
   `src refresh` only). Check it after every command.
2. **Errors as JSON:** run with `NOQTIS_ERRORS=json` in the environment.
   Each message on stderr is then one line
   `{"command":"verify","level":"error","message":"..."}` (`level` is
   `error` or `warning`), and a command that fails ends with
   `{"command":"verify","exit":2,"status":"error"}` (`status`: `failed`
   for 1, `error` for 2, `warning` for 3). A usage error's message is the
   command's usage text.
3. **Results as JSON:** add `--json` where a command has it: `hash`,
   `verify`, `keygen`, `algs`, `version`, `check`, `inspect`, `chain`,
   `diff`, `report`, `data show|check`, `schema check`, `src`,
   `drift check`, `chunk check`. Other commands (`sign`, `enc`, `dec`,
   `box`, `unbox`, `seal`, `pgp ...`) write files you name and say nothing
   you need to parse: rely on the exit status.
4. **Discover options, do not guess:** `noqtis help --json` lists every
   command as JSON (name, summary, usage, and per usage form the
   subcommand, options with `names`, `value` or `choices`, `required`,
   `repeat`, and positional `args`); `noqtis help --json <command>` gives
   one; `noqtis help <command>` prints the usage text.
5. **Files are never overwritten** without `--force` (`-f`): a second run
   fails with exit 2 instead. Add `--force` only when replacing is meant.
6. **Secret keys** are written owner-only. Keep the secret key file (`k`)
   private and hand out only `k.pub`.
7. Algorithm names come from `noqtis algs` (`--json` for data). Signature:
   `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-*`, `Ed25519`, ...;
   KEM: `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`, `HQC-*`, ... When in
   doubt use `ML-DSA-65` to sign and `ML-KEM-768` to encrypt.

## Common tasks

All examples run in an empty folder; outputs are real.

### Hash a file

```bash
$ printf 'abc' > abc.txt
$ noqtis hash abc.txt
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  abc.txt
$ noqtis hash --json -a sha3-256 abc.txt
{"file":"abc.txt","alg":"sha3-256","digest":"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"}
$ noqtis hash abc.txt > SUMS && noqtis hash -c --json SUMS
{"file":"abc.txt","ok":true}
```

`-a` takes sha224, sha256 (default), sha384, sha512, sha512-224,
sha512-256, sha3-224, sha3-256, sha3-384, sha3-512, shake128, shake256,
kt128, kt256. With `-c`, a changed file prints `"ok":false,"why":"differs"`
and exits 1. The output is the same format as `sha256sum`, which `-c` also
reads.

### Make a key pair

```bash
$ noqtis keygen -a ML-DSA-65 -o me --json
{"alg":"ML-DSA-65","kem":false,"secret":"me","public":"me.pub","passphrase":false}
```

Writes the secret key `me` and the public key `me.pub`. For a key under a
passphrase pass it through the environment, never on the command line:
`NQPASS=... noqtis keygen -a ML-DSA-65 -o me --pass-env NQPASS`; then give
`--pass-env NQPASS` to every command that uses `me`. `--seed <hex>` makes a
deterministic key (tests only).

### Sign and verify a file

```bash
$ printf 'report body\n' > report.txt
$ noqtis sign -k me report.txt                 # writes report.txt.sig
$ noqtis verify --json -p me.pub -s report.txt.sig report.txt
{"file":"report.txt","alg":"ML-DSA-65","valid":true}
$ echo tampered >> report.txt
$ noqtis verify --json -p me.pub -s report.txt.sig report.txt; echo "exit $?"
noqtis verify: report.txt: FAILED: the signature does not verify
{"file":"report.txt","alg":"ML-DSA-65","valid":false,"why":"the signature does not verify"}
exit 1
```

(The `noqtis verify: ...` line is on stderr.) `sign -o <file>` names the
signature, `-a` writes it as text (armored), `-d` makes it deterministic,
`-c <ctx>` binds a context string that `verify -c` must repeat.

### Seal a folder and check it (a capsule)

```bash
$ mkdir data && printf 'id,n\n1,4\n' > data/t.csv
$ noqtis keygen -a ML-DSA-65 -o sealer
ML-DSA-65 key pair: sealer (secret), sealer.pub (public)
$ noqtis seal -k sealer data
sealed data with ML-DSA-65
$ noqtis check --json -p sealer.pub data | head -c 80
{"capsule":"data","ok":true,"partial":false,"result":"success","checks":[{"chec
$ echo '2,5' >> data/t.csv
$ noqtis check -p sealer.pub data > /dev/null; echo "exit $?"
noqtis check: file: a sealed file changed after sealing: restore it from the original, or seal the folder again if the change was intended
exit 1
```

`seal` writes `noqtis.json` (the manifest) and `noqtis.sig` into the
folder. `check --json` prints one object: `ok`, `result`, and `checks`, a
list of `{"check","ok","detail"}`; the failed ones have `"ok":false` and
stderr says what to do. Always pass `-p <key.pub>` of the expected sealer:
without it the key inside the seal is trusted and the report says so.
Sealing a folder again needs no `--force` (the seal is replaced).

### Encrypt and decrypt a file (ML-KEM)

```bash
$ noqtis keygen -a ML-KEM-768 -o bob
ML-KEM-768 key pair: bob (secret), bob.pub (public)
$ printf 'secret plan\n' > plan.txt
$ noqtis box -p bob.pub -o plan.txt.box plan.txt
$ noqtis unbox -k bob -o plan.out plan.txt.box
$ cat plan.out
secret plan
```

`box` takes several `-p` (any one key opens it), `-a` for a text
(armored) stream, `-s <signing key>` to sign inside the encryption (then
`unbox -s <sender.pub>`). A stream that was tampered with makes `unbox`
exit 2 and leaves no output file. `enc`/`dec` are the raw KEM (a shared
secret and a ciphertext), for building your own protocol; use `box` to
encrypt files.

### OpenPGP (RFC 9580, version 6): keys, sign, verify, encrypt, decrypt

```bash
$ noqtis pgp keygen -n "Ada Example <ada@example.org>" -o ada.key
$ noqtis pgp sign -k ada.key --detached -o report.txt.asc report.txt
$ noqtis pgp verify --cert ada.key.pub --content report.txt report.txt.asc
report.txt.asc: OK, signed by Ada Example <ada@example.org> (1366d1df3c0acd50f49204147c20ae1787c49d7ca16260449a4ab1ff2a448f29) at 2026-12-07T00:04:03Z
$ noqtis pgp encrypt --to ada.key.pub -o report.txt.pgp report.txt
$ noqtis pgp decrypt -k ada.key -o report.out report.txt.pgp
```

(The fingerprint and time are those of your key and signature.)
`pgp keygen` writes the secret key `ada.key` and the certificate
`ada.key.pub` (default algorithm `mldsa65-ed25519` with an
`mlkem768-x25519` encryption subkey; `-a ed25519`, `slh-shake-128s`, ...).
`pgp show <key>` prints what a key or certificate says. `pgp sign` without
`--detached` writes a signed message (`--clear` for cleartext); `pgp
verify` exits 0 and names the signer when it verifies, 1 when not.
Messages are armored unless `--binary`. Versions 3 and 4, RSA and
compressed data are not supported.

### Inspect what the tool offers

```bash
$ noqtis algs --json | head -c 79
{"algorithms":[{"name":"ML-DSA-44","type":"sig","pk":1312,"sk":2560,"sig":2420}
$ noqtis version --json
{"version":"0.3.0"}
$ noqtis help --json verify | head -c 70
{"name":"verify","summary":"check a signature","json":true,"forms":[{"
```

## Troubleshooting

- `exit 2` with `report.txt.sig exists (use --force to replace it)`: the
  output file is there; pick a new name or add `--force`.
- `bob is a ML-KEM-768 (KEM) key, not a signature key`: a KEM key given to
  `sign`/`verify`; `me.pub is a ML-DSA-65 key; box and unbox take an
  ML-KEM, ... key`: a signature key given to `box`.
- `pk is protected by a passphrase: give it with --pass-fd <n> or
  --pass-env <name>`: add `--pass-env NAME` with the passphrase in `NAME`.
- `unknown option`: run `noqtis help <command>`; options go after the
  command name.
- A command waits: it is reading standard input because a file argument
  is `-` or missing; give the file.
