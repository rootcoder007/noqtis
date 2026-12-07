# Seal and check a capsule

## Sealing

```sh
$ echo '{"project":"demo","run":42}' > meta.json
$ noqtis seal -k me -m meta.json results
sealed results with ML-DSA-65
```

`seal` lists every regular file under `results/`, records each one's path,
size, SHA-256 and SHA3-256 in `noqtis.json` (canonical JSON, sorted by
path), signs the exact bytes of `noqtis.json` (in formats 2 and 3, of
its head, which holds the Merkle root of the entries but not the list),
checks the new signature
with the public key (`-p`, default `me.pub`) and only then writes
`noqtis.sig`. Sealing again replaces both files.

Two digests are recorded so that a break of either hash alone does not
break the capsule.

### What cannot be sealed

`seal` refuses (exit 2, nothing written) a folder that holds:

- a symbolic link, or a Windows junction or other reparse point;
- a device, pipe or socket;
- a name that is empty, holds a control character, `/`, `\` or `:`, or is
  not valid UTF-8;
- two paths that differ only in ASCII case (`Data.csv` and `data.csv`),
  since they collide on macOS and Windows;
- a NOQTIS secret key file, which would ship with the capsule (keep keys
  outside the folder you seal);
- more than 2,000,000 files, a path over 4096 bytes, folders more than 64
  levels deep, or a manifest over 512 MiB.

It also refuses a folder with an evidence record (`noqtis.ers`), which a
new seal would orphan. A secret key under a passphrase is read with
`--pass-fd` or `--pass-env` (see [keys](https://noqtis.dev/guides/keys/)).

A folder swapped for a link while `seal` or `check` runs is refused, not
followed: files are opened folder by folder from the capsule folder.

Empty folders are not recorded: only files are.

### Metadata

`-m file.json` stores a JSON object (at most 1 MiB) as the manifest's
`meta` field. It is signed with everything else, but NOQTIS does not read
it: put your own provenance there (the command line that made the results,
a dataset DOI, a commit).

### Reproducible capsules

The creation time comes from `SOURCE_DATE_EPOCH` when it is set. A seal
is in format 3 unless `--format` says otherwise: its Merkle
leaves each hold a secret salt, fresh for every seal, so two seals of
the same files differ. `--salt-key` derives the salts from a secret
file of 32 bytes instead:

```sh
$ head -c 32 /dev/urandom > salt.key; chmod 600 salt.key
$ SOURCE_DATE_EPOCH=1767225600 noqtis seal -k me --salt-key salt.key results
sealed results with ML-DSA-65
$ cut -c1-34 results/noqtis.json
{"created":"2026-01-01T00:00:00Z",
```

With the same files, time, salt key and metadata, `noqtis.json` is
byte-identical. Keep the salt key as secret as the signing key: whoever
has it can compute every salt, and so confirm a guess of a file a proof
does not show. The signature still differs between runs (hedged
signing). `--format 1` writes the format of before 0.3.0, which has no
salts (and no proofs), for readers older than 0.3.0.

### With a key on a token

`--token` signs with an ML-DSA or SLH-DSA key kept on a PKCS #11 token (a
smart card or a hardware security module; `noqtis-token(1)`). noqtis
never reads the secret key: the token signs, and the signature is
checked under the token's public key before the seal is written. A key
made by `noqtis token keygen` is marked sensitive and not extractable.
The seal is the same as one made with `-k`, and checks the same way.

```sh
$ export NOQTIS_PKCS11=/usr/lib/softhsm/libsofthsm2.so
$ noqtis token keygen -a ML-DSA-65 --label release -o release.pub \
    --pin-env PIN
$ noqtis seal --token --label release --pin-env PIN results
sealed results with ML-DSA-65
$ noqtis check -p release.pub results
```

`--module <path>` names the module instead of `NOQTIS_PKCS11`; for
`seal`, `-m` is `--meta`, not the module. The PIN is read from
`--pin-fd` or `--pin-env`, never from the command line. HQC keys cannot
be made on a token: PKCS #11 3.2 defines no HQC key type.

The bindings seal with a token key as well: R `nqtokenseal()`, Python
`Token.seal`, Rust `Token::seal`, Go `(*Token).Seal` and Java
`Token.seal`. The npm package has no token support: WebAssembly there
loads no shared library.

## Checking

```sh
$ noqtis check -p me.pub results
```

prints one row per check and a summary, and exits 0 only when every check
passed. A failure never stops the check early: you see everything that is
wrong at once. The rows:

| Row | Passes when |
|---|---|
| `seal.read`, `seal.parse`, `seal.canonical`, `seal.fields`, `seal.format` | `noqtis.sig` is canonical JSON with exactly the fields of its format, `noqtis-seal-1`, `-2` or `-3` |
| `seal.alg`, `seal.context`, `seal.key`, `seal.signature` | a known post-quantum algorithm, the context `noqtis-capsule-1` (`noqtis-capsule-2` and `-3` in formats 2 and 3), a key and signature of the right sizes |
| `manifest.read`, `manifest.digest` | `noqtis.json` is readable and its SHA-256 (in formats 2 and 3, that of its head) is the seal's |
| `key` | the seal's key is the one given with `-p` (or says it was not pinned) |
| `signature` | the signature over `noqtis.json` (or its head) verifies |
| `timestamp` | only when the seal has a timestamp; see [timestamps](https://noqtis.dev/guides/timestamps/) |
| `folder` | the folder could be listed |
| `file` (one per listed file) | present, a regular file, same size, SHA-256 and SHA3-256 |
| `manifest.parse`, `manifest.canonical`, `manifest.fields`, `manifest.format`, `manifest.created`, `manifest.order` | `noqtis.json` is canonical JSON of its format, `noqtis-capsule-1`, `-2` or `-3`, with sorted, unique paths |
| `manifest.merkle` | formats 2 and 3: the Merkle tree over the entries has the root and leaf count the signed head gives |
| `path` | one failing row per bad, duplicate or case-colliding path |
| `extra` | one failing row per file present but not listed |
| `unsafe` | one failing row per link, special file or refused name |

`--json` prints the same as one line of JSON for scripts:

```sh
$ noqtis check --json -p me.pub results |
    jq -r '.checks[] | select(.ok | not) | .detail'
report.txt: size differs
new.txt: not in the manifest
```

## Only for some people

A capsule is not encrypted: anyone with the folder reads its files. To
send one that only chosen people can read, write it as a bundle file
encrypted to their ML-KEM public keys:

```sh
noqtis keygen -a ML-KEM-768 -o ana          # Ana does this once and sends ana.pub
noqtis pack build -k me --to ana.pub --to ben.pub -o results.nqb.box results
```

The bundle is sealed with your key as usual and the file is encrypted to
Ana and Ben, signed by you. Ana checks and unpacks it with her own key;
`-p` also makes sure you sent it:

```sh
noqtis pack check --key ana -p me.pub results.nqb.box
noqtis pack unpack --key ana results.nqb.box results
```

`pack build` records the environment too (`noqtis-pack(1)`); for any
single file, `noqtis box` and `noqtis unbox` do the encryption alone.

## From C

```c
nqrep *rep = NULL;
int rc = nqseal("results", NQMLDSA65, sk, sizeof sk, pk, sizeof pk,
                "{\"project\":\"demo\"}", NULL);
if (rc == NQOK)
  rc = nqchk("results", pk, sizeof pk, &rep);   /* NQOK or NQEVRFY */
for (size_t i = 0; i < nqrepn(rep); i++) {
  const char *check, *detail;
  int ok;
  nqrepi(rep, i, &check, &ok, &detail);
  printf("%-4s %s: %s\n", ok ? "ok" : "FAIL", check, detail);
}
nqrepfree(rep);
```

See [nqseal(3)](https://noqtis.dev/reference/man/nqseal-3/),
[nqchk(3)](https://noqtis.dev/reference/man/nqchk-3/) and
[nqrep(3)](https://noqtis.dev/reference/man/nqrep-3/).
