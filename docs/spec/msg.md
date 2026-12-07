# Group messaging: MLS with post-quantum cipher suites

This document specifies the end-to-end encrypted group messaging of
noqtis: the library functions `nqid*` and `nqgr*` of `noqtis.h`
(`nqgr(3)`), the reference client `noqtis chat` and its relay
(`noqtis-chat(1)`). The protocol is Messaging Layer Security, MLS 1.0
(RFC 9420), profiled as section 3 says, with the cipher suites of
section 4. Nothing here is new cryptography except the three-part KEM
combiner of section 4.2, noqtis's max profile KEM.

**Status.** An implementation for review, not a reviewed product.
Section 10 lists what must be examined by people outside this project
before anyone relies on it where a failure would hurt someone.

## 1. Terms

*Member*: a device in a group, holding one leaf of the group's ratchet
tree. *Relay*: the store-and-forward server (the MLS "Delivery
Service", RFC 9420 section 3 and RFC 9750); it is not trusted for
confidentiality or integrity. *Epoch*: the period between two Commits;
each has its own keys. *Identity*: a name and a signature key pair.

## 2. Threat model

### 2.1 What is protected

- **Confidentiality of message content** against everyone outside the
  group's current membership, including the relay and the network,
  and including an adversary who records traffic now and has a
  cryptographically relevant quantum computer later ("harvest now,
  decrypt later"): every key exchange runs through ML-KEM-1024 and
  FrodoKEM-1344 (section 4), and the symmetric parts use 256-bit keys.
- **Integrity and sender authentication within the group**: every
  message is signed by its sender's signature key (ML-DSA-87 or
  SLH-DSA-SHAKE-256s, both post-quantum) and encrypted under an AEAD;
  a member can tell which member sent a message. A changed byte, a
  replay, a message of another epoch or one older than one already
  opened is refused, and the group's state does not change (`tests/tmls.c`).
- **Forward secrecy (FS)**: keys are deleted as soon as they are used
  (RFC 9420 section 9.2): a ratchet's key for one message is gone once
  that message is opened, an epoch's secrets are gone once the next
  epoch starts. Stealing a device's state now does not reveal messages
  whose keys were already deleted.
- **Post-compromise security (PCS)**: when a member whose state was
  stolen later makes a Commit (an "update", `nqgrcmt` with nothing to
  add or remove), new path secrets are encrypted to keys the thief does
  not have, and the thief's copy cannot follow (`tests/tmls.c`: a saved
  copy of a member's state cannot open the next epoch's messages or
  Commits). PCS holds only from the compromised member's next own
  Commit, and only if the thief is not still on the device.
- **Membership agreement**: all members of an epoch agree on the tree
  (its hash is in the GroupContext), the transcript of Commits and the
  epoch authenticator (RFC 9420 section 8.7), which an application can
  show for comparison.

### 2.2 What the relay and the network still see

The relay sees, in the clear, for every message: the group id, the
epoch, the content type (application message or Commit), the size
(padded to 32 bytes) and the time; for KeyPackages and Welcome
messages: the name they are filed under. From connection patterns it
learns who fetches which mailbox and group log, and so who is in which
group, and the network address of every client. The reference relay
has no accounts and no access control: anyone who can reach it can
read every queue (all of it ciphertext) and post to any queue (members
refuse what does not verify). Hiding this metadata needs more than MLS
(a mix network, private information retrieval, sealed-sender
techniques) and is not attempted.

### 2.3 What is NOT protected

- **A device that is compromised while in use**: an attacker who controls
  a member's device reads what the member reads and signs what the
  member signs. MLS heals only after the attacker loses access and the
  member commits.
- **A malicious member**: members see every message of their epochs and
  can pass them on. A removed member keeps what it already read.
- **Substituted identities**, unless people compare fingerprints
  (section 7). The relay hands out KeyPackages; a relay or anyone who
  can post to it can file a KeyPackage under someone else's name. The
  signature on a KeyPackage proves only possession of the key in it.
- **Deniability**: messages carry signatures that every member can
  verify and show to others. Nothing here is deniable.
- **Availability**: the relay can drop, delay or withhold messages,
  and anyone can take a person's published KeyPackages. Messages are
  refused when they arrive out of order (section 5.6), so a relay that
  reorders causes loss, not forgery.
- **Rollback of saved state**: loading an older saved state brings back
  keys deleted since (section 8). The caller must keep only the newest.
- **Traffic analysis** (section 2.2), timing, and message sizes beyond
  the 32-byte padding.
- **Side channels** beyond what the primitives guarantee: the
  primitives are constant time and ML-KEM decapsulation is masked, but
  the group code (parsing, tree handling) is not designed against
  power or electromagnetic analysis, and the multi-KEM's
  FrodoKEM key generation runs at every decapsulation.

## 3. Protocol profile (RFC 9420)

Implemented, as RFC 9420 specifies them: the presentation language and
variable-length vectors (section 2.1); labeled hashing, signing and
encryption (5.1, 5.2); credentials of type basic (5.3); FramedContent,
its signature and PrivateMessage with sender data encryption (6, 6.3);
the ratchet tree: array tree math (appendix C), leaf and parent nodes,
resolution, filtered direct path, tree hash, parent hash and its
verification (4.1, 7.1-7.9); UpdatePath generation and processing (7.5,
7.6); extending and truncating the tree (7.7); the key schedule, the
transcript hashes, the exporter and the epoch authenticator (8); the
secret tree, its ratchets and the deletion schedule (9); KeyPackages and
their validation (10); group creation (11); Add and Remove proposals
committed by value; Commit creation and processing (12.4.1, 12.4.2);
Welcome, with the ratchet_tree extension in the GroupInfo (12.4.3.1,
12.4.3.3).

Profile choices:

- A group has at most 1,024 leaves (NQLMAXL): a tree with more, in a
  Welcome or a saved state, is refused as it is read, and a Commit that
  would need more is refused (`NQELIM`).
- Every Commit made here carries an UpdatePath, also one that only adds
  members. A received Commit without a path is accepted when RFC 9420
  allows it (only Adds).
- A Commit carries its proposals by value. Proposals sent on their own,
  proposals by reference, Update proposals, PreSharedKey, ReInit,
  ExternalInit and GroupContextExtensions proposals, external joins and
  external senders are not supported: a message using them is refused
  with `NQENOSUP`. A committer cannot remove itself.
- Handshake and application messages are PrivateMessage only (wire
  format 2); PublicMessage is not produced or accepted. The relay
  therefore cannot see who committed, or what.
- A leaf's credential and signature key may not change in an
  UpdatePath: a member keeps its identity for the life of the group.
- The group context carries no extensions.
- Group creation follows section 11 with the creator's leaf of source
  key_package and an unbounded lifetime; its first Commit replaces it.

## 4. Cipher suites

| Value  | Name (noqtis) | KEM (HPKE) | KDF | AEAD | Hash | Signature |
|--------|---------------|------------|-----|------|------|-----------|
| 0xF0A1 | `NQGRPQ`, the default | multi-KEM X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE, HPKE KEM id 0xFF5A | HKDF-SHA384 (0x0002) | AES-256-GCM (0x0002) | SHA-384 | ML-DSA-87 |
| 0xF0A2 | `NQGRPQS` | the same | HKDF-SHA384 | AES-256-GCM | SHA-384 | SLH-DSA-SHAKE-256s |
| 0x0022 | `NQGRMLKEM` | ML-KEM-1024 (0x0042) | HKDF-SHA384 | AES-256-GCM | SHA-384 | ML-DSA-87 |
| 0x0001 | `NQGRX25519` | DHKEM(X25519, HKDF-SHA256) (0x0020) | HKDF-SHA256 | AES-128-GCM | SHA-256 | Ed25519 |

- **0xF0A1 and 0xF0A2 are private-use values** (RFC 9420 section 17.1
  reserves 0xF000-0xFFFF for private use). They are not registered and
  other MLS implementations do not know them. HPKE KEM id 0xFF5A is
  likewise unregistered; RFC 9180's KEM registry has no private-use
  range, so the value only names this combiner inside these suites'
  HPKE suite_id.
- **0x0022** is `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` of
  draft-ietf-mls-pq-ciphersuites-08 (Mahy, Barnes; 18 November 2026),
  a code point that document requests and IANA has not yet assigned.
  ML-KEM-1024 is used in HPKE as draft-ietf-hpke-pq-05 section 3 defines
  it (KEM id 0x0042, a 64-byte seed as private key, DeriveKeyPair by
  SHAKE256 LabeledDerive). As that draft says for ML-DSA, the
  SignaturePublicKey is the raw FIPS 204 public key and SignWithLabel
  calls ML-DSA.Sign (pure, hedged) on the SignContent with an empty
  context string. noqtis does the same for SLH-DSA (FIPS 205) in 0xF0A2.
- **0x0001** is RFC 9420's, classical (not post-quantum), here for
  interoperation and the test vectors.
- The draft's suites with a hybrid KEM use X-Wing or ML-KEM with an
  ECDH group at the 128- and 192-bit levels; none combines ML-KEM-1024
  with FrodoKEM, and no IETF document defines an MLS suite with
  SLH-DSA or with ML-DSA-87+Ed448. Hence the private-use suites.
- **ML-DSA-87+Ed448** was the other signature asked for. It is not
  here: Ed448 is not yet in noqtis's main line (it is being added on
  another branch). When it lands, a third private-use suite (say
  0xF0A3) with a composite signature can be added as a table row and a
  signer; the choice of composite (the IETF LAMPS composite signature
  draft, or the two-signature form of the OpenPGP PQC draft) is open.
- **SLH-DSA-SHAKE-256s is slow here**: one signature took 20.5 s on the
  test machine (key generation 0.9 s, verification 8 ms). Every MLS
  message is signed, so 0xF0A2 suits a low rate of messages only, and
  ML-DSA-87 is the default.

### 4.1 HPKE

EncryptWithLabel is HPKE (RFC 9180) in base mode with the suite's KDF
and AEAD, info = EncryptContext and empty associated data, one message
per context (draft-ietf-hpke-hpke-06 gives the same two-stage key
schedule). DHKEM(X25519) and DHKEM(X448) are RFC 9180 section 4.1. For
ML-KEM and the multi-KEM, Encap's ciphertext is HPKE's enc and the
KEM's shared secret is HPKE's shared_secret.

### 4.2 The multi-KEM (X448 + ML-KEM-1024 + FrodoKEM-1344-SHAKE)

The multi-KEM is the max profile KEM of src/xdh/kc.c (`NQKCMAX`, the
one `noqtis keygen --profile max` makes), behind the internal
interface `nqlmk` (src/mls/mls.h), which the cipher suites alone use
(src/mls/mk.c). It replaced an interim three-way combiner of the same
components before any release; their public keys and ciphertexts have
the same layout and sizes, but the secret key and the shared secret
differ, so groups made with the interim one cannot be read by this
one, and none were ever published.

```text
label  = "noqtis-KC-1 max X448+ML-KEM-1024+FrodoKEM-1344-SHAKE"
sk     = 64-byte seed (HPKE DeriveKeyPair: SHAKE256.LabeledDerive(ikm,
         "DeriveKeyPair", "", 64), suite_id "KEM" || 0xFF5A)
e      = SHAKE256(sk || label, 232 bytes)
         = d || z (64, ML-KEM)  ||  s || seedSE || z (112, FrodoKEM)
           || x (56, X448 scalar)
ek     = ek_M (1568) || ek_F (21520) || X448(x, 5) (56)
Encap  : m (32), u || salt (96), x_e (56) fresh;
         ct = ct_M (1568) || ct_F (21696) || X448(x_e, 5) (56)
ss     = SHAKE256(ss_M || ss_F || ss_X || ct || ek || label, 32)
```

This is the universal combiner of draft-irtf-cfrg-hybrid-kems that
noqtis uses for its two-part FrodoKEM hybrids (src/xdh/hk.c), taken to
three parts: every shared secret, ciphertext and public key enters the
hash, so the result stays secret while any one component KEM is
IND-CCA secure and SHAKE256 behaves as a random oracle; no claim beyond
that is made. An X448 point of small order is not refused (that part's
secret is then all zero, as in X-Wing). Sizes: public key 23,144
bytes, ciphertext 23,320 bytes, secret key 64 bytes. `tests/tkc.c`
pins its known answers (`tests/vectors/kc/kc.txt`).

A review of the interim construction (December 2026) found it sound
under the stated assumption; the same holds for this one, which differs
only in the hash (SHAKE256 for SHA3-256) and in deriving the component
seeds with the label. It has the form of the hash-based
combiners of Giacon, Heuer and Poettering ("KEM Combiners", PKC 2018,
ePrint 2018/024), which give a KEM that is CCA secure as long as one of
its ingredient KEMs is, the hash modelled as a random oracle: every
shared secret and every ciphertext enters one hash. Checking that their
theorem covers this instance exactly (three parts, the public keys
hashed as well) is part of item 1 of section 10. Hashing the public
keys, as the UG combiner of draft-irtf-cfrg-hybrid-kems does for two
parts, also binds the secret to the recipient's key. Every input has a fixed length, so the
concatenation is unambiguous, and the label separates it from every
other use of SHAKE256 here (HPKE's suite_id separates it again). The
X448 part is a Diffie-Hellman KEM whose ciphertext and public key are
hashed, as in X-Wing and DHKEM, so it adds security under the gap
Diffie-Hellman assumption in the random oracle model and costs nothing
when it is broken or its point is of small order. Hashing ML-KEM's
ciphertext is not needed (ML-KEM is ciphertext-collision resistant),
but harmless. What the review leaves open: no machine-checked or
written proof for this instance, the cost of hashing 46 KB per use, and
the side channels of item 4 of section 10.

## 5. Wire formats

All structures are RFC 9420's, in its presentation language. What
follows fixes the values noqtis puts in them, and the formats noqtis
adds (sections 5.7-5.9).

### 5.1 LeafNode

```text
encryption_key     the suite's HPKE public key
signature_key      the identity's raw public key
credential         basic (1), identity = the name (1-255 bytes)
capabilities       versions [mls10 (1)], cipher_suites [the suite],
                   extensions [], proposals [], credentials [basic (1)]
leaf_node_source   key_package (lifetime as 5.2) | commit (parent hash)
extensions         []
signature          SignWithLabel(., "LeafNodeTBS", LeafNodeTBS)
```

### 5.2 KeyPackage (`nqidkp`)

An `MLSMessage` with wire format 5: version mls10, the suite, a fresh
init_key, a LeafNode with a fresh encryption key and lifetime
`not_before = now - 3600`, `not_after = now + days * 86400` (days 1-365;
the client uses 28), no extensions, signed with "KeyPackageTBS". The
init key and encryption key differ. A KeyPackage is for one use: its
secret (section 5.8) is deleted once the Welcome is processed.
Before an Add the committer checks the KeyPackage (RFC 9420 section
10.1): version, suite, both signatures, capabilities, the lifetime
against the current time, and that neither key is already in the tree.

### 5.3 Commit and Welcome

A Commit holds Remove proposals, then Add proposals (each the
KeyPackage), then the UpdatePath. The Welcome (wire format 3) holds
one EncryptedGroupSecrets per added member, keyed by KeyPackageRef
(RefHash "MLS 1.0 KeyPackage Reference"); its GroupSecrets carry the
joiner_secret, the path secret of the lowest common ancestor of the
committer and the new member, and no PSKs. The GroupInfo has one
extension, ratchet_tree (type 2), with the whole tree, and is signed by
the committer ("GroupInfoTBS").

A new member checks, before using anything (section 12.4.3.1): the
GroupInfo signature against the signer's leaf in the received tree,
the tree hash against the GroupContext, that every parent node is
parent-hash valid (7.9.2), every leaf (signature, capabilities, keys
unique), every unmerged-leaf entry, that the path secret yields the
public keys in the tree, and the confirmation tag.

### 5.4 PrivateMessage

Authenticated data is empty. The PrivateMessageContent (content,
signature, confirmation tag for a Commit) is padded with zero bytes to
a multiple of 32 bytes; a receiver refuses any non-zero padding byte.
The reuse guard is 4 fresh random bytes per message.

### 5.5 Group ids

The client makes group ids of the form `<name>-<8 hex digits>`, the
digits random, at most 255 bytes, since the relay routes by them.

### 5.6 Order and loss

A receiver keeps no key of a generation below the highest it opened in
each ratchet (no out-of-order window), and refuses a generation more
than 1024 ahead. A message from an epoch other than the current one is
refused (`NQESTATE`): the previous epoch's keys are deleted at the
Commit. The relay of section 5.9 keeps one order per group and refuses
a post for a stale epoch, so senders learn to catch up first.

### 5.7 Identity (`nqidkg`), secret

```text
"NQID" || 0x01 || cipher_suite (2) || name<V> || signature_pub<V> ||
signature_priv<V>
```

### 5.8 KeyPackage secret (`nqidkp`), secret

```text
"NQKP" || 0x01 || cipher_suite (2) || init_priv<V> || encryption_priv<V>
|| KeyPackage<V>
```

### 5.9 Saved group state (`nqgrsave`)

```text
"NQGS" || 0x01 || nonce (12) || AES-256-GCM(key, nonce,
                                  aad = "NQGS" || 0x01, state)
```

`state` is internal and versioned by the header: the suite, group id,
epoch, own leaf index, signature key, the tree, the HPKE private keys
held, the transcript hashes, the epoch's derived secrets (not the
epoch secret, joiner or welcome secret), and the secret tree with its
ratchets as they stand. A state with a pending Commit cannot be saved.

The client derives the 32-byte key from a passphrase with Argon2id
(RFC 9106; 64 MiB, 3 passes, 4 lanes, a random 16-byte salt kept beside
the state) and keeps identities and KeyPackage secrets under the same
key with AES-256-GCM-SIV (RFC 8452) and a random nonce.

### 5.10 The relay protocol

TCP; one request per connection. The relay keeps everything in memory.

```text
request  = "NQR1" || op (1) || length (4, big-endian) || body
response = status (1: '+' done, '-' refused or none, 'S' stale epoch)
           || length (4) || body
s16      = length (2) || bytes (1-255)        a name or group id
```

| op | body | answer |
|----|------|--------|
| `P` | s16 name, KeyPackage | `+` |
| `K` | s16 name | `+` one KeyPackage filed under name, removed; `-` none |
| `M` | s16 name, message | `+` (4: its index) |
| `m` | s16 name, from (4) | `+` count (4), then index (4), length (4), bytes for each entry from index `from` on |
| `G` | s16 group id, epoch (8), commit (1), message | `+` (4: index), or `S` when epoch is not the group's current epoch |
| `g` | s16 group id, from (4) | as `m` |

A group's epoch is the epoch of its first post; a post with commit 1
at the current epoch moves it on by one. The relay never sees a key or
a plaintext. Bodies are at most 16 MiB; the relay holds at most 256 MiB
in all, counting for each message and each name what it costs besides
its bytes, and refuses more. A listing (`m`, `g`) holds the entries
that fit in 16 MiB (at least one); the client asks again from where it
stopped. A request must arrive whole within 30 seconds.

## 6. Key lifetimes

| Key | Made | Deleted |
|-----|------|---------|
| Identity signature key | `nqidkg` | by the user; no rotation is specified (section 10) |
| KeyPackage init and leaf keys | `nqidkp` | init key: once the Welcome is processed; unused KeyPackages expire after `days` (28) |
| Leaf HPKE key | each own Commit | at the member's next Commit |
| Parent-node HPKE keys | each Commit on the path | when overwritten or blanked by a later Commit |
| Epoch secrets | each Commit | at the next Commit (joiner, welcome and epoch secrets at once) |
| Secret-tree node secrets | the epoch | once both children are derived |
| Ratchet keys | per message | after one use; a key is never kept for a later, out-of-order message |

An application should make an update Commit regularly (the client
does it on `noqtis chat update`; a deployment might do it every day or
every N messages), because PCS starts only then.

## 7. Verifying identities

The relay is not trusted to tell who a KeyPackage belongs to. Each
identity has a **fingerprint** of 30 digits (`nqidfp`, `nqgrmem`,
`nqidkpi`):

```text
h0 = SHA-512("noqtis-msg-fp-1" || cipher_suite (2) ||
             signature_pub<V> || name<V>)
h(i+1) = SHA-512(h(i) || signature_pub)       5200 times
digits = for each of the first six 5-byte groups of h: (the group as a
         40-bit big-endian number) mod 100000, as 5 digits
```

(The iteration and digit layout follow Signal's safety numbers.) Two
people compare each other's fingerprints through a channel they already
trust: in person, or a call where they know the voice. The **safety
number** of two people is their two fingerprints, the lower first (60
digits); `noqtis chat fp` prints it. The client also pins the first
fingerprint seen for each name and refuses to add, and warns about, a
member whose fingerprint later differs (trust on first use is a
convenience, not a verification). The epoch authenticator
(`nqgrinfo`) lets the members of an epoch check that they are in the
same group state.

## 8. State at rest and rollback

A saved state holds the keys of the current epoch. Loading a copy saved
earlier gives back keys deleted since, and an old copy may also open
messages its owner's newer state has refused as replays. Keep only the
newest state, overwrite it in place, and treat backups of it as
secrets that undo forward secrecy. No counter in the state detects
rollback; that needs storage the attacker cannot roll back (section 10).

## 9. Test evidence

- `tests/tmlsv.c`: the RFC 9420 test vectors of
  github.com/mlswg/mls-implementations at commit 66e31c51
  (tests/vectors/mls), for every cipher suite whose primitives noqtis
  has: tree-math (all), crypto-basics (all suites for the hash parts;
  EncryptWithLabel for 0x0001, 0x0003, 0x0004, 0x0006; SignWithLabel for
  0x0001 and 0x0003), key-schedule (all suites; external_pub for the X25519
  and X448 suites), secret-tree (all), transcript-hashes (all),
  tree-validation (all 98 trees: tree hashes, resolutions, parent-hash
  validity, encoding; leaf signatures for 0x0001 and 0x0003),
  message-protection (PrivateMessage, 0x0001 and 0x0003; PublicMessage
  not implemented), welcome (0x0001, 0x0003), treekem (every UpdatePath
  for every receiver, 1,312 of them, in 0x0001, 0x0003, 0x0004 and 0x0006:
  path secret, commit secret, tree hash after). Not used: the vectors
  for psk_secret, passive-client, messages, deserialization and
  tree-operations; no vectors exist for 0x0022, 0xF0A1 or 0xF0A2.
- `tests/tmls.c`: three members over the public API in 0xF0A1, 0x0022
  and 0x0001 (and 0xF0A2 with `tmls all`): adds, Welcome, messages each
  way, a removal after which the removed member reads nothing, an update
  after which a stolen copy of the state reads nothing, tampered,
  replayed and reordered messages and Commits refused with the state
  unchanged, a Welcome for another KeyPackage or changed refused,
  saving and loading.
- `tests/tmlsx.c`: hostile inputs, each a regression test: a Welcome
  whose tree lists unmerged leaves outside their parent, one with the
  ratchet_tree extension twice (each changed inside a real Welcome,
  signed and sealed again), trees past 1,024 leaves, a ratchet's last
  generation; `tests/tmlsv.c` also checks that an UpdatePath whose
  ciphertexts do not match its resolutions is refused by every receiver.
- Fuzzing: `fuzz/fmlt.c` (the ratchet tree), `fmlw.c` (joining, past the
  Welcome's encryption), `fmlm.c` (messages and Commits, past their
  encryption), `fmls.c` (saved state, KeyPackages, identities),
  `fchat.c` (the relay); the first three with signatures stubbed, so
  that every check after a signature is reached.
- `tests/cli/chat.sh`: three users of `noqtis chat` over a local relay:
  join, messages each way, an update, a removal after which the removed
  user reads nothing, a wrong passphrase refused.

## 10. Before high-stakes use: what needs outside review

1. **The three-part combiner** (4.2): a written or machine-checked
   proof for this instance.
2. **The private-use suites**: the choice to pair a PQ/T hybrid KEM
   with a PQ-only signature (ML-DSA-87; SLH-DSA in 0xF0A2), and
   interoperation, since no other implementation knows them.
3. **The MLS state machine** (src/mls/grp.c): Commit processing, the
   Welcome checks, removal, the deletion schedule, and the parsing of
   every structure from the network, by people who know RFC 9420; the
   fuzz targets of section 9 run longer than the tens of minutes they
   have had.
4. **Side channels** of the group code and of decapsulation with the
   multi-KEM (FrodoKEM key generation from the seed at each use).
5. **Identity**: key rotation and revocation are not specified;
   fingerprints are the only defence against substituted KeyPackages,
   and their usability (who compares, when) decides the real security.
6. **Metadata** (2.2) and the relay: the reference relay has no
   authentication, no rate limits and no persistence, and must not be
   exposed as is.
7. **Rollback** of saved state (8) and secure deletion on the storage in
   use (flash wear levelling, backups, swap).
8. **Randomness**: every key and nonce comes from the operating system
   (or `nqsetrng`); a broken generator breaks everything.
9. **Not implemented** parts of RFC 9420 (section 3) that a deployment
   may need: PSKs, ReInit, external joins, out-of-order delivery.

## 11. References

- RFC 9420, The Messaging Layer Security (MLS) Protocol, July 2023.
- RFC 9750, The Messaging Layer Security (MLS) Architecture, April 2025.
- RFC 9180, Hybrid Public Key Encryption, February 2022.
- draft-ietf-mls-pq-ciphersuites-08, ML-KEM and Hybrid Cipher Suites for
  Messaging Layer Security, 18 November 2026.
- draft-ietf-hpke-pq-05, Post-Quantum and Post-Quantum/Traditional
  Hybrid Algorithms for HPKE, 6 July 2026.
- draft-ietf-hpke-hpke-06, Hybrid Public Key Encryption, 29 October 2026
  (dated 28 October 2026 in the reference list of the MLS draft).
- draft-irtf-cfrg-hybrid-kems-12, Hybrid PQ/T Key Encapsulation
  Mechanisms, 6 July 2026.
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), August 2024.
- ISO/IEC 18033-2:2006/Amd 2 (FrodoKEM); RFC 7748 (X448).
- RFC 8452 (AES-GCM-SIV); RFC 9106 (Argon2).
- MLS test vectors: https://github.com/mlswg/mls-implementations,
  test-vectors/ at 66e31c515528f7e69c4ad440fcedb733f4b0bf33.
