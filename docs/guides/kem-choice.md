# Choosing a key encapsulation algorithm

noqtis has five families of key encapsulation. Each one rests on a
different hard problem. This guide says what each one rests on, what it
costs, and how to pick one by name. It also says how to change the
choice later without touching code.

## What each family rests on

| Family | Names in noqtis | Hard problem |
|---|---|---|
| ML-KEM (FIPS 203) | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | learning with errors over module lattices (structured) |
| FrodoKEM | `FrodoKEM-640-AES` ... `FrodoKEM-1344-SHAKE`, and the `eFrodoKEM-` sets | learning with errors over plain, unstructured lattices |
| HQC | `HQC-128`, `HQC-192`, `HQC-256` | decoding random quasi-cyclic codes |
| X-Wing | `X-Wing` | ML-KEM-768 and X25519 together |
| FrodoKEM hybrids | `X25519-FrodoKEM-640-SHAKE`, `X448-FrodoKEM-976-SHAKE`, `X448-FrodoKEM-1344-SHAKE` | FrodoKEM and X25519 or X448 together |

The numbers in the names are security levels. ML-KEM-512, FrodoKEM-640
and HQC-128 target the security of AES-128. ML-KEM-768, FrodoKEM-976 and
HQC-192 target AES-192. ML-KEM-1024, FrodoKEM-1344 and HQC-256 target
AES-256.

### Structured and unstructured lattices

ML-KEM and FrodoKEM both rest on learning with errors (LWE). ML-KEM uses
module lattices: its matrices have entries in a polynomial ring, and this
algebraic structure is what makes its keys about 1 KB. FrodoKEM uses plain
integer matrices with no such structure. Its keys are about ten times
larger and its operations slower. In exchange, an attack has no ring
structure to exploit. The FrodoKEM team describes the design as
"conservative yet practical", resting on "generic, algebraically
unstructured lattices" ([frodokem.org](https://frodokem.org/)).

Four papers from November 2026, formalized in Lean in the
`lattices/` folder of
[github.com/anthropics/formal-math](https://github.com/anthropics/formal-math),
bear on this choice. Their abstracts say:

1. *Galactic quasi-polynomial quantum algorithms for integral and module
   lattices* (Anthropic, November 2026). It gives quasi-polynomial-time
   quantum algorithms that approximate SVP, SIVP and CVP within a factor
   linear in the dimension for module lattices of polylogarithmic rank
   over power-of-two cyclotomic rings. In the same setting they solve
   random instances of search Module-LWE with short secret and error for
   suitable moduli of polynomial size. The authors call the algorithms
   galactic: their running-time bounds are asymptotic, and they are not
   practical for the parameter sets of ML-KEM and ML-DSA.
2. *Approximate search SVP reduces to SIS and SIVP and, quantumly, to LWE
   and GapSVP* (Anthropic, November 2026). It extends the worst-case to
   average-case reductions of Ajtai (to SIS) and Regev (to LWE). Search
   SVP within an approximation factor reduces quantumly to search and
   decision LWE with the parameters of Regev's theorem.
3. *A converse of the dual attack, and a quantum equivalence of SIVP and
   LWE at small noise rates* (Anthropic, November 2026). This bases the
   IND-CPA security of Regev's LWE cryptosystem, with Regev's parameters,
   on the worst-case quantum hardness of search CVP. It also shows LWE,
   for suitable parameters, to be quantumly equivalent to SIVP at the
   approximation factor where the basic dual attack is estimated to
   succeed.
4. *Public-key encryption from GapSVP within Õ(n), classically: an
   adaptive reduction to decision LWE in dimension kn with exponential
   modulus* (Anthropic, November 2026). It gives classical reductions from
   GapSVP to decision LWE with smaller approximation factors than the
   published ones.

Put plainly: the first paper is a quantum algorithm for problems on
module lattices, the structure ML-KEM uses. Its authors state that it is
not practical for the parameter sets of ML-KEM and ML-DSA. The other
three tie plain LWE, the problem FrodoKEM uses, more tightly to
worst-case problems on general lattices.

### Codes: HQC

HQC rests on decoding problems for codes, not on lattices. An advance
against lattices does not touch it. NIST selected HQC in March 2025, but
its standard is not final. noqtis follows specification 5.1, and keys made
now may not interoperate with the final standard.

### Signatures: SLH-DSA

Signatures face the same question. ML-DSA rests on module lattices.
SLH-DSA (FIPS 205) rests only on the security of its hash function, which
is the most conservative assumption noqtis offers. Its signatures are
larger (7,856 to 49,856 bytes) and signing is slower. For a seal that must
stay checkable for decades, SLH-DSA (`-a SLH-DSA-SHAKE-192s`, for example)
keeps the signature away from lattices altogether.

### Hybrids

A hybrid runs a post-quantum KEM and a classical Diffie-Hellman exchange
together and derives the secret from both. An attacker has to break both.

- **X-Wing** follows draft-connolly-cfrg-xwing-kem-11: ML-KEM-768 with
  X25519, a 32-byte seed as the secret key, and SHA3-256 over both
  secrets, the X25519 ciphertext and public key, and a fixed label. It
  passes the three test vectors of the draft.
- **The FrodoKEM hybrids** use the UG framework of
  draft-irtf-cfrg-hybrid-kems-12, the universal combiner with a
  Diffie-Hellman group. That framework stays secure while either part
  is, with no extra assumption on the post-quantum KEM. No published
  document defines a FrodoKEM hybrid, so the concrete choices are
  noqtis's: FrodoKEM-640-SHAKE with X25519, FrodoKEM-976-SHAKE and
  FrodoKEM-1344-SHAKE with X448 (RFC 7748). The secret key is a seed
  (64, 96 or 112 bytes), expanded with SHAKE256. The shared secret is
  SHAKE256 over both secrets, both ciphertexts, both public keys and the
  label `noqtis-UG-<name>`, as long as FrodoKEM's own (16, 24 or 32
  bytes). `nqenc(3)` gives the details. Another implementation will
  interoperate only if it makes the same choices.

### AES or SHAKE

Each FrodoKEM size comes in two forms. They differ only in how the large
public matrix A is made from its 16-byte seed: with AES-128 or with
SHAKE128. The FrodoKEM team says the AES forms suit devices with AES
hardware and the SHAKE forms are generally as fast or faster without it.
noqtis makes A with portable C. A and its seed are public, so this AES
uses table lookups and no AES instructions. In noqtis the SHAKE forms are
the faster ones (table below). Both forms are standard; pick the one your
peers use.

### eFrodoKEM

The ephemeral sets (`eFrodoKEM-...`) leave out the salt and use a shorter
seed. Their ciphertexts are 32 to 64 bytes smaller. The specification
says an eFrodoKEM public key must not be used for 2^8 ciphertexts or
more. noqtis offers them in the KEM functions (`nqenc`, `noqtis enc`, and
`kem.encap` and the like in the bindings). The sealed formats (`noqtis
box`, `nqkseal`, `nqkfeini`, `nqkmeini`) refuse them, because a
recipient's key there is long-lived. Use eFrodoKEM only when you make a
fresh key pair for each exchange.

## What it costs

Sizes in bytes; times per operation on one core of a laptop (Intel Core
i5-10310U, gcc, Release build, no AES instructions), the mean of five
runs:

| Name | public key | secret key | ciphertext | secret | keygen | encaps | decaps |
|---|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-768 | 1,184 | 2,400 | 1,088 | 32 | 0.1 ms | 0.1 ms | 2.0 ms |
| X-Wing | 1,216 | 32 | 1,120 | 32 | 0.5 ms | 0.8 ms | 3.7 ms |
| HQC-192 | 4,514 | 32 | 8,978 | 32 | 1.4 ms | 2.7 ms | 64 ms |
| FrodoKEM-640-SHAKE | 9,616 | 19,888 | 9,752 | 16 | 9 ms | 11 ms | 11 ms |
| FrodoKEM-976-SHAKE | 15,632 | 31,296 | 15,792 | 24 | 20 ms | 27 ms | 27 ms |
| FrodoKEM-976-AES | 15,632 | 31,296 | 15,792 | 24 | 40 ms | 44 ms | 42 ms |
| FrodoKEM-1344-SHAKE | 21,520 | 43,088 | 21,696 | 32 | 40 ms | 49 ms | 49 ms |
| X448-FrodoKEM-976-SHAKE | 15,688 | 96 | 15,848 | 24 | 21 ms | 28 ms | 50 ms |
| X448-FrodoKEM-1344-SHAKE | 21,576 | 112 | 21,752 | 32 | 38 ms | 52 ms | 87 ms |

ML-KEM and HQC decapsulation are masked against power analysis, which
makes them slower than their key generation. FrodoKEM decapsulation runs
in constant time but is not masked. A hybrid's secret key is only a
seed, so its decapsulation first derives the key pair again.

## Which to choose

- **To talk to other software, or when size matters** (TLS, small
  messages): ML-KEM-768, or X-Wing to keep a classical part.
- **For data that must stay confidential for a long time, as a hedge
  against further progress on structured lattices**: FrodoKEM-976 or
  FrodoKEM-1344. Its draft (draft-longa-cfrg-frodokem-03, section 10)
  recommends these two sizes for most applications and FrodoKEM-640 only
  where short-term security is enough. X448-FrodoKEM-976-SHAKE or
  X448-FrodoKEM-1344-SHAKE adds a classical part.
- **For a hedge outside lattices altogether**: HQC, accepting that its
  standard is not final yet.
- **Several of these at once**: `noqtis box -p a.pub -p b.pub` seals one
  file to several keys, and they may be of different KEMs. Any one key
  then opens it. That protects access, not confidentiality: the file is
  as safe as the weakest key it was sealed to. To require two
  assumptions at once, use a hybrid.

## Changing the choice later

Nothing in noqtis assumes one KEM. Every algorithm is chosen by name, and
the name travels with the data:

- `noqtis algs` lists every name with its sizes. `noqtis keygen -a
  FrodoKEM-976-SHAKE -o k` makes a key pair, and the key file's first
  line (`noqtis-key-1 FrodoKEM-976-SHAKE pub`) names the algorithm.
  `enc`, `dec`, `box` and `unbox` read the algorithm from the key file.
- A sealed message or stream names its KEM in its header (one byte, the
  `nqkalg` value), so a reader needs only the secret key.
- The bindings take the same names: Python `kem.keygen("X-Wing")`, R
  `nqkeygen("X-Wing")`, Go `KEMKeyGen("X-Wing", nil)`, Rust
  `kem::keygen("X-Wing", None)`, Java `Kem.keygen("X-Wing")`, JavaScript
  `kem.keygen('X-Wing')`. In C, `nqkfind` turns a name into an `nqkalg`,
  and `nqksize` gives the sizes at run time.

To move to another KEM, make a key pair of the new algorithm and hand out
its public key. Data sealed to the old key still opens with the old
secret key.

## Sources

- FrodoKEM: ISO/IEC 18033-2:2006/Amd 2:2026; *FrodoKEM: Learning With
  Errors Key Encapsulation*, standardization proposal of 2025-09-29,
  <https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf>;
  draft-longa-cfrg-frodokem-03; reference implementation
  github.com/microsoft/PQCrypto-LWEKE, commit e1edeb3 (all 1,200 of its
  known answers pass: `tests/vectors/frodo/SOURCES.md`).
- X-Wing: D. Connolly, P. Schwabe, B. E. Westerbaan,
  draft-connolly-cfrg-xwing-kem-11 (2026-09-23).
- Hybrid combiners: D. Connolly, R. Barnes, P. Grubbs,
  draft-irtf-cfrg-hybrid-kems-12 (2026-07-06).
- X25519 and X448: RFC 7748.
- ML-KEM: FIPS 203. ML-DSA: FIPS 204. SLH-DSA: FIPS 205.
- HQC: specification version 5.1 (2026-11-09), <https://pqc-hqc.org/>.
- The four lattice papers above: Anthropic, November 2026,
  github.com/anthropics/formal-math, `lattices/papers/`.
