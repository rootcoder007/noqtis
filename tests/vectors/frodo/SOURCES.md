# FrodoKEM known-answer vectors

Fetched 2026-12-01 from https://github.com/microsoft/PQCrypto-LWEKE,
commit e1edeb3af1fae0d5727683bd2f5465280ec2437a (2026-09-15; MIT), the
FrodoKEM team's reference implementation of FrodoKEM and eFrodoKEM as
standardised in ISO/IEC 18033-2:2006/Amd 2:2026 and specified in the
FrodoKEM standardization proposal of 2025-09-29
(https://frodokem.org/files/FrodoKEM_standard_proposal_20250929.pdf,
SHA-256 8c15a94921be3e955ac89bf8ffa54df3f07ebf1b5230b370beff7e7268a5bf48)
and draft-longa-cfrg-frodokem-03
(https://www.ietf.org/archive/id/draft-longa-cfrg-frodokem-03.txt,
SHA-256 3b5e5ba02aeb15c633126b27e90cd9cb8a30151a67a74790045c9000aab89b29).

- `frodo-kat-digests.txt`: from `{FrodoKEM,eFrodoKEM}/KAT/PQCkemKAT_<n>.rsp`
  and `PQCkemKAT_<n>_shake.rsp` (n = 19888, 31296, 43088 for 640, 976,
  1344): for each of the 1,200 vectors (100 per parameter set) the 48-byte
  seed of the .rsp record and the SHA-256 of pk || sk || ct || ss,
  computed from the .rsp fields. `tests/tfrodo.c` re-derives each
  vector's randomness as the reference KAT generator does (the NIST
  AES-256 CTR_DRBG seeded with the seed: s || seedSE || z in one call,
  then u || salt, or u alone for eFrodoKEM), runs key generation,
  encapsulation and decapsulation through the public API, and compares
  the digest. SHA-256 of the .rsp files:

      ed46a5054b2dca53d60df524ffe3a7f8dfbee58c12ea6465a8ef7d59f8c2fbf4  FrodoKEM/KAT/PQCkemKAT_19888.rsp
      712ed35063d8b8329f610c42d6e3037cd1c24346f85f21651e927d6cb7057b0d  FrodoKEM/KAT/PQCkemKAT_19888_shake.rsp
      d1bc19050269a99bfa84038ad466688428ebc98417ba35b48a06f3c05aefc9bd  FrodoKEM/KAT/PQCkemKAT_31296.rsp
      e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0  FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp
      1c866df7985ef3e3ca1402d046778d49c643ec584b8bf25b30baf7a34bcdde34  FrodoKEM/KAT/PQCkemKAT_43088.rsp
      05cdb3dad681f448da3b86eaa8404e6555593199b4311b6738fcfabf79f288dd  FrodoKEM/KAT/PQCkemKAT_43088_shake.rsp
      d1e69503e9042f9484b6e01a466865baa607471c63d7e45d2409f639ba161206  eFrodoKEM/KAT/PQCkemKAT_19888.rsp
      604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa  eFrodoKEM/KAT/PQCkemKAT_19888_shake.rsp
      32ed6b1622c845b487c3170ce6878df7baae07e90bd2819a19e5960ce04a55f7  eFrodoKEM/KAT/PQCkemKAT_31296.rsp
      32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c  eFrodoKEM/KAT/PQCkemKAT_31296_shake.rsp
      9756f7c8cc88d7048ff6e81fa66425bb1392e35c1d30016c190dba17de15221a  eFrodoKEM/KAT/PQCkemKAT_43088.rsp
      591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96  eFrodoKEM/KAT/PQCkemKAT_43088_shake.rsp
