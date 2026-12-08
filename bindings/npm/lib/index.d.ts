// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

/** Bytes the library returns. */
export type Bytes = Uint8Array;
/** Messages, contexts and hash input may also be strings (UTF-8). */
export type Data = Uint8Array | ArrayBuffer | ArrayBufferView | string;

/** A signature algorithm name, as algs() lists it. */
export type SignAlg =
  | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'
  | 'SLH-DSA-SHA2-128s' | 'SLH-DSA-SHA2-128f'
  | 'SLH-DSA-SHA2-192s' | 'SLH-DSA-SHA2-192f'
  | 'SLH-DSA-SHA2-256s' | 'SLH-DSA-SHA2-256f'
  | 'SLH-DSA-SHAKE-128s' | 'SLH-DSA-SHAKE-128f'
  | 'SLH-DSA-SHAKE-192s' | 'SLH-DSA-SHAKE-192f'
  | 'SLH-DSA-SHAKE-256s' | 'SLH-DSA-SHAKE-256f'
  | 'ML-DSA-44+Ed25519' | 'ML-DSA-65+Ed25519' | 'ML-DSA-87+Ed25519'
  | 'Ed25519'
  | (string & {});

/** A key encapsulation algorithm name, as algs() lists it. */
export type KemAlg =
  | 'ML-KEM-512' | 'ML-KEM-768' | 'ML-KEM-1024'
  | 'HQC-128' | 'HQC-192' | 'HQC-256'
  | 'FrodoKEM-640-AES' | 'FrodoKEM-640-SHAKE'
  | 'FrodoKEM-976-AES' | 'FrodoKEM-976-SHAKE'
  | 'FrodoKEM-1344-AES' | 'FrodoKEM-1344-SHAKE'
  | 'eFrodoKEM-640-AES' | 'eFrodoKEM-640-SHAKE'
  | 'eFrodoKEM-976-AES' | 'eFrodoKEM-976-SHAKE'
  | 'eFrodoKEM-1344-AES' | 'eFrodoKEM-1344-SHAKE'
  | 'X-Wing' | 'X25519-FrodoKEM-640-SHAKE'
  | 'X448-FrodoKEM-976-SHAKE' | 'X448-FrodoKEM-1344-SHAKE'
  | (string & {});

/** A hash name for hash(), hmac(), hasher() and prehash. */
export type HashAlg =
  | 'sha224' | 'sha256' | 'sha384' | 'sha512' | 'sha512-224' | 'sha512-256'
  | 'sha3-224' | 'sha3-256' | 'sha3-384' | 'sha3-512'
  | 'shake128' | 'shake256';

/** The options of init(). */
export interface InitOptions {
  /**
   * noqtis.wasm as bytes, a compiled module or a Response; on Node, Deno and
   * Bun also its path or file: URL, and optional there (the package reads
   * its own). Required in a browser, where the package fetches nothing.
   */
  wasm?: Uint8Array | ArrayBuffer | WebAssembly.Module | Response | URL | string;
}

/** Loads the WebAssembly module; call (and await) once before anything else. */
export function init(opts?: InitOptions): Promise<void>;
/** The library version (nqver). */
export function version(): string;
/** The known-answer self-test; throws (code EKAT) when an answer differs. */
export function selftest(): void;
/** n bytes from crypto.getRandomValues, or inside withRandom from its fill, through the library's nqrand. */
export function random(n: number): Bytes;

/** An algorithm and its sizes in bytes, as algs() gives it. */
export type AlgInfo =
  | { name: string; kind: 'sign'; publicKey: number; secretKey: number;
      signature: number }
  | { name: string; kind: 'kem'; publicKey: number; secretKey: number;
      ciphertext: number; sharedSecret: number }
  | { name: HashAlg; kind: 'hash'; digest: number };

/** Every algorithm with its sizes in bytes. */
export function algs(): AlgInfo[];

/** SHAKE takes opts.length (default 32 for shake128, 64 for shake256). */
export function hash(alg: HashAlg, data: Data, opts?: { length?: number }):
  Bytes;
/** HMAC of data under key, with a SHA-2 or SHA-3 hash. */
export function hmac(alg: Exclude<HashAlg, 'shake128' | 'shake256'>,
  key: Data, data: Data): Bytes;

/** A key pair, in the encodings the standards define. */
export interface KeyPair {
  publicKey: Bytes;
  secretKey: Bytes;
}

/** The options of sign.sign and sign.signer. */
export interface SignOptions {
  /** Context string, at most 255 bytes. */
  ctx?: Data;
  /** All-zero per-signature randomness (the deterministic variant). */
  deterministic?: boolean;
  /** Per-signature randomness: 32 bytes ML-DSA and hybrids, n SLH-DSA. */
  rnd?: Bytes;
  /** HashML-DSA / HashSLH-DSA with this hash; msg is hashed inside. */
  prehash?: HashAlg;
}

/** The options of sign.verify and sign.verifier. */
export interface VerifyOptions {
  /** The context string the signature was made with. */
  ctx?: Data;
  /** The hash the signature was made with (HashML-DSA / HashSLH-DSA). */
  prehash?: HashAlg;
}

/** A signature over a message given in pieces (sign.signer). */
export interface Signer {
  /** Adds the next piece of the message. */
  update(data: Data): Signer;
  /** The bytes sign.sign gives for the whole message; opts.rnd or
   * deterministic. A signer is used once. */
  sign(opts?: SignOptions): Bytes;
  /** Wipes and frees the context. */
  end(): void;
}

/** A signature check over a message given in pieces (sign.verifier). */
export interface Verifier {
  /** Adds the next piece of the message. */
  update(data: Data): Verifier;
  /** true when sig is a valid signature of the whole message. */
  verify(sig: Bytes): boolean;
  /** Wipes and frees the context. */
  end(): void;
}

/** KangarooTwelve in pieces: update() any number of times, digest() once. */
export interface KtHasher {
  update(data: Data): KtHasher;
  /** opts.length bytes (default 32 or 64) under opts.custom; ends it. */
  digest(opts?: { length?: number; custom?: Data }): Bytes;
  /** Wipes and frees the context. */
  end(): void;
}

/** A digest of data given in pieces (hasher). */
export interface Hasher {
  /** Adds the next piece. */
  update(data: Data): Hasher;
  /** The digest; for SHAKE, len bytes more each call. */
  digest(len?: number): Bytes;
  /** Wipes and frees the context. */
  end(): void;
}

/** The options of kem.sealer and kem.box. */
export interface StreamOptions {
  /** The context, at most 255 bytes; needed again to open. */
  ctx?: Data;
  /** The chunk size, 1024 to 16777216 bytes; default 65536. */
  chunk?: number;
}

/** A stream sealed to an ML-KEM key (kem.sealer). */
export interface Sealer {
  /** The stream's header, to write first. */
  readonly header: Bytes;
  /** The chunk size in bytes. */
  readonly chunk: number;
  /** One full chunk, sealed. */
  update(chunk: Data): Bytes;
  /** The last chunk (0 to chunk bytes), sealed; the stream ends. */
  last(chunk: Data): Bytes;
  /** Wipes and frees the context. */
  end(): void;
}

/** Opens what a Sealer wrote (kem.opener). */
export interface Opener {
  /** The chunk size the header gives. */
  readonly chunk: number;
  /** One sealed chunk (chunk + 16 bytes), opened once its tag verifies. */
  update(chunk: Data): Bytes;
  /** The last sealed chunk, opened; the stream ends. */
  last(chunk: Data): Bytes;
  /** Wipes and frees the context. */
  end(): void;
}

/** A message in pieces, in order, from an iterable or an async iterable. */
export type Pieces = Iterable<Data> | AsyncIterable<Data>;

/** One package of a data record's runtime (data.env). */
export interface Package {
  name: string;
  version: string;
  /** Where it came from, such as "npm". */
  source: string;
}

/** true when a and b are equal, in time that depends only on their length. */
export function cteq(a: Data, b: Data): boolean;
/** BLAKE2b (RFC 7693), keyed with opts.key; opts.length 1 to 64 (64). */
export function blake2b(data: Data, opts?: { key?: Data; length?: number }): Bytes;
/** KangarooTwelve KT128 (RFC 9861): opts.length bytes (32), opts.custom. */
export function kt128(data: Data, opts?: { length?: number; custom?: Data }): Bytes;
/** KangarooTwelve KT256 (RFC 9861): opts.length bytes (64), opts.custom. */
export function kt256(data: Data, opts?: { length?: number; custom?: Data }): Bytes;
/** The ChaCha20 stream (RFC 8439) from block opts.counter (0). NOT AUTHENTICATED. */
export function chacha20(key: Data, nonce: Data, data: Data, opts?: { counter?: number }): Bytes;
/** AES-SIV (RFC 5297): the 16-byte IV, then the ciphertext; ad is up to 126 strings. */
export function sivenc(key: Data, data: Data, ad?: Data[]): Bytes;
/** The plaintext of sivenc; throws when it does not verify. */
export function sivdec(key: Data, data: Data, ad?: Data[]): Bytes;
/** AES-GCM-SIV (RFC 8452): the ciphertext, then the 16-byte tag. */
export function gsivenc(key: Data, nonce: Data, data: Data, ad?: Data): Bytes;
/** The plaintext of gsivenc; throws when it does not verify. */
export function gsivdec(key: Data, nonce: Data, data: Data, ad?: Data): Bytes;
/** Argon2id (RFC 9106): opts t (3), m KiB (65536), p (4), length (32). */
export function argon2id(pw: Data, salt: Data, opts?: { t?: number; m?: number;
  p?: number; length?: number; key?: Data; ad?: Data }): Bytes;
/** PBKDF2 (RFC 8018) on the HMAC of alg: opts length (32). */
export function pbkdf2(alg: Exclude<HashAlg, 'shake128' | 'shake256'>, pw: Data,
  salt: Data, iters: number, opts?: { length?: number }): Bytes;
/** A digest of data given in pieces. */
export function hasher(alg: HashAlg): Hasher;
/**
 * Runs body with fill as the library's random source, then sets the one
 * before back. For tests and deterministic test vectors only. When fill
 * throws, the call fails with ERNG and its error is thrown afterwards.
 */
export function withRandom<T>(fill: (view: Uint8Array) => void, body: () => T): T;
/** KangarooTwelve (bits 128 or 256, default 128) of data given in pieces. */
export function ktHasher(bits?: 128 | 256): KtHasher;

/** Signatures: ML-DSA, SLH-DSA, Ed25519 and the hybrids. */
export const sign: {
  /**
   * seed: xi (32 bytes) for ML-DSA, SK.seed||SK.prf||PK.seed for SLH-DSA,
   * the 32-byte private key for Ed25519, xi||the Ed25519 key (64 bytes)
   * for a hybrid.
   */
  keygen(alg: SignAlg, opts?: { seed?: Bytes }): KeyPair;
  /**
   * The signature of msg. Options: `ctx` (at most 255 bytes),
   * `deterministic` (all-zero per-signature randomness), `rnd` (that
   * randomness, explicitly), `prehash` (a hash name: HashML-DSA /
   * HashSLH-DSA; msg is hashed inside).
   */
  sign(alg: SignAlg, secretKey: Bytes, msg: Data, opts?: SignOptions): Bytes;
  /** The 64-byte message representative mu of FIPS 204 (ML-DSA). */
  mu(alg: SignAlg, publicKey: Bytes, msg: Data, opts?: SignOptions): Bytes;
  /** The signature of the message whose mu is mu; opts.rnd or deterministic. */
  signmu(alg: SignAlg, secretKey: Bytes, mu: Bytes, opts?: SignOptions): Bytes;
  /** true when sig verifies for the message whose mu is mu. */
  verifymu(alg: SignAlg, publicKey: Bytes, mu: Bytes, sig: Bytes): boolean;
  /** The length of alg's version 2 secret-key container. */
  sxsize(alg: SignAlg): number;
  /** The version 2 container of secretKey: signing checks it again. */
  sxmake(alg: SignAlg, secretKey: Bytes): Bytes;
  /** true for a sound container, false for a damaged one. */
  sxcheck(alg: SignAlg, container: Bytes): boolean;
  /** A signature over a message given in pieces. */
  signer(alg: SignAlg, secretKey: Bytes, opts?: SignOptions): Signer;
  /** verify() over a message given in pieces. */
  verifier(alg: SignAlg, publicKey: Bytes, opts?: SignOptions): Verifier;
  /**
   * true when sig is a valid signature of msg under publicKey (with the
   * same `ctx` and `prehash`); false when it does not verify or is not a
   * well-formed signature. Bad arguments throw.
   */
  verify(alg: SignAlg, publicKey: Bytes, msg: Data, sig: Bytes,
    opts?: VerifyOptions): boolean;
};

/** Key encapsulation (ML-KEM, HQC), and files sealed to a KEM key in chunks. */
export const kem: {
  /** A key pair; `opts.seed` (d || z for ML-KEM) for deterministic keys. */
  keygen(alg: KemAlg, opts?: { seed?: Bytes }): KeyPair;
  /** { ciphertext, sharedSecret } for publicKey; `opts.seed` for tests. */
  encap(alg: KemAlg, publicKey: Bytes, opts?: { seed?: Bytes }):
    { ciphertext: Bytes; sharedSecret: Bytes };
  /** Implicit rejection: a bad ciphertext gives an unrelated secret. */
  decap(alg: KemAlg, secretKey: Bytes, ciphertext: Bytes): Bytes;
  /** msg sealed to the ML-KEM public key (noqtis-kseal-1). */
  seal(alg: KemAlg, publicKey: Bytes, msg: Data, opts?: { ctx?: Data }): Bytes;
  /** The message seal() sealed; EVRFY for any change, key or ctx. */
  open(alg: KemAlg, secretKey: Bytes, data: Data, opts?: { ctx?: Data }): Bytes;
  /** A stream sealed to an ML-KEM key (noqtis-kstream-1), chunk by chunk. */
  sealer(alg: KemAlg, publicKey: Bytes, opts?: StreamOptions): Sealer;
  /** Opens what sealer() wrote, chunk by chunk. */
  opener(alg: KemAlg, secretKey: Bytes, header: Bytes, opts?: { ctx?: Data }):
    Opener;
  /** Seals source to the sealed stream's pieces, one chunk held at a time. */
  box(alg: KemAlg, publicKey: Bytes, source: Pieces, opts?: StreamOptions):
    AsyncGenerator<Bytes, void, undefined>;
  /** Opens a sealed stream to its plaintext pieces, each once it verified. */
  unbox(alg: KemAlg, secretKey: Bytes, source: Pieces, opts?: { ctx?: Data }):
    AsyncGenerator<Bytes, void, undefined>;
  /** Seals source to several ML-KEM keys, signed when a sender is named. */
  boxTo(recipients: Array<{ alg: KemAlg; publicKey: Bytes }>, source: Pieces,
    opts?: StreamOptions & { sender?: { alg: SignAlg; secretKey: Bytes } }):
    AsyncGenerator<Bytes, void, undefined>;
  /** Opens what boxTo() sealed with one recipient's key; sender checks it. */
  unboxFrom(alg: KemAlg, secretKey: Bytes, source: Pieces,
    opts?: { ctx?: Data; sender?: Bytes }):
    AsyncGenerator<Bytes, void, undefined>;
};

/** Capsule files: '/'-separated relative paths to contents. */
export type Files =
  | Map<string, Data>
  | Record<string, Data>
  | Iterable<readonly [string, Data]>;

/** One check of a capsule: its name, whether it passed, what was found. */
export interface CheckRow {
  check: string;
  ok: boolean;
  detail: string;
}

/** What capsule.check found. */
export interface CheckResult {
  /** true only when every check passed. */
  ok: boolean;
  /** 0 (NQOK) or -3 (NQEVRFY). */
  code: number;
  checks: CheckRow[];
  /** true when the checks left files out (only, a proof): ok then says
   * nothing of the others. */
  partial: boolean;
}

/** The options of capsule.check. */
export interface CheckOptions {
  /** The public key the seal must carry; without it the seal's own. */
  trust?: Bytes;
  /** DER certificates of TSA trust anchors, at most 32. */
  anchors?: Bytes[];
  /** Check just these paths; "partial" rows say what was left out. */
  only?: string[];
  /** Capsules among which a format 3 or 2 capsule's inputs are found by id. */
  lineage?: Files[];
  /** Key statements from capsule.rotate, revoke or expire; need trust. */
  keys?: Data[];
  /** A proof from capsule.prove, checked instead of (or with) the files. */
  proof?: Data;
}

/** The options of capsule.seal. */
export interface SealOptions {
  /** A JSON value, or JSON text, kept in the manifest. */
  meta?: unknown;
  /** Creation time in seconds since 1970; default the clock. */
  time?: number;
  /** 3 (the default): a Merkle tree over the files with a secret salt
   * in each leaf, fresh unless saltKey is given; 2: the same unsalted;
   * 1: a flat manifest; 2 and 1 for readers before 0.3.0. */
  format?: 1 | 2 | 3;
  /** Formats 3 and 2: the capsules this one was made from, by capsule.id. */
  inputs?: { name: string; id: Bytes }[];
  /** Format 3: 32 secret bytes the salts are derived from (reproducible). */
  saltKey?: Bytes;
}

/** The options of a key statement (capsule.rotate, revoke, expire). */
export interface KeyOptions {
  /** When it takes effect: seconds since 1970 or a Date; default now. */
  at?: number | Date;
  /** Up to 255 bytes of text. */
  reason?: string;
}

/** One file a manifest lists. */
export interface FileEntry {
  path: string;
  /** Its size in bytes. */
  size: number;
  /** 64 hex digits. */
  sha256: string;
}

/** Capsules: seal files, check them, prove some of them, timestamps, key statements. */
export const capsule: {
  /** files may be null when opts.proof is given. */
  check(files: Files | null, opts?: CheckOptions): CheckResult;
  /**
   * Seals the files: returns { 'noqtis.json', 'noqtis.sig' } as bytes, to
   * store beside them. Options: `meta` (a JSON value or JSON text, kept in
   * the manifest), `time` (creation time in seconds since 1970; default
   * the clock), `format` (3, the default: a Merkle tree over the files
   * with a secret salt in each leaf, for capsule.prove, so that a proof
   * confirms no guess of the other files; 2: the same without salts,
   * whose proofs let such a guess be confirmed; 1: a flat manifest, signed
   * whole; 2 and 1 for readers older than 0.3.0), `inputs` (formats 3 and
   * 2: [{ name, id }], the capsules this one was made from, each id the 32
   * bytes capsule.id gives), `saltKey` (format 3: 32 secret bytes the
   * salts are derived from, for a reproducible capsule; else fresh, so two
   * seals of the same files differ).
   */
  seal(files: Files, alg: SignAlg, secretKey: Bytes, publicKey: Bytes,
    opts?: SealOptions): { 'noqtis.json': Bytes; 'noqtis.sig': Bytes };
  /** The capsule's id (32 bytes); nothing is checked. */
  id(files: Files): Bytes;
  /** A proof (JSON bytes) that paths are files of a format 3 or 2
   * capsule; of format 2, its hashes let a guess of another file be
   * confirmed. */
  prove(files: Files, paths: string | string[]): Bytes;
  /** The files the manifest lists; nothing is checked. */
  files(files: Files): FileEntry[];
  /** A key statement (JSON bytes): the key pair is replaced by the new. */
  rotate(alg: SignAlg, secretKey: Bytes, publicKey: Bytes, newAlg: SignAlg,
    newSecretKey: Bytes, newPublicKey: Bytes, opts?: KeyOptions): Bytes;
  /** A key statement (JSON bytes) that the key pair is revoked. */
  revoke(alg: SignAlg, secretKey: Bytes, publicKey: Bytes,
    opts?: KeyOptions): Bytes;
  /** A key statement (JSON bytes) that the key pair seals until opts.at. */
  expire(alg: SignAlg, secretKey: Bytes, publicKey: Bytes,
    opts: KeyOptions): Bytes;
  /** What the capsule says ("info.*" rows), with nothing checked. */
  inspect(files: Files): CheckResult;
  /** Why seal() refused the files, or null. */
  sealWhy(files: Files): { why: string; path: string } | null;
  /** The RFC 3161 TimeStampReq for the seal. */
  tsreq(files: Files, opts?: { nonce?: Bytes }): Bytes;
  /** The seal with the TSA's reply as its timestamp, once it checks. */
  tsput(files: Files, reply: Data, opts?: { nonce?: Bytes; anchors?: Bytes[] }):
    { 'noqtis.sig': Bytes; time: number };
  /** The TimeStampReq of the evidence record's next archive timestamp. */
  ersreq(files: Files, opts?: { hash?: HashAlg; nonce?: Bytes }): Bytes;
  /** The evidence record with the reply added, once both check. */
  ersput(files: Files, reply: Data,
    opts?: { hash?: HashAlg; nonce?: Bytes; anchors?: Bytes[] }):
    { 'noqtis.ers': Bytes; time: number; how: 'new' | 'timestamp' | 'hash-tree' };
  /** The capsule as one file (noqtis-bundle-1). */
  pack(files: Files, opts?: { files?: boolean }): Bytes;
  /** A bundle's files; EDEC for anything a capsule cannot hold. */
  unpack(bundle: Data): Map<string, Bytes>;
  /** Checks an append-only chain of capsules, oldest first. */
  chain(caps: Files[], opts?: { trust?: Bytes; anchors?: Bytes[] }):
    DReport & { head: Bytes | null };
};

/** DSSE envelopes, signed and verified. */
export const dsse: {
  /** A DSSE envelope (canonical JSON bytes) signed by the key pair. */
  sign(alg: SignAlg, secretKey: Bytes, publicKey: Bytes, type: string,
    payload: Data): Bytes;
  /** The payload and its type, or null when no signature verifies. */
  verify(alg: SignAlg, publicKey: Bytes, envelope: Data):
    { payload: Bytes; payloadType: string } | null;
};

/** What an identity card says (idcard.make). */
export interface CardFields {
  /** 1 to 255 bytes of text, no control character, no edge spaces. */
  name: string;
  /** An ORCID iD or its https://orcid.org/ address; check digit verified. */
  orcid?: string | null;
  email?: string | null;
  /** An https:// address. */
  url?: string | null;
  affil?: string | null;
}

/** An identity card that verified (idcard.verify). */
export interface Card {
  name: string;
  orcid: string | null;
  email: string | null;
  url: string | null;
  affil: string | null;
  /** YYYY-MM-DDTHH:MM:SSZ */
  created: string;
  alg: string;
  publicKey: Bytes;
  /** The SHA-256 of publicKey, hex. */
  keySha256: string;
}

/** Identity cards for signing keys. */
export const idcard: {
  /** An identity card (JSON bytes) for the key pair, signed by it. */
  make(alg: SignAlg, secretKey: Bytes, publicKey: Bytes, fields: CardFields,
    opts?: { at?: number | Date }): Bytes;
  /** The card, or null when it does not verify or is not trust's. */
  verify(card: Data, opts?: { trust?: Bytes | null }): Card | null;
};

/** Key files as the command-line tool writes them, with or without a passphrase. */
export const keyfile: {
  /**
   * The CLI's key file text for a key: kind is 'pub' or 'sec'; a secret
   * key with `opts.passphrase` (bytes or text) is kept under it, as
   * `noqtis keygen --pass-fd` writes it.
   */
  encode(alg: SignAlg | KemAlg, kind: 'pub' | 'sec', key: Bytes,
    opts?: { passphrase?: Data }): string;
  /** sk under a passphrase (noqtis-pwkey-1). */
  pwenc(passphrase: Data, sk: Bytes,
    opts?: { ad?: Data; m?: number; t?: number; p?: number }): Bytes;
  /** Argon2id, the derivation of pwenc(). */
  readonly KDF_ARGON2ID: 1;
  /** PBKDF2 with HMAC-SHA-256. */
  readonly KDF_PBKDF2: 2;
  /** pwenc() under kdf; with KDF_PBKDF2, t is the iteration count. */
  pwenc2(kdf: 1 | 2, passphrase: Data, sk: Bytes,
    opts?: { ad?: Data; m?: number; t?: number; p?: number }): Bytes;
  /** The key pwenc() protected; EVRFY for a wrong passphrase. */
  pwdec(passphrase: Data, data: Bytes, opts?: { ad?: Data }): Bytes;
  /**
   * { alg, kind, key } from key file text, strictly as the CLI reads it;
   * a secret key under a passphrase needs `opts.passphrase`.
   */
  decode(text: string | Bytes, opts?: { passphrase?: Data }):
    { alg: string; kind: 'pub' | 'sec'; key: Bytes };
};

/** What an X.509 certificate says of its key and holder. */
export interface Cert {
  /** '' for a key of a kind noqtis does not have. */
  alg: string; kem: boolean;
  /** SHA-256 of the certificate, hex. */
  fingerprint: string;
  /** Seconds since 1970. */
  notBefore: number; notAfter: number;
  ca: boolean; name: string; email: string;
  /** Empty when read as a signer alone. */
  publicKey: Bytes;
}

/** ASCII armor (RFC 7468). */
export const armor: {
  /** data as text (RFC 7468) under the label. */
  encode(label: string, data: Data): string;
  /** One armor read back. */
  decode(text: Data): { label: string; data: Bytes };
};

/** X.509 certificates and S/MIME (CMS) signed and encrypted mail. */
export const mail: {
  /** A self-signed X.509 certificate (DER) for a signature key. */
  selfCert(alg: SignAlg, secretKey: Bytes, publicKey: Bytes, name: string,
    opts?: { email?: string | null; notBefore?: number | Date;
      notAfter?: number | Date }): Bytes;
  /** A certificate for an ML-KEM public key, issued by a signature key. */
  kemCert(issuerAlg: SignAlg, issuerSecretKey: Bytes,
    issuerCertificate: Bytes, alg: KemAlg, publicKey: Bytes,
    opts?: { notBefore?: number | Date; notAfter?: number | Date }): Bytes;
  /**
   * What a certificate (DER) says: { alg, kem, fingerprint, notBefore,
   * notAfter, ca, name, email, publicKey }. It checks no signature;
   * cmsVerify() and smimeVerify() do, against anchors.
   */
  readCert(certificate: Bytes): Cert;
  /** A CMS SignedData (DER). */
  cmsSign(alg: SignAlg, secretKey: Bytes, certificate: Bytes, content: Data,
    opts?: { detached?: boolean; at?: number | Date }): Bytes;
  /** The content and the signer, or null when it does not verify. */
  cmsVerify(cms: Data, anchors: Bytes[],
    opts?: { content?: Data | null; at?: number | Date }):
    { content: Bytes; signer: Cert } | null;
  /** A CMS AuthEnvelopedData (DER) to ML-KEM certificates. */
  cmsEncrypt(certificates: Bytes[], content: Data): Bytes;
  /** The content, or null when it is not for this key or was changed. */
  cmsDecrypt(alg: KemAlg, secretKey: Bytes, cms: Data,
    opts?: { certificate?: Bytes | null }): Bytes | null;
  /**
   * An S/MIME message (RFC 8551) of the MIME entity (header lines, an
   * empty line, the body), signed as cmsSign() signs:
   * application/pkcs7-mime, or with `opts.detached` multipart/signed.
   */
  smimeSign(alg: SignAlg, secretKey: Bytes, certificate: Bytes, entity: Data,
    opts?: { detached?: boolean; at?: number | Date }): string;
  /** { entity, signer } of a signed S/MIME message, or null. */
  smimeVerify(mime: Data, anchors: Bytes[], opts?: { at?: number | Date }):
    { entity: string; signer: Cert } | null;
  /** An encrypted S/MIME message of the entity to the certificates. */
  smimeEncrypt(certificates: Bytes[], entity: Data): string;
  /** The MIME entity inside an encrypted S/MIME message, or null. */
  smimeDecrypt(alg: KemAlg, secretKey: Bytes, mime: Data,
    opts?: { certificate?: Bytes | null }): string | null;
};

/** An OpenPGP signature algorithm (pgp.generate). */
export type PgpAlg = 'mldsa65-ed25519' | 'ed25519' | 'slh-shake-128s'
  | 'slh-shake-128f' | 'slh-shake-256s';
/** An OpenPGP encryption algorithm (pgp.generate). */
export type PgpEncAlg = 'mlkem768-x25519' | 'x25519';
/** The kind of an OpenPGP armor block. */
export type PgpArmor = 'message' | 'public key' | 'private key' | 'signature';

/** What an OpenPGP key or certificate says of itself. */
export interface PgpKey {
  alg: string; encAlg: string | null; secret: boolean; locked: boolean;
  fingerprint: string; encFingerprint: string | null;
  /** Seconds since 1970; expires null: never. */
  created: number; expires: number | null; userId: string;
}

/** OpenPGP (RFC 9580) version 6 keys, signatures and encrypted messages. */
export const pgp: {
  /** A new version 6 OpenPGP key (RFC 9580). */
  generate(userId: string, opts?: { alg?: PgpAlg; encAlg?: PgpEncAlg | null;
    passphrase?: Data | null; created?: number | Date }):
    { secretKey: Bytes; certificate: Bytes };
  /**
   * What an OpenPGP key or certificate says: { alg, encAlg, secret,
   * locked, fingerprint, encFingerprint, created, expires, userId }
   * (encAlg, encFingerprint and expires null when it has none).
   */
  info(key: Bytes): PgpKey;
  /**
   * `content` signed with the secret key: `opts.mode` 'inline' (a signed
   * message that carries the data, the default), 'detached' (the
   * signature alone) or 'clear' (the text with the armored signature
   * under it). Binary packets, except 'clear', which is text as bytes.
   */
  sign(secretKey: Bytes, content: Data,
    opts?: { mode?: 'inline' | 'detached' | 'clear';
      passphrase?: Data | null; at?: number | Date }): Bytes;
  /** The data and the signature's time, or null. */
  verify(certificate: Bytes, signature: Data,
    opts?: { content?: Data | null }): { data: Bytes; at: number } | null;
  /**
   * `content` encrypted to the encryption subkeys of `opts.to`
   * (certificates, at most 64) and, with `opts.passphrase`, to that
   * passphrase as well: AES-256 with OCB. With `opts.signer` (a secret
   * key, `opts.signerPassphrase` its passphrase) it is signed first.
   */
  encrypt(content: Data, opts?: { to?: Bytes[]; passphrase?: Data | null;
    signer?: Bytes | null; signerPassphrase?: Data | null;
    at?: number | Date }): Bytes;
  /** The content, or null when it does not open. */
  decrypt(message: Data, opts?: { key?: Bytes | null;
    passphrase?: Data | null; signer?: Bytes | null }):
    { data: Bytes; signed: boolean; at: number | null } | null;
  /** Packets as ASCII armor of `kind`: 'message', 'public key', ... */
  armor(kind: PgpArmor, data: Data): string;
  /** { kind, data } of one OpenPGP armor. */
  dearmor(text: Data): { kind: PgpArmor; data: Bytes };
};

/** How far a key store trusts a key's holder to certify other keys. */
export type Trust = 'unknown' | 'never' | 'marginal' | 'full' | 'ultimate';
/** The files of a key store: path to bytes. */
export type StoreFiles = Map<string, Data> | Record<string, Data> | null;

/** One public key of a store. */
export interface StoreKey {
  alg: string; kem: boolean; fingerprint: Bytes; name: string; email: string;
  card: boolean; trust: Trust; valid: 'none' | 'marginal' | 'full';
  certs: number;
}

/** A key store of other people's public keys, kept as files in memory. */
export const keystore: {
  /**
   * A store of other people's public keys, as files in memory (a Map or
   * an object of path to bytes; null or {} for a new store): every call
   * that changes it returns the new files as `files`, to keep. add()
   * puts the public key in under `name` and `opts.email`, or with
   * `opts.card` (its identity card; `name` is then undefined) under what
   * the card says, and returns { files, fingerprint }.
   */
  add(files: StoreFiles, alg: SignAlg | KemAlg, publicKey: Bytes,
    name: string | undefined,
    opts?: { email?: string | null; card?: Data | null }):
    { files: Map<string, Bytes>; fingerprint: Bytes };
  /**
   * The keys whose name, address or fingerprint (hex, from its start)
   * matches `query` (all with none): [{ alg, kem, fingerprint, name,
   * email, card, trust, valid, certs }]. A key is valid 'full' when a
   * valid key trusted 'full' certified it, or three trusted 'marginal';
   * keys trusted 'ultimate' are the owner's own.
   */
  list(files: StoreFiles, query?: string | null): StoreKey[];
  /** { alg, publicKey } of the key with the fingerprint. */
  get(files: StoreFiles, fingerprint: Bytes | string):
    { alg: string; publicKey: Bytes };
  /**
   * Signs, with the signature key pair, that the key `fingerprint`
   * belongs to the name and address the store has for it: { files,
   * cert }, the certification kept in the store and as text to pass on.
   */
  certify(files: StoreFiles, alg: SignAlg, secretKey: Bytes,
    publicKey: Bytes, fingerprint: Bytes | string,
    opts?: { at?: number | Date }):
    { files: Map<string, Bytes>; cert: string };
  /** Puts a certification someone else made into the store: { files }. */
  addCert(files: StoreFiles, cert: Data): { files: Map<string, Bytes> };
  /**
   * Sets how far the owner of the key is trusted to certify other keys:
   * 'unknown', 'never', 'marginal', 'full' or 'ultimate'. { files }.
   */
  trust(files: StoreFiles, fingerprint: Bytes | string, level: Trust):
    { files: Map<string, Bytes> };
  /** Removes the key and what the store holds about it: { files }. */
  remove(files: StoreFiles, fingerprint: Bytes | string):
    { files: Map<string, Bytes> };
  /**
   * A bundle (text) of a signature key that has an identity card: the
   * card, then every other key it certified under its own name and
   * address, each with that certification. It is what another store
   * imports and what is published at its url().
   */
  export(files: StoreFiles, fingerprint: Bytes | string): string;
  /**
   * Puts the keys of a bundle into the store: { files, fingerprint,
   * keys }, the first key's fingerprint and how many came in. With
   * `opts.email` the bundle's keys must be for that address.
   */
  imports(files: StoreFiles, bundle: Data, opts?: { email?: string | null }):
    { files: Map<string, Bytes>; fingerprint: Bytes; keys: number };
  /** Where the keys of an address are looked for, over https. */
  url(email: string): string;
};

/** A row of a data check; stats holds a drift row's numbers. */
export interface DRow {
  check: string; ok: boolean; detail: string;
  stats: Record<string, unknown> | null;
}
/** What a data check found: ok only when every row passed. */
export interface DReport { ok: boolean; code: number; rows: DRow[] }
/** How a CSV file is read: delim one ASCII character (','), header (true),
 * ranges: schema() pins number and date ranges too. */
export interface CsvOptions { delim?: string; header?: boolean; ranges?: boolean }
/** When drift() calls a column drifted (noqtis-drift(1)): PSI psiwarn
 * (0.1) warns and psifail (0.25) fails when both samples have minn
 * (1000) values; a KS or chi-square p-value below alpha (0.001) warns;
 * benford tests first digits too. */
export interface DriftOptions extends CsvOptions {
  psiwarn?: number; psifail?: number; alpha?: number; minn?: number;
  benford?: boolean;
}
/** A JSON value given as JSON text or as an object. */
export type Element = string | Record<string, unknown>;

/** The data layer (noqtis-data(5)): records are their JSON text. */
/** Options of env.snapshot. */
export interface EnvOptions {
  /** config_paths, env_keys and skip, as an object or its JSON text. */
  config?: string | {
    config_paths?: string[]; env_keys?: string[]; skip?: string[];
  };
  /** Parts that are off by default: hostname, units, listeners. */
  include?: string[];
  /** Parts to leave out: packages, sysctls, configs, env, units, ... */
  skip?: string[];
  /** A machine's files, its paths (no leading /) to their bytes. */
  files?: Files;
  /** The variables the config names, name to value. */
  vars?: Record<string, string | undefined>;
}

/** One difference between two snapshots. */
export interface EnvDiffRow {
  /** The part: host, packages, sysctls, ... */
  section: string;
  /** The member or element's key ("" for a whole part). */
  key: string;
  /** The value in the first snapshot, or null. */
  was: string | null;
  /** The value in the second snapshot, or null. */
  now: string | null;
}

/** Environment snapshots (noqtis-env-1, noqtis-env(5)). */
export const env: {
  /** The snapshot's file name in a capsule folder. */
  readonly FILE: 'noqtis.env.json';
  /** The snapshot of the machine whose files are given, as JSON text. */
  snapshot(opts?: EnvOptions): string;
  /** A snapshot taken as recorded (JSON text) was. */
  like(recorded: string, opts?: Pick<EnvOptions, 'files' | 'vars'>): string;
  /** What differs between snapshots a and b. */
  diff(a: string, b: string): EnvDiffRow[];
  /** A config's warnings; throws when it is refused. */
  checkConfig(config: NonNullable<EnvOptions['config']>): string[];
};

export const data: {
  /** The record (JSON text) in canonical form; throws when it is not one. */
  canon(record: string): string;
  /**
   * A record with each of paths (files of the capsule given as files)
   * recorded as a source, its SHA-256 and size, keeping what record (JSON
   * text, or null for a new one) says of it; fields (url, title, ...) set
   * as strings. Returns the new record's text.
   */
  add(record: string | null, files: Files, paths: string | string[],
    fields?: Record<string, string>): string;
  /** record with element (JSON text or a value) put in member. */
  put(record: string, member: string, element: Element): string;
  /** Checks the capsule given as files against its noqtis.data.json. */
  check(files: Files): DReport;
  /** The schema of the CSV file path of files, a "schemas" element. */
  schema(files: Files, path: string, opts?: CsvOptions): string;
  /** Checks the CSV file of a "schemas" element against it. */
  schemaCheck(files: Files, schema: Element): DReport;
  /** The drift summaries of the CSV file path of files, a "stats" element. */
  pin(files: Files, path: string, opts?: CsvOptions): string;
  /**
   * Compares the CSV file data (bytes or text) with the "stats" element
   * stats: { ok, code, rows } with a "drift" or "drift.warn" row per
   * column. Options: psiwarn, psifail, alpha, minn, benford, delim, header.
   */
  drift(stats: Element, data: Data, opts?: DriftOptions): DReport;
  /** What changed from capsule a to capsule b (each as files). */
  diff(a: Files, b: Files): DReport;
  /**
   * The addresses the source path of record can be fetched from, in the
   * order to try them: [{ kind: 'url' | 'portal' | 'mirror' | 'archived',
   * url }]; none for a synthetic source.
   */
  addrs(record: string, path: string):
    { kind: 'url' | 'portal' | 'mirror' | 'archived'; url: string }[];
  /** Whether bytes are the source path's recorded bytes (size, SHA-256). */
  verify(record: string, path: string, bytes: Data): boolean;
  /** Field name of element i of member, as text; null when there is none. */
  field(record: string, member: string, i: number, name: string):
    string | null;
  /** The request (a GET address) for a source's resolver (JSON). */
  request(resolver: Element): string;
  /**
   * Reads the portal's reply to request(): { url, time }, time the
   * Wayback Machine copy's ("" for the other portals).
   */
  reply(resolver: Element, body: Data): { url: string; time: string };
  /** The raw-bytes address of a Wayback Machine copy. */
  wayback(url: string): string;
  /** The element of member with key (path or name), or null. */
  key(record: string, member: string, key: string): string | null;
  /** record without the element of member with key, or the whole member. */
  del(record: string, member: string, key?: string | null): string;
  /**
   * Writes a synthetic stand-in for the CSV file path from record's schema
   * of it (rows rows, 0: the schema's minimum, else 100; the same bytes for
   * the same seed): { record, data }, the record with it as a synthetic
   * source. files are the capsule's other files (may be empty).
   */
  synth(record: string, files: Files, path: string, seed: number,
    rows?: number): { record: string; data: Bytes };
  /**
   * The "stats" element stats calibrated on the CSV files datas (bytes or
   * text each) known not to have drifted from it: drift() then warns only
   * beyond what they showed. Options as drift() (delim, header).
   */
  calibrate(stats: Element, datas: Data[], opts?: CsvOptions): string;
  /**
   * The SHA-256 of each `chunk` bytes (1,024 to 2^30) of data, the file
   * path, as a "chunks" element, so that a piece of it can be checked
   * alone (piece()).
   */
  chunks(data: Data, path: string, chunk: number): string;
  /**
   * Checks piece, the bytes of a "chunks" element's file from byte off on
   * (a multiple of its chunk), against the element: { ok, code, rows }.
   */
  piece(element: Element, piece: Data, off?: number): DReport;
  /**
   * Checks data, the whole file of a "chunks" element, against the
   * element: every chunk, and a file shorter than recorded fails.
   */
  whole(element: Element, data: Data): DReport;
  /** The commitment to m under salt (16 to 1,024 bytes): 64 hex digits. */
  commitment(salt: Bytes, m: Data): string;
  /**
   * A commitment to m (a randomisation list, an analysis plan), as `noqtis
   * commit` records it: { record, salt }, the record with it and the
   * 32-byte secret salt, to keep outside the capsule until the reveal.
   * Options: kind ('randomisation', 'preregistration', 'other'), label,
   * after (a UTC time before which it is not to be revealed), time
   * (seconds since 1970; default the clock).
   */
  commit(record: string, m: Data, opts?: { kind?: string; label?: string;
    after?: string; time?: number }): { record: string; salt: Bytes };
  /** The index in "commits" of the commitment to m under salt, or null. */
  reveal(record: string, m: Data, salt: Bytes): number | null;
  /** How to cite the data, from record's "cite": fmt 'cff' or 'bib'. */
  cite(record: string, fmt?: 'cff' | 'bib' | 'bibtex'): string;
  /**
   * A report of the capsule given as files, as `noqtis report` writes it:
   * whether every check passed, the capsule's check (with `opts.trust` the
   * seal must be by that key), what its record says and the record's
   * check. `opts.format` 'md' (default) or 'txt'.
   */
  report(files: Files, opts?: { trust?: Bytes; format?: 'md' | 'txt' }): string;
  /**
   * record with its "env" set as `noqtis env` records it (os, arch, the
   * noqtis version, locale, tz), with the JavaScript runtime: Node, Deno
   * or Bun and its version, or the browser's user agent, and the packages
   * (opts.packages, else none: a page or module knows no list of its
   * own). Options: rng and seed, locks ({ path: bytes } of lock files,
   * recorded with their SHA-256), packages ([{ name, version, source }]).
   */
  env(record: string, opts?: { rng?: string; seed?: number | string;
    locks?: Record<string, Data>; packages?: Package[] }): string;
};

/** The library's NQE* codes, by name. */
export const codes: Readonly<{
  OK: 0; EARG: -1; EBUF: -2; EVRFY: -3; EDEC: -4; ERNG: -5; EMEM: -6;
  EIO: -7; ENOSUP: -8; ELIM: -9; ESTATE: -10; EFLT: -11; EKAT: -12; ESTOP: -13;
}>;

/** The library's message (nqerr) for an NQE* code. */
export function errmsg(code: number): string;

/** A failed call: code is the library's NQE* code, the message says why. */
export class NoqtisError extends Error {
  /** The NQE* code, negative. */
  readonly code: number;
}

declare const _default: {
  init: typeof init; version: typeof version; selftest: typeof selftest;
  algs: typeof algs; random: typeof random; hash: typeof hash;
  hmac: typeof hmac;
  sign: typeof sign; kem: typeof kem; capsule: typeof capsule;
  dsse: typeof dsse; idcard: typeof idcard; keyfile: typeof keyfile;
  data: typeof data; env: typeof env; armor: typeof armor; mail: typeof mail;
  pgp: typeof pgp; keystore: typeof keystore;
  NoqtisError: typeof NoqtisError;
  codes: typeof codes; errmsg: typeof errmsg;
  cteq: typeof cteq; blake2b: typeof blake2b; argon2id: typeof argon2id;
  pbkdf2: typeof pbkdf2; hasher: typeof hasher; kt128: typeof kt128;
  kt256: typeof kt256; ktHasher: typeof ktHasher;
  withRandom: typeof withRandom; chacha20: typeof chacha20;
  sivenc: typeof sivenc; sivdec: typeof sivdec; gsivenc: typeof gsivenc;
  gsivdec: typeof gsivdec;
};
export default _default;
