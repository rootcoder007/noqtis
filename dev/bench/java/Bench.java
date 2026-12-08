// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.Xof;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.agreement.X448Agreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.generators.Ed448KeyPairGenerator;
import org.bouncycastle.crypto.generators.FrodoKEMKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.generators.X448KeyPairGenerator;
import org.bouncycastle.crypto.kems.FrodoKEMExtractor;
import org.bouncycastle.crypto.kems.FrodoKEMGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.Ed448Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.bouncycastle.pqc.crypto.hqc.HQCKEMExtractor;
import org.bouncycastle.pqc.crypto.hqc.HQCKEMGenerator;
import org.bouncycastle.pqc.crypto.hqc.HQCKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.hqc.HQCKeyPairGenerator;
import org.bouncycastle.pqc.crypto.hqc.HQCParameters;
import org.bouncycastle.pqc.crypto.hqc.HQCPrivateKeyParameters;

/**
 * Bouncy Castle (its lightweight API) in dev/bench/run.sh. Each operation
 * first runs untimed for as long as it will be timed, so that the JIT has
 * compiled it, then runs for BENCH_SECS seconds (at least once) and
 * prints the line of JSON dev/bench/bench.h prints.
 */
public final class Bench {
  static final SecureRandom R = new SecureRandom();
  static final byte[] MSG = new byte[32];
  static final byte[] BUF = new byte[16384];
  static double secs = 1.0;
  static String[] algs = new String[0];
  static String ver = "?";

  static boolean want(String a) {
    return algs.length == 0 || Arrays.asList(algs).contains(a);
  }

  static void t(String alg, String op, BooleanSupplier f) {
    long n = 0;
    double e;
    long w = System.nanoTime();
    do {
      if (!f.getAsBoolean()) {
        System.err.println("BouncyCastle: " + alg + " " + op + " failed");
        return;
      }
    } while ((System.nanoTime() - w) / 1e9 < secs);
    long t0 = System.nanoTime();
    do {
      f.getAsBoolean();
      n++;
      e = (System.nanoTime() - t0) / 1e9;
    } while (e < secs);
    System.out.printf("{\"lib\":\"BouncyCastle\",\"version\":\"%s\",\"alg\":\"%s\","
        + "\"op\":\"%s\",\"ops_per_s\":%.2f}%n", ver, alg, op, n / e);
  }

  interface Kg { AsymmetricCipherKeyPair gen(); }
  interface Enc { SecretWithEncapsulation enc(AsymmetricKeyParameter pk); }
  interface Dec { byte[] dec(AsymmetricKeyParameter sk, byte[] ct); }

  static void kem(String alg, Kg kg, Enc enc, Dec dec) {
    if (!want(alg)) return;
    t(alg, "keygen", () -> kg.gen() != null);
    AsymmetricCipherKeyPair kp = kg.gen();
    SecretWithEncapsulation s = enc.enc(kp.getPublic());
    byte[] ct = s.getEncapsulation(), k1 = s.getSecret();
    t(alg, "encaps", () -> enc.enc(kp.getPublic()) != null);
    t(alg, "decaps", () -> Arrays.equals(dec.dec(kp.getPrivate(), ct), k1));
  }

  static void mlkem(String alg, MLKEMParameters p) {
    MLKEMKeyPairGenerator g = new MLKEMKeyPairGenerator();
    g.init(new MLKEMKeyGenerationParameters(R, p));
    MLKEMGenerator e = new MLKEMGenerator(R);
    kem(alg, g::generateKeyPair, e::generateEncapsulated,
        (sk, ct) -> new MLKEMExtractor((MLKEMPrivateKeyParameters) sk).extractSecret(ct));
  }

  static void frodo(String alg, FrodoKEMParameters p) {
    FrodoKEMKeyPairGenerator g = new FrodoKEMKeyPairGenerator();
    g.init(new FrodoKEMKeyGenerationParameters(R, p));
    FrodoKEMGenerator e = new FrodoKEMGenerator(R);
    kem(alg, g::generateKeyPair, e::generateEncapsulated,
        (sk, ct) -> new FrodoKEMExtractor((FrodoKEMPrivateKeyParameters) sk).extractSecret(ct));
  }

  static void hqc(String alg, HQCParameters p) {
    HQCKeyPairGenerator g = new HQCKeyPairGenerator();
    g.init(new HQCKeyGenerationParameters(R, p));
    HQCKEMGenerator e = new HQCKEMGenerator(R);
    kem(alg, g::generateKeyPair, e::generateEncapsulated,
        (sk, ct) -> new HQCKEMExtractor((HQCPrivateKeyParameters) sk).extractSecret(ct));
  }

  static void mldsa(String alg, MLDSAParameters p) {
    if (!want(alg)) return;
    MLDSAKeyPairGenerator g = new MLDSAKeyPairGenerator();
    g.init(new MLDSAKeyGenerationParameters(R, p));
    t(alg, "keygen", () -> g.generateKeyPair() != null);
    AsymmetricCipherKeyPair kp = g.generateKeyPair();
    MLDSASigner s = new MLDSASigner(), v = new MLDSASigner();
    byte[][] sig = new byte[1][];
    t(alg, "sign", () -> {
      try {
        s.init(true, new ParametersWithRandom(kp.getPrivate(), R));
        s.update(MSG, 0, MSG.length);
        sig[0] = s.generateSignature();
        return true;
      } catch (Exception x) {
        return false;
      }
    });
    t(alg, "verify", () -> {
      v.init(false, kp.getPublic());
      v.update(MSG, 0, MSG.length);
      return v.verifySignature(sig[0]);
    });
  }

  static void slh(String alg, SLHDSAParameters p) {
    if (!want(alg)) return;
    SLHDSAKeyPairGenerator g = new SLHDSAKeyPairGenerator();
    g.init(new SLHDSAKeyGenerationParameters(R, p));
    t(alg, "keygen", () -> g.generateKeyPair() != null);
    AsymmetricCipherKeyPair kp = g.generateKeyPair();
    SLHDSASigner s = new SLHDSASigner(), v = new SLHDSASigner();
    s.init(true, new ParametersWithRandom(kp.getPrivate(), R));
    v.init(false, kp.getPublic());
    byte[][] sig = {s.generateSignature(MSG)};
    t(alg, "sign", () -> (sig[0] = s.generateSignature(MSG)) != null);
    t(alg, "verify", () -> v.verifySignature(MSG, sig[0]));
  }

  static void eddsa() {
    if (want("Ed25519")) {
      Ed25519KeyPairGenerator g = new Ed25519KeyPairGenerator();
      g.init(new Ed25519KeyGenerationParameters(R));
      t("Ed25519", "keygen", () -> g.generateKeyPair() != null);
      AsymmetricCipherKeyPair kp = g.generateKeyPair();
      Ed25519Signer s = new Ed25519Signer(), v = new Ed25519Signer();
      s.init(true, kp.getPrivate());
      v.init(false, kp.getPublic());
      byte[][] sig = new byte[1][];
      t("Ed25519", "sign", () -> {
        s.update(MSG, 0, MSG.length);
        return (sig[0] = s.generateSignature()) != null;
      });
      t("Ed25519", "verify", () -> {
        v.update(MSG, 0, MSG.length);
        return v.verifySignature(sig[0]);
      });
    }
    if (want("Ed448")) {
      Ed448KeyPairGenerator g = new Ed448KeyPairGenerator();
      g.init(new Ed448KeyGenerationParameters(R));
      t("Ed448", "keygen", () -> g.generateKeyPair() != null);
      AsymmetricCipherKeyPair kp = g.generateKeyPair();
      Ed448Signer s = new Ed448Signer(new byte[0]), v = new Ed448Signer(new byte[0]);
      s.init(true, kp.getPrivate());
      v.init(false, kp.getPublic());
      byte[][] sig = new byte[1][];
      t("Ed448", "sign", () -> {
        s.update(MSG, 0, MSG.length);
        return (sig[0] = s.generateSignature()) != null;
      });
      t("Ed448", "verify", () -> {
        v.update(MSG, 0, MSG.length);
        return v.verifySignature(sig[0]);
      });
    }
  }

  static void xdh() {
    if (want("X25519")) {
      X25519KeyPairGenerator g = new X25519KeyPairGenerator();
      g.init(new X25519KeyGenerationParameters(R));
      t("X25519", "keygen", () -> g.generateKeyPair() != null);
      AsymmetricCipherKeyPair a = g.generateKeyPair(), b = g.generateKeyPair();
      X25519Agreement x = new X25519Agreement();
      x.init(a.getPrivate());
      byte[] s = new byte[32];
      t("X25519", "derive", () -> {
        x.calculateAgreement(b.getPublic(), s, 0);
        return true;
      });
    }
    if (want("X448")) {
      X448KeyPairGenerator g = new X448KeyPairGenerator();
      g.init(new X448KeyGenerationParameters(R));
      t("X448", "keygen", () -> g.generateKeyPair() != null);
      AsymmetricCipherKeyPair a = g.generateKeyPair(), b = g.generateKeyPair();
      X448Agreement x = new X448Agreement();
      x.init(a.getPrivate());
      byte[] s = new byte[56];
      t("X448", "derive", () -> {
        x.calculateAgreement(b.getPublic(), s, 0);
        return true;
      });
    }
  }

  static void hash(String alg, Digest d, int xof) {
    if (!want(alg)) return;
    byte[] o = new byte[64];
    t(alg, "hash", () -> {
      d.update(BUF, 0, BUF.length);
      if (xof > 0) ((Xof) d).doFinal(o, 0, xof);
      else d.doFinal(o, 0);
      return true;
    });
  }

  public static void main(String[] a) {
    String s = System.getenv("BENCH_SECS"), al = System.getenv("BENCH_ALGS");
    if (s != null && !s.isEmpty()) secs = Double.parseDouble(s);
    if (al != null && !al.isBlank()) algs = al.trim().split("\\s+");
    ver = new org.bouncycastle.jce.provider.BouncyCastleProvider().getVersionStr();
    Arrays.fill(MSG, (byte) 0x5a);
    Arrays.fill(BUF, (byte) 0xa5);
    mlkem("ML-KEM-512", MLKEMParameters.ml_kem_512);
    mlkem("ML-KEM-768", MLKEMParameters.ml_kem_768);
    mlkem("ML-KEM-1024", MLKEMParameters.ml_kem_1024);
    hqc("HQC-128", HQCParameters.hqc128);
    hqc("HQC-192", HQCParameters.hqc192);
    hqc("HQC-256", HQCParameters.hqc256);
    frodo("FrodoKEM-976-SHAKE", FrodoKEMParameters.frodokem976shake);
    frodo("FrodoKEM-1344-SHAKE", FrodoKEMParameters.frodokem1344shake);
    mldsa("ML-DSA-44", MLDSAParameters.ml_dsa_44);
    mldsa("ML-DSA-65", MLDSAParameters.ml_dsa_65);
    mldsa("ML-DSA-87", MLDSAParameters.ml_dsa_87);
    slh("SLH-DSA-SHAKE-128f", SLHDSAParameters.shake_128f);
    slh("SLH-DSA-SHAKE-128s", SLHDSAParameters.shake_128s);
    slh("SLH-DSA-SHAKE-256s", SLHDSAParameters.shake_256s);
    slh("SLH-DSA-SHA2-128f", SLHDSAParameters.sha2_128f);
    slh("SLH-DSA-SHA2-128s", SLHDSAParameters.sha2_128s);
    eddsa();
    xdh();
    hash("SHA-256", new SHA256Digest(), 0);
    hash("SHA-512", new SHA512Digest(), 0);
    hash("SHA3-256", new SHA3Digest(256), 0);
    hash("SHAKE128", new SHAKEDigest(128), 32);
    hash("SHAKE256", new SHAKEDigest(256), 64);
  }
}
