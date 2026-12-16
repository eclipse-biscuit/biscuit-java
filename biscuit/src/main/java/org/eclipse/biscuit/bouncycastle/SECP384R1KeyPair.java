/*
 * Copyright (c) 2019 Geoffroy Couprie <contact@geoffroycouprie.com> and Contributors to the Eclipse Foundation.
 *  SPDX-License-Identifier: Apache-2.0
 */

package org.eclipse.biscuit.bouncycastle;

import java.io.IOException;
import java.security.SecureRandom;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.crypto.signers.StandardDSAEncoding;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPublicKey;
import org.bouncycastle.jce.ECNamedCurveTable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jce.spec.ECNamedCurveParameterSpec;
import org.bouncycastle.jce.spec.ECPrivateKeySpec;
import org.bouncycastle.jce.spec.ECPublicKeySpec;
import org.bouncycastle.util.BigIntegers;
import org.eclipse.biscuit.crypto.KeyPair;
import org.eclipse.biscuit.crypto.PublicKey;
import org.eclipse.biscuit.error.Error;
import org.eclipse.biscuit.token.builder.Utils;

@SuppressWarnings("checkstyle:AbbreviationAsWordInName")
final class SECP384R1KeyPair extends KeyPair {

  static final int MINIMUM_SIGNATURE_LENGTH = 8;
  // DER: SEQUENCE header (2) + two INTEGERs of up to 48 bytes + sign padding byte + header (2 each)
  static final int MAXIMUM_SIGNATURE_LENGTH = 104;
  private static final int BUFFER_SIZE = 48;

  private final BCECPrivateKey privateKey;
  private final BCECPublicKey publicKey;

  static final String ALGORITHM = "ECDSA";
  static final String CURVE = "secp384r1";
  static final ECNamedCurveParameterSpec SECP384R1 = ECNamedCurveTable.getParameterSpec(CURVE);

  SECP384R1KeyPair(byte[] bytes) throws Error.FormatError.InvalidKeySize {
    if (bytes.length != BUFFER_SIZE) {
      throw new Error.FormatError.InvalidKeySize(bytes.length);
    }
    var privateKeySpec = new ECPrivateKeySpec(BigIntegers.fromUnsignedByteArray(bytes), SECP384R1);
    var privateKey =
        new BCECPrivateKey(ALGORITHM, privateKeySpec, BouncyCastleProvider.CONFIGURATION);

    var publicKeySpec =
        new ECPublicKeySpec(SECP384R1.getG().multiply(privateKeySpec.getD()), SECP384R1);
    var publicKey = new BCECPublicKey(ALGORITHM, publicKeySpec, BouncyCastleProvider.CONFIGURATION);

    this.privateKey = privateKey;
    this.publicKey = publicKey;
  }

  SECP384R1KeyPair(SecureRandom rng) {
    byte[] bytes = new byte[BUFFER_SIZE];
    rng.nextBytes(bytes);

    var privateKeySpec = new ECPrivateKeySpec(BigIntegers.fromUnsignedByteArray(bytes), SECP384R1);
    var privateKey =
        new BCECPrivateKey(ALGORITHM, privateKeySpec, BouncyCastleProvider.CONFIGURATION);

    var publicKeySpec =
        new ECPublicKeySpec(SECP384R1.getG().multiply(privateKeySpec.getD()), SECP384R1);
    var publicKey = new BCECPublicKey(ALGORITHM, publicKeySpec, BouncyCastleProvider.CONFIGURATION);

    this.privateKey = privateKey;
    this.publicKey = publicKey;
  }

  /// By default sign message digests with a deterministic k
  /// computed using the algorithm described in [RFC6979 § 3.2].
  ///
  /// [RFC6979 § 3.2]: https://tools.ietf.org/html/rfc6979#section-3
  ///
  /// Although deterministic ECDSA signing is typically slower than
  /// signing with an RNG, it prevents accidental nonce-reuse due to
  /// a weak RNG.
  @Override
  public byte[] sign(byte[] data) {
    var digest = new SHA384Digest();
    digest.update(data, 0, data.length);
    var hash = new byte[digest.getDigestSize()];
    digest.doFinal(hash, 0);

    var signer = new ECDSASigner(new HMacDSAKCalculator(new SHA384Digest()));
    signer.init(true, privateKey.engineGetKeyParameters());
    var sig = signer.generateSignature(hash);

    try {
      return StandardDSAEncoding.INSTANCE.encode(signer.getOrder(), sig[0], sig[1]);
    } catch (IOException e) {
      throw new IllegalStateException(e.toString());
    }
  }

  @Override
  public byte[] toBytes() {
    return BigIntegers.asUnsignedByteArray(BUFFER_SIZE, privateKey.getD());
  }

  @Override
  public String toHex() {
    return Utils.byteArrayToHexString(toBytes());
  }

  @Override
  public PublicKey getPublicKey() {
    return new SECP384R1PublicKey(this.publicKey);
  }
}
