package org.eclipse.biscuit.bouncycastle;

import biscuit.format.schema.Schema;
import java.util.Optional;
import org.eclipse.biscuit.crypto.PublicKey;
import org.eclipse.biscuit.error.Error;

public final class DefaultPublicKeyFactory implements PublicKey.Factory {
  @Override
  public PublicKey load(Schema.PublicKey.Algorithm algorithm, byte[] bytes)
      throws Error.FormatError.InvalidKey {
    if (algorithm == Schema.PublicKey.Algorithm.Ed25519) {
      return Ed25519PublicKey.loadEd25519(bytes);
    } else if (algorithm == Schema.PublicKey.Algorithm.SECP256R1) {
      return SECP256R1PublicKey.loadSECP256R1(bytes);
    } else if (algorithm == Schema.PublicKey.Algorithm.SECP384R1) {
      return SECP384R1PublicKey.loadSECP384R1(bytes);
    } else {
      throw new IllegalArgumentException("Unsupported algorithm");
    }
  }

  @Override
  public Optional<byte[]> malleatedSignature(byte[] signature) {
    // the curve is not known from the signature alone: try secp256r1, then secp384r1
    return SECP256R1PublicKey.otherSignatureForm(signature)
        .or(() -> SECP384R1PublicKey.otherSignatureForm(signature));
  }
}
