/*
 * Copyright (c) 2019 Geoffroy Couprie <contact@geoffroycouprie.com> and Contributors to the Eclipse Foundation.
 *  SPDX-License-Identifier: Apache-2.0
 */

package org.eclipse.biscuit.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import biscuit.format.schema.Schema;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.util.Arrays;
import java.util.List;
import org.eclipse.biscuit.error.Error;
import org.eclipse.biscuit.error.Result;
import org.eclipse.biscuit.token.Biscuit;
import org.eclipse.biscuit.token.RevocationIdentifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * @serial exclude
 */
public class SignatureTest {
  private SecureRandom rng;

  @BeforeEach
  public void setUp() throws NoSuchAlgorithmException {
    byte[] seed = {0, 0, 0, 0};
    rng = SecureRandom.getInstance("SHA1PRNG");
    rng.setSeed(seed);
  }

  @Test
  public void testSerialize() throws Error.FormatError, NoSuchAlgorithmException {
    prTestSerialize(Schema.PublicKey.Algorithm.Ed25519, 32, 32);
    prTestSerialize(
        // compressed - 0x02 or 0x03 prefix byte, 32 bytes for X coordinate
        Schema.PublicKey.Algorithm.SECP256R1, 32, 33);
    prTestSerialize(
        // compressed - 0x02 or 0x03 prefix byte, 48 bytes for X coordinate
        Schema.PublicKey.Algorithm.SECP384R1, 48, 49);
  }

  @Test
  public void testHex() throws Error.FormatError {
    prGenSigKeys(Schema.PublicKey.Algorithm.SECP256R1);
    prGenSigKeys(Schema.PublicKey.Algorithm.SECP384R1);
    prGenSigKeys(Schema.PublicKey.Algorithm.Ed25519);
  }

  @Test
  public void testThreeMessages()
      throws NoSuchAlgorithmException, SignatureException, InvalidKeyException, Error.FormatError {
    prTestThreeMessages(Schema.PublicKey.Algorithm.Ed25519);
    prTestThreeMessages(Schema.PublicKey.Algorithm.SECP256R1);
    prTestThreeMessages(Schema.PublicKey.Algorithm.SECP384R1);
  }

  @Test
  public void testSerializeBiscuit() throws Error {
    var root = KeyPair.generate(Schema.PublicKey.Algorithm.SECP256R1);
    var biscuit =
        Biscuit.builder(root)
            .addAuthorityFact("user(\"1234\")")
            .addAuthorityCheck("check if operation(\"read\")")
            .build();
    var serialized = biscuit.serialize();
    var unverified = Biscuit.fromBytes(serialized);
    assertDoesNotThrow(() -> unverified.verify(root.getPublicKey()));
  }

  @Test
  void testSerializeBiscuitSecp384r1() throws Error {
    var root = KeyPair.generate(Schema.PublicKey.Algorithm.SECP384R1);
    var biscuit =
        Biscuit.builder(root)
            .addAuthorityFact("user(\"1234\")")
            .addAuthorityCheck("check if operation(\"read\")")
            .build();
    var attenuated =
        biscuit.attenuate(
            new org.eclipse.biscuit.token.builder.Block().addFact("operation(\"read\")"),
            Schema.PublicKey.Algorithm.SECP384R1);
    var unverified = Biscuit.fromBytes(attenuated.serialize());
    assertDoesNotThrow(() -> unverified.verify(root.getPublicKey()));
  }

  @Test
  void testSecp384r1PublicKeyParsing() throws Error.FormatError {
    var publicKey = KeyPair.generate(Schema.PublicKey.Algorithm.SECP384R1).getPublicKey();
    assertTrue(publicKey.toString().startsWith("secp384r1/"));
    var parsed =
        org.eclipse.biscuit.token.builder.parser.Parser.publicKey(publicKey.toString()).getOk();
    assertEquals(publicKey, parsed._2);
  }

  @Test
  void testInvalidSepc384r1Key() {
    assertThrows(
        Error.FormatError.InvalidKeySize.class,
        () -> KeyPair.generate(Schema.PublicKey.Algorithm.SECP384R1, "badkey".getBytes()));
    // a secp256r1 private key is too short for secp384r1
    assertThrows(
        Error.FormatError.InvalidKeySize.class,
        () -> KeyPair.generate(Schema.PublicKey.Algorithm.SECP384R1, new byte[32]));
  }

  @Test
  void testInvalidSepc384r1PublicKey() throws Error.FormatError {
    assertThrows(
        Error.FormatError.InvalidKey.class,
        () -> PublicKey.load(Schema.PublicKey.Algorithm.SECP384R1, "badkey".getBytes()));
    // a secp256r1 public key is not a valid secp384r1 public key
    var p256 = KeyPair.generate(Schema.PublicKey.Algorithm.SECP256R1).getPublicKey();
    assertThrows(
        Error.FormatError.InvalidKey.class,
        () -> PublicKey.load(Schema.PublicKey.Algorithm.SECP384R1, p256.toBytes()));
  }

  @Test
  void malleatedSignatureIsAlsoValidSecp384r1() throws Exception {
    var keypair = KeyPair.generate(Schema.PublicKey.Algorithm.SECP384R1);
    var publicKey = keypair.getPublicKey();
    byte[] message = "hello world".getBytes();

    for (int i = 0; i < 20; i++) {
      byte[] signature = keypair.sign(message);
      byte[] other = PublicKey.malleatedSignature(signature).orElseThrow();

      assertFalse(Arrays.equals(signature, other));
      assertTrue(publicKey.verify(message, signature).isEmpty());
      assertTrue(publicKey.verify(message, other).isEmpty());
      assertArrayEquals(signature, PublicKey.malleatedSignature(other).orElseThrow());

      message = Arrays.copyOf(message, message.length + 1);
      message[message.length - 1] = (byte) i;
    }
  }

  @Test
  void revocationIdentifiersListAlternateSignaturesLastSecp384r1() throws Error {
    var root = KeyPair.generate(Schema.PublicKey.Algorithm.SECP384R1);
    var biscuit = Biscuit.builder(root).addAuthorityFact("user(\"1234\")").build();
    var attenuated =
        biscuit.attenuate(
            new org.eclipse.biscuit.token.builder.Block().addFact("operation(\"read\")"),
            Schema.PublicKey.Algorithm.SECP384R1);

    List<RevocationIdentifier> ids = attenuated.revocationIdentifiers();
    assertEquals(4, ids.size());
    for (int i = 0; i < 2; i++) {
      assertArrayEquals(
          ids.get(i).getBytes(), PublicKey.malleatedSignature(ids.get(i + 2).getBytes()).get());
    }
  }

  @Test
  void testInvalidSepc256r1Key() {
    assertThrows(
        Error.FormatError.InvalidKeySize.class,
        () -> KeyPair.generate(Schema.PublicKey.Algorithm.SECP256R1, "badkey".getBytes()));
  }

  @Test
  void testInvalidEd25519Key() {
    assertThrows(
        Error.FormatError.InvalidKeySize.class,
        () -> KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519, "badkey".getBytes()));
  }

  @Test
  void testInvalidSepc256r1PublicKey() {
    assertThrows(
        Error.FormatError.InvalidKey.class,
        () -> PublicKey.load(Schema.PublicKey.Algorithm.SECP256R1, "badkey".getBytes()));
  }

  @Test
  void testInvalidEd25519PublicKey() {
    assertThrows(
        Error.FormatError.InvalidKey.class,
        () -> PublicKey.load(Schema.PublicKey.Algorithm.Ed25519, "badkey".getBytes()));
  }

  @Test
  void malleatedSignatureIsAlsoValid() throws Exception {
    var keypair = KeyPair.generate(Schema.PublicKey.Algorithm.SECP256R1);
    var publicKey = keypair.getPublicKey();
    byte[] message = "hello world".getBytes();

    for (int i = 0; i < 20; i++) {
      byte[] signature = keypair.sign(message);
      byte[] other = PublicKey.malleatedSignature(signature).orElseThrow();

      assertFalse(Arrays.equals(signature, other));
      assertTrue(publicKey.verify(message, signature).isEmpty());
      assertTrue(publicKey.verify(message, other).isEmpty());

      // applying it twice gives back the original signature
      assertArrayEquals(signature, PublicKey.malleatedSignature(other).orElseThrow());

      message = Arrays.copyOf(message, message.length + 1);
      message[message.length - 1] = (byte) i;
    }
  }

  @Test
  void malleatedSignatureRejectsOtherInputs() throws Exception {
    var ed25519 = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    assertTrue(PublicKey.malleatedSignature(ed25519.sign("hello".getBytes())).isEmpty());
    assertTrue(PublicKey.malleatedSignature(new byte[64]).isEmpty());
    assertTrue(PublicKey.malleatedSignature(new byte[0]).isEmpty());
    assertTrue(PublicKey.malleatedSignature(null).isEmpty());

    var p256 = KeyPair.generate(Schema.PublicKey.Algorithm.SECP256R1);
    byte[] signature = p256.sign("hello".getBytes());
    // truncated and padded signatures are not valid DER
    assertTrue(
        PublicKey.malleatedSignature(Arrays.copyOf(signature, signature.length - 1)).isEmpty());
    assertTrue(
        PublicKey.malleatedSignature(Arrays.copyOf(signature, signature.length + 1)).isEmpty());
  }

  @Test
  void revocationIdentifiersListAlternateSignaturesLast() throws Error {
    var root = KeyPair.generate(Schema.PublicKey.Algorithm.SECP256R1);
    var biscuit = Biscuit.builder(root).addAuthorityFact("user(\"1234\")").build();
    var attenuated =
        biscuit.attenuate(
            new org.eclipse.biscuit.token.builder.Block().addFact("operation(\"read\")"),
            Schema.PublicKey.Algorithm.SECP256R1);

    List<RevocationIdentifier> ids = attenuated.revocationIdentifiers();
    assertEquals(4, ids.size());
    for (int i = 0; i < 2; i++) {
      byte[] regular = ids.get(i).getBytes();
      byte[] alternate = ids.get(i + 2).getBytes();
      assertNotEquals(ids.get(i).toHex(), ids.get(i + 2).toHex());
      assertArrayEquals(regular, PublicKey.malleatedSignature(alternate).orElseThrow());
    }
  }

  @Test
  void ed25519TokensHaveOneRevocationIdentifierPerBlock() throws Error {
    var root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    var biscuit = Biscuit.builder(root).addAuthorityFact("user(\"1234\")").build();
    var attenuated =
        biscuit.attenuate(
            new org.eclipse.biscuit.token.builder.Block().addFact("operation(\"read\")"),
            Schema.PublicKey.Algorithm.Ed25519);

    assertEquals(2, attenuated.revocationIdentifiers().size());
  }

  private void prTestSerialize(
      Schema.PublicKey.Algorithm algorithm,
      int expectedPrivateKeyLength,
      int expectedPublicKeyLength)
      throws Error.FormatError, NoSuchAlgorithmException {
    KeyPair keypair = KeyPair.generate(algorithm, rng);
    PublicKey pubkey = keypair.getPublicKey();

    byte[] serializedSecretKey = keypair.toBytes();
    byte[] serializedPublicKey = pubkey.toBytes();

    final KeyPair deserializedSecretKey = KeyPair.generate(algorithm, serializedSecretKey);
    final PublicKey deserializedPublicKey = PublicKey.load(algorithm, serializedPublicKey);

    assertEquals(expectedPrivateKeyLength, serializedSecretKey.length);
    assertEquals(expectedPublicKeyLength, serializedPublicKey.length);

    System.out.println(keypair.toHex());
    System.out.println(deserializedSecretKey.toHex());
    assertArrayEquals(keypair.toBytes(), deserializedSecretKey.toBytes());

    System.out.println(pubkey.toHex());
    System.out.println(deserializedPublicKey.toHex());
    assertEquals(pubkey.toHex(), deserializedPublicKey.toHex());
  }

  private void prTestThreeMessages(Schema.PublicKey.Algorithm algorithm)
      throws NoSuchAlgorithmException, SignatureException, InvalidKeyException, Error.FormatError {
    String message1 = "hello";
    KeyPair root = KeyPair.generate(algorithm, rng);
    KeyPair keypair2 = KeyPair.generate(algorithm, rng);
    System.out.println("root key: " + root.toHex());
    System.out.println("keypair2: " + keypair2.toHex());
    System.out.println("root key public: " + root.getPublicKey().toHex());
    System.out.println("keypair2 public: " + keypair2.getPublicKey().toHex());

    Token token1 = new Token(root, message1.getBytes(), keypair2);
    assertEquals(Result.ok(null), token1.verify(root.getPublicKey()));

    String message2 = "world";
    KeyPair keypair3 = KeyPair.generate(algorithm, rng);
    Token token2 = token1.append(keypair3, message2.getBytes());
    assertEquals(Result.ok(null), token2.verify(root.getPublicKey()));

    String message3 = "!!";
    KeyPair keypair4 = KeyPair.generate(algorithm, rng);
    Token token3 = token2.append(keypair4, message3.getBytes());
    assertEquals(Result.ok(null), token3.verify(root.getPublicKey()));
  }

  private static void prGenSigKeys(Schema.PublicKey.Algorithm algorithm) throws Error.FormatError {
    var keypair = KeyPair.generate(algorithm);
    var pubKey = keypair.getPublicKey();
    var privHexString = keypair.toHex();
    var pubKeyString = pubKey.toHex();
    System.out.println(algorithm + " Keypair hex " + privHexString);
    System.out.println(algorithm + " pubKey hex " + pubKeyString);
    var pubKey2 = PublicKey.load(algorithm, pubKeyString);
    var keyPair2 = KeyPair.generate(algorithm, privHexString);
    System.out.println(algorithm + " Keypair2 hex " + keyPair2.toHex());
    System.out.println(algorithm + " pubKey hex " + pubKey2.toHex());
    assertEquals(keypair.toHex(), keyPair2.toHex(), "keypair hex");
    assertEquals(pubKey.toHex(), pubKey2.toHex(), "public keys hex equals");
    assertEquals(pubKey, pubKey2, "public keys equals");
  }
}
