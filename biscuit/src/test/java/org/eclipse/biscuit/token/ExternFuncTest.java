/*
 * Copyright (c) 2019 Geoffroy Couprie <contact@geoffroycouprie.com> and Contributors to the Eclipse Foundation.
 *  SPDX-License-Identifier: Apache-2.0
 */

package org.eclipse.biscuit.token;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import biscuit.format.schema.Schema;
import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import org.eclipse.biscuit.crypto.KeyPair;
import org.eclipse.biscuit.datalog.RunLimits;
import org.eclipse.biscuit.error.Error;
import org.eclipse.biscuit.token.builder.AuthorizerBuilder;
import org.eclipse.biscuit.token.builder.Term;
import org.eclipse.biscuit.token.builder.parser.ExpressionParser;
import org.junit.jupiter.api.Test;

public class ExternFuncTest {
  private static Term upper(Term left, Optional<Term> right) throws Error.Execution {
    if (!(left instanceof Term.Str) || right.isPresent()) {
      throw new Error.Execution("upper expects a single string");
    }
    return new Term.Str(((Term.Str) left).getValue().toUpperCase());
  }

  private static Term concat(Term left, Optional<Term> right) throws Error.Execution {
    if (!(left instanceof Term.Str) || right.isEmpty() || !(right.get() instanceof Term.Str)) {
      throw new Error.Execution("concat expects two strings");
    }
    return new Term.Str(((Term.Str) left).getValue() + ((Term.Str) right.get()).getValue());
  }

  private static Biscuit token(KeyPair root, String check) throws Exception {
    return Biscuit.builder(root).addAuthorityCheck(check).build();
  }

  private static AuthorizerBuilder authorizer() {
    return new AuthorizerBuilder()
        .setLimits(new RunLimits(500, 100, Duration.ofMillis(500)))
        .registerExternFunc("upper", ExternFuncTest::upper)
        .registerExternFunc("concat", ExternFuncTest::concat)
        .allow();
  }

  @Test
  public void parsesAndPrintsForeignFunctionCalls() throws Exception {
    for (String source :
        new String[] {
          "$a.extern::upper()",
          "$a.extern::concat($b)",
          "$a.extern::concat(\"x\".extern::upper()) == \"X\"",
          "true.extern::f_1().extern::g()",
        }) {
      var parsed = ExpressionParser.parse(source);
      assertEquals(true, parsed.isOk(), source);
      assertEquals("", parsed.getOk()._1, source);
      assertEquals(source, parsed.getOk()._2.toString());
    }
  }

  @Test
  public void rejectsMalformedForeignFunctionCalls() {
    for (String source : new String[] {"$a.extern::()", "$a.extern::f", "$a.extern::f(1"}) {
      var parsed = ExpressionParser.parse(source);
      assertEquals(true, parsed.isErr() || !parsed.getOk()._1.isEmpty(), source);
    }
  }

  @Test
  public void callsUnaryAndBinaryFunctions() throws Exception {
    KeyPair root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    Biscuit token =
        token(
            root,
            "check if \"abc\".extern::upper() == \"ABC\","
                + " \"a\".extern::concat(\"b\".extern::upper()) == \"aB\"");

    assertEquals(0, authorizer().build(token).authorize());
  }

  @Test
  public void survivesSerialization() throws Exception {
    KeyPair root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    Biscuit token = token(root, "check if \"abc\".extern::upper() == \"ABC\"");

    Biscuit parsed = Biscuit.fromBytes(token.serialize(), root.getPublicKey());

    assertEquals(token.print(), parsed.print());
    assertEquals(6, parsed.authority.getVersion());
    assertEquals(0, authorizer().build(parsed).authorize());
  }

  @Test
  public void worksOnRuleVariables() throws Exception {
    KeyPair root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    Biscuit token =
        Biscuit.builder(root)
            .addAuthorityFact("name(\"bob\")")
            .addAuthorityCheck("check if name($n), $n.extern::upper() == \"BOB\"")
            .build();

    assertEquals(0, authorizer().build(token).authorize());
  }

  @Test
  public void failsWhenTheFunctionIsNotRegistered() throws Exception {
    KeyPair root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    Biscuit token = token(root, "check if \"abc\".extern::upper() == \"ABC\"");

    Authorizer authorizer = new AuthorizerBuilder().allow().build(token);

    assertThrows(Error.Execution.class, authorizer::authorize);
  }

  @Test
  public void failsWhenTheFunctionFails() throws Exception {
    KeyPair root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    // upper() does not accept an argument
    Biscuit token = token(root, "check if \"abc\".extern::upper(\"x\") == \"ABC\"");

    assertThrows(Error.Execution.class, () -> authorizer().build(token).authorize());
  }

  @Test
  public void aFailingFunctionCanBeCaughtWithTryOr() throws Exception {
    KeyPair root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    Biscuit token = token(root, "check if 1.extern::upper().try_or(\"fallback\") == \"fallback\"");

    assertEquals(0, authorizer().build(token).authorize());
  }

  @Test
  public void runtimeExceptionsAreReportedAsFailures() throws Exception {
    KeyPair root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    Biscuit token = token(root, "check if \"abc\".extern::boom() == \"x\"");

    Authorizer authorizer =
        new AuthorizerBuilder()
            .registerExternFunc(
                "boom",
                (left, right) -> {
                  throw new IllegalStateException("boom");
                })
            .allow()
            .build(token);

    assertThrows(Error.Execution.class, authorizer::authorize);
  }

  @Test
  public void functionsAreKeptWhenBuildersAreClonedOrMerged() throws Exception {
    KeyPair root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    Biscuit token = token(root, "check if \"abc\".extern::upper() == \"ABC\"");

    AuthorizerBuilder original = authorizer();

    assertEquals(0, original.clone().build(token).authorize());
    assertEquals(0, new AuthorizerBuilder().merge(original).build(token).authorize());
    assertEquals(0, original.build(token).clone().authorize());
  }

  @Test
  public void deserializationLimitsRestrictForeignFunctions() throws Exception {
    KeyPair root = KeyPair.generate(Schema.PublicKey.Algorithm.Ed25519);
    Biscuit token = token(root, "check if \"abc\".extern::upper() == \"ABC\"");
    byte[] bytes = token.serialize();

    Biscuit.fromBytes(bytes, root.getPublicKey(), limitedTo(Set.of("upper")));

    assertThrows(
        Error.FormatError.DeserializationLimitError.class,
        () -> Biscuit.fromBytes(bytes, root.getPublicKey(), limitedTo(Set.of("other"))));
  }

  private static DeserializationLimit limitedTo(Set<String> unaryFunctions) {
    return DeserializationLimit.allowEverything()
        .setAuthority(
            DeserializationLimit.PerBlock.allowEverything()
                .setAllowedUnaryExternalFunctions(unaryFunctions));
  }
}
