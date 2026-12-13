package org.eclipse.biscuit.datalog;

import java.util.Optional;

public final class ExternalFunc {
  private ExternalFuncAdaptor f;

  public Term call(SymbolTable symbolTable, String name, Term left, Optional<Term> right) {
    var leftTerm = org.eclipse.biscuit.token.builder.Term.convertFrom(left, symbolTable);
    var rightTerm =
        right.map((t) -> org.eclipse.biscuit.token.builder.Term.convertFrom(t, symbolTable));
    return f.apply(leftTerm, rightTerm);
  }
}

interface ExternalFuncAdaptor {
  public Term apply(
      org.eclipse.biscuit.token.builder.Term left,
      Optional<org.eclipse.biscuit.token.builder.Term> right);
}
