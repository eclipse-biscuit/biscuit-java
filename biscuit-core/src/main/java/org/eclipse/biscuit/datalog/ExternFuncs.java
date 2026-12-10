/*
 * Copyright (c) 2019 Geoffroy Couprie <contact@geoffroycouprie.com> and Contributors to the Eclipse Foundation.
 *  SPDX-License-Identifier: Apache-2.0
 */

package org.eclipse.biscuit.datalog;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import org.eclipse.biscuit.error.Error;

/** The foreign functions available while evaluating expressions, indexed by name. */
public final class ExternFuncs {
  private static final ExternFuncs EMPTY = new ExternFuncs(Collections.emptyMap());

  private final Map<String, ExternFunc> funcs;

  private ExternFuncs(Map<String, ExternFunc> funcs) {
    this.funcs = funcs;
  }

  public static ExternFuncs empty() {
    return EMPTY;
  }

  public static ExternFuncs of(Map<String, ExternFunc> funcs) {
    if (funcs.isEmpty()) {
      return EMPTY;
    }
    return new ExternFuncs(Collections.unmodifiableMap(new HashMap<>(funcs)));
  }

  /**
   * Calls a foreign function.
   *
   * @param name the name of the function
   * @param left the value the function is called on
   * @param right the argument of the function, if any
   * @param symbols the symbols, used to read and create strings
   * @return the result of the call
   * @throws Error.Execution if the function is not registered or fails
   */
  public Term call(String name, Term left, Optional<Term> right, TemporarySymbolTable symbols)
      throws Error.Execution {
    ExternFunc func = this.funcs.get(name);
    if (func == null) {
      throw new Error.Execution("unknown foreign function: " + name);
    }

    org.eclipse.biscuit.token.builder.Term result;
    try {
      result = func.apply(toBuilder(left, symbols), right.map(t -> toBuilder(t, symbols)));
    } catch (Error.Execution e) {
      throw e;
    } catch (RuntimeException e) {
      throw new Error.Execution("foreign function " + name + " failed: " + e);
    }
    if (result == null) {
      throw new Error.Execution("foreign function " + name + " returned no value");
    }
    return fromBuilder(result, symbols);
  }

  private static org.eclipse.biscuit.token.builder.Term toBuilder(
      Term term, TemporarySymbolTable symbols) {
    if (term instanceof Term.Integer) {
      return new org.eclipse.biscuit.token.builder.Term.Integer(((Term.Integer) term).value());
    } else if (term instanceof Term.Str) {
      return new org.eclipse.biscuit.token.builder.Term.Str(string(((Term.Str) term), symbols));
    } else if (term instanceof Term.Date) {
      return new org.eclipse.biscuit.token.builder.Term.Date(((Term.Date) term).value());
    } else if (term instanceof Term.Bytes) {
      return new org.eclipse.biscuit.token.builder.Term.Bytes(((Term.Bytes) term).value());
    } else if (term instanceof Term.Bool) {
      return new org.eclipse.biscuit.token.builder.Term.Bool(((Term.Bool) term).value());
    } else if (term instanceof Term.Null) {
      return new org.eclipse.biscuit.token.builder.Term.Null();
    } else if (term instanceof Term.Array) {
      List<org.eclipse.biscuit.token.builder.Term> list = new ArrayList<>();
      for (Term t : ((Term.Array) term).value()) {
        list.add(toBuilder(t, symbols));
      }
      return new org.eclipse.biscuit.token.builder.Term.Array(list);
    } else if (term instanceof Term.Set) {
      SortedSet<org.eclipse.biscuit.token.builder.Term> set =
          new TreeSet<>(org.eclipse.biscuit.token.builder.Term.comparator);
      for (Term t : ((Term.Set) term).value()) {
        set.add(toBuilder(t, symbols));
      }
      return new org.eclipse.biscuit.token.builder.Term.Set(set);
    } else if (term instanceof Term.Map) {
      SortedMap<org.eclipse.biscuit.token.builder.MapKey, org.eclipse.biscuit.token.builder.Term>
          map = new TreeMap<>(org.eclipse.biscuit.token.builder.MapKey.comparator);
      for (Map.Entry<MapKey, Term> e : ((Term.Map) term).value().entrySet()) {
        map.put(
            (org.eclipse.biscuit.token.builder.MapKey) toBuilder(e.getKey(), symbols),
            toBuilder(e.getValue(), symbols));
      }
      return new org.eclipse.biscuit.token.builder.Term.Map(map);
    }
    throw new IllegalArgumentException("unsupported term type: " + term);
  }

  private static String string(Term.Str term, TemporarySymbolTable symbols) {
    return symbols
        .getSymbol((int) term.value())
        .orElseThrow(
            () -> new IllegalArgumentException("string not found in symbols: " + term.value()));
  }

  private static Term fromBuilder(
      org.eclipse.biscuit.token.builder.Term term, TemporarySymbolTable symbols)
      throws Error.Execution {
    if (term instanceof org.eclipse.biscuit.token.builder.Term.Integer) {
      return new Term.Integer(((org.eclipse.biscuit.token.builder.Term.Integer) term).getValue());
    } else if (term instanceof org.eclipse.biscuit.token.builder.Term.Str) {
      return new Term.Str(
          symbols.insert(((org.eclipse.biscuit.token.builder.Term.Str) term).getValue()));
    } else if (term instanceof org.eclipse.biscuit.token.builder.Term.Date) {
      return new Term.Date(((org.eclipse.biscuit.token.builder.Term.Date) term).getValue());
    } else if (term instanceof org.eclipse.biscuit.token.builder.Term.Bytes) {
      return new Term.Bytes(((org.eclipse.biscuit.token.builder.Term.Bytes) term).getValue());
    } else if (term instanceof org.eclipse.biscuit.token.builder.Term.Bool) {
      return new Term.Bool(((org.eclipse.biscuit.token.builder.Term.Bool) term).getValue());
    } else if (term instanceof org.eclipse.biscuit.token.builder.Term.Null) {
      return new Term.Null();
    } else if (term instanceof org.eclipse.biscuit.token.builder.Term.Array) {
      List<Term> list = new ArrayList<>();
      for (org.eclipse.biscuit.token.builder.Term t :
          ((org.eclipse.biscuit.token.builder.Term.Array) term).getValue()) {
        list.add(fromBuilder(t, symbols));
      }
      return new Term.Array(list);
    } else if (term instanceof org.eclipse.biscuit.token.builder.Term.Set) {
      SortedSet<Term> set = new TreeSet<>(Term.comparator);
      for (org.eclipse.biscuit.token.builder.Term t :
          ((org.eclipse.biscuit.token.builder.Term.Set) term).getValue()) {
        set.add(fromBuilder(t, symbols));
      }
      return new Term.Set(set);
    } else if (term instanceof org.eclipse.biscuit.token.builder.Term.Map) {
      SortedMap<MapKey, Term> map = new TreeMap<>(MapKey.comparator);
      for (Map.Entry<
              org.eclipse.biscuit.token.builder.MapKey, org.eclipse.biscuit.token.builder.Term>
          e : ((org.eclipse.biscuit.token.builder.Term.Map) term).getValue().entrySet()) {
        map.put((MapKey) fromBuilder(e.getKey(), symbols), fromBuilder(e.getValue(), symbols));
      }
      return new Term.Map(map);
    }
    throw new Error.Execution("unsupported term type returned by foreign function: " + term);
  }
}
