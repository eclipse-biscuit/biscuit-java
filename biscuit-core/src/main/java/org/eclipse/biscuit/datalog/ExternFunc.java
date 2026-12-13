/*
 * Copyright (c) 2019 Geoffroy Couprie <contact@geoffroycouprie.com> and Contributors to the Eclipse Foundation.
 *  SPDX-License-Identifier: Apache-2.0
 */

package org.eclipse.biscuit.datalog;

import java.util.Optional;
import org.eclipse.biscuit.error.Error;
import org.eclipse.biscuit.token.builder.Term;

/**
 * A foreign function, provided by the application and called from a datalog expression with {@code
 * left.extern::name()} or {@code left.extern::name(right)}.
 *
 * <p>The function receives plain {@link Term}s (strings are real strings, not symbol indexes) and
 * returns a {@link Term}. If it cannot compute a result, it must throw an {@link Error.Execution}.
 * It must be fast and free of side effects: it can be called many times, in any order, and its
 * execution time is not covered by the step limit.
 */
@FunctionalInterface
public interface ExternFunc {
  /**
   * @param left the value the function is called on
   * @param right the argument, empty if the function was called without argument
   * @return the result of the call
   * @throws Error.Execution if the call fails
   */
  Term apply(Term left, Optional<Term> right) throws Error.Execution;
}
