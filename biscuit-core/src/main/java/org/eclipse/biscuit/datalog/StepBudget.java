package org.eclipse.biscuit.datalog;

import org.eclipse.biscuit.error.Error;

public final class StepBudget {
  private final StepCounter counter;
  private final long maxSteps;
  private final ExternFuncs externFuncs;

  StepBudget(StepCounter counter, long maxSteps, ExternFuncs externFuncs) {
    this.counter = counter;
    this.maxSteps = maxSteps;
    this.externFuncs = externFuncs;
  }

  /** The foreign functions that expressions evaluated with this budget can call. */
  public ExternFuncs externFuncs() {
    return externFuncs;
  }

  public void step() throws Error.TooManySteps {
    if (++counter.count > maxSteps) {
      throw new Error.TooManySteps();
    }
  }
}
