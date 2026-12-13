package org.eclipse.biscuit.datalog;

public final class StepCounter {
  long count;

  public StepCounter() {
    this(0);
  }

  public StepCounter(long taken) {
    this.count = taken;
  }

  public long taken() {
    return this.count;
  }

  public StepBudget budget(long maxSteps) {
    return budget(maxSteps, ExternFuncs.empty());
  }

  public StepBudget budget(long maxSteps, ExternFuncs externFuncs) {
    return new StepBudget(this, maxSteps, externFuncs);
  }
}
