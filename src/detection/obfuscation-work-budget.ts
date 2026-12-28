export const MAX_CONCATENATION_WORK = 1_000_000;

export interface ObfuscationWorkBudget {
  consume(units: number): void;
}

export function createObfuscationWorkBudget(
  limit: number = MAX_CONCATENATION_WORK,
): ObfuscationWorkBudget {
  if (!Number.isSafeInteger(limit) || limit < 0) {
    throw new Error('Concatenation work budget limit must be a non-negative safe integer.');
  }

  let remainingUnits = limit;

  return {
    consume(units: number): void {
      if (!Number.isSafeInteger(units) || units <= 0) {
        throw new Error('Concatenation work units must be a positive safe integer.');
      }

      if (units > remainingUnits) {
        throw new Error(`Concatenation work budget exceeded: requested ${units} units with ${remainingUnits} remaining.`);
      }

      remainingUnits -= units;
    },
  };
}
