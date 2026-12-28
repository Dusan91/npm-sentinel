import { describe, expect, it } from 'vitest';
import {
  createObfuscationWorkBudget,
  MAX_CONCATENATION_WORK,
} from '../src/detection/obfuscation-work-budget.js';

describe('obfuscation work budget functional behavior', () => {
  it('exports the one-million-unit default limit', () => {
    expect(MAX_CONCATENATION_WORK).toBe(1_000_000);
  });

  it('uses the default limit in the actual factory behavior', () => {
    const budget = createObfuscationWorkBudget();

    expect(() => budget.consume(MAX_CONCATENATION_WORK)).not.toThrow();
    expect(() => budget.consume(1)).toThrow(
      'Concatenation work budget exceeded: requested 1 units with 0 remaining.',
    );
  });

  it('accepts a custom positive budget', () => {
    const budget = createObfuscationWorkBudget(7);

    expect(() => budget.consume(7)).not.toThrow();
  });

  it('accepts a zero initial budget', () => {
    const budget = createObfuscationWorkBudget(0);

    expect(() => budget.consume(1)).toThrow('Concatenation work budget exceeded');
  });

  it('allows a single-unit consumption', () => {
    const budget = createObfuscationWorkBudget(1);

    expect(() => budget.consume(1)).not.toThrow();
  });

  it('allows multiple successful consumptions', () => {
    const budget = createObfuscationWorkBudget(6);

    expect(() => budget.consume(1)).not.toThrow();
    expect(() => budget.consume(2)).not.toThrow();
    expect(() => budget.consume(3)).not.toThrow();
  });

  it('allows consuming exactly the remaining budget', () => {
    const budget = createObfuscationWorkBudget(9);
    budget.consume(4);

    expect(() => budget.consume(5)).not.toThrow();
    expect(() => budget.consume(1)).toThrow('with 0 remaining');
  });

  it('rejects consumption after exhaustion', () => {
    const budget = createObfuscationWorkBudget(2);
    budget.consume(2);

    expect(() => budget.consume(1)).toThrow('with 0 remaining');
  });

  it('rejects consumption exceeding the remaining budget', () => {
    const budget = createObfuscationWorkBudget(5);
    budget.consume(2);

    expect(() => budget.consume(4)).toThrow(
      'Concatenation work budget exceeded: requested 4 units with 3 remaining.',
    );
  });
});

describe('obfuscation work budget input validation', () => {
  it('rejects a negative initial budget', () => {
    expect(() => createObfuscationWorkBudget(-1)).toThrow(
      'Concatenation work budget limit must be a non-negative safe integer.',
    );
  });

  it('rejects a fractional initial budget', () => {
    expect(() => createObfuscationWorkBudget(1.5)).toThrow(
      'Concatenation work budget limit must be a non-negative safe integer.',
    );
  });

  it('rejects a NaN initial budget', () => {
    expect(() => createObfuscationWorkBudget(Number.NaN)).toThrow(
      'Concatenation work budget limit must be a non-negative safe integer.',
    );
  });

  it.each([Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY])(
    'rejects an infinite initial budget (%s)',
    (limit) => {
      expect(() => createObfuscationWorkBudget(limit)).toThrow(
        'Concatenation work budget limit must be a non-negative safe integer.',
      );
    },
  );

  it('rejects an unsafe integer initial budget', () => {
    expect(() => createObfuscationWorkBudget(Number.MAX_SAFE_INTEGER + 1)).toThrow(
      'Concatenation work budget limit must be a non-negative safe integer.',
    );
  });

  it('rejects zero consumption', () => {
    expect(() => createObfuscationWorkBudget(5).consume(0)).toThrow(
      'Concatenation work units must be a positive safe integer.',
    );
  });

  it('rejects negative consumption', () => {
    expect(() => createObfuscationWorkBudget(5).consume(-1)).toThrow(
      'Concatenation work units must be a positive safe integer.',
    );
  });

  it('rejects fractional consumption', () => {
    expect(() => createObfuscationWorkBudget(5).consume(1.5)).toThrow(
      'Concatenation work units must be a positive safe integer.',
    );
  });

  it('rejects NaN consumption', () => {
    expect(() => createObfuscationWorkBudget(5).consume(Number.NaN)).toThrow(
      'Concatenation work units must be a positive safe integer.',
    );
  });

  it.each([Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY])(
    'rejects infinite consumption (%s)',
    (units) => {
      expect(() => createObfuscationWorkBudget(5).consume(units)).toThrow(
        'Concatenation work units must be a positive safe integer.',
      );
    },
  );

  it('rejects unsafe integer consumption', () => {
    expect(() => createObfuscationWorkBudget(Number.MAX_SAFE_INTEGER).consume(
      Number.MAX_SAFE_INTEGER + 1,
    )).toThrow('Concatenation work units must be a positive safe integer.');
  });
});

describe('obfuscation work budget state integrity', () => {
  it('does not change remaining state after an over-budget attempt', () => {
    const budget = createObfuscationWorkBudget(5);
    budget.consume(2);

    expect(() => budget.consume(4)).toThrow('with 3 remaining');
    expect(() => budget.consume(3)).not.toThrow();
    expect(() => budget.consume(1)).toThrow('with 0 remaining');
  });

  it('does not change remaining state after invalid consumption', () => {
    const budget = createObfuscationWorkBudget(4);
    budget.consume(1);

    expect(() => budget.consume(0)).toThrow('positive safe integer');
    expect(() => budget.consume(3)).not.toThrow();
    expect(() => budget.consume(1)).toThrow('with 0 remaining');
  });

  it('keeps state intact after multiple failed operations', () => {
    const budget = createObfuscationWorkBudget(5);
    budget.consume(1);

    expect(() => budget.consume(5)).toThrow('with 4 remaining');
    expect(() => budget.consume(Number.NaN)).toThrow('positive safe integer');
    expect(() => budget.consume(-1)).toThrow('positive safe integer');
    expect(() => budget.consume(4)).not.toThrow();
    expect(() => budget.consume(1)).toThrow('with 0 remaining');
  });

  it('keeps independent budget instances isolated', () => {
    const first = createObfuscationWorkBudget(3);
    const second = createObfuscationWorkBudget(3);
    first.consume(3);

    expect(() => first.consume(1)).toThrow('with 0 remaining');
    expect(() => second.consume(3)).not.toThrow();
  });

  it('gives newly created instances fresh state', () => {
    const exhausted = createObfuscationWorkBudget(2);
    exhausted.consume(2);
    const fresh = createObfuscationWorkBudget(2);

    expect(() => fresh.consume(2)).not.toThrow();
  });

  it('accepts Number.MAX_SAFE_INTEGER as an initial budget', () => {
    const budget = createObfuscationWorkBudget(Number.MAX_SAFE_INTEGER);

    expect(() => budget.consume(Number.MAX_SAFE_INTEGER)).not.toThrow();
  });

  it('allows Number.MAX_SAFE_INTEGER consumption when available', () => {
    const budget = createObfuscationWorkBudget(Number.MAX_SAFE_INTEGER);

    expect(() => budget.consume(Number.MAX_SAFE_INTEGER)).not.toThrow();
    expect(() => budget.consume(1)).toThrow('with 0 remaining');
  });

  it('includes requested and remaining units in exhaustion diagnostics', () => {
    const budget = createObfuscationWorkBudget(8);
    budget.consume(3);

    expect(() => budget.consume(6)).toThrow(
      'Concatenation work budget exceeded: requested 6 units with 5 remaining.',
    );
  });

  it('produces deterministic behavior for identical operation sequences', () => {
    function runSequence(): readonly string[] {
      const budget = createObfuscationWorkBudget(6);
      const outcomes: string[] = [];

      for (const units of [2, 5, 1, 4]) {
        try {
          budget.consume(units);
          outcomes.push(`accepted:${units}`);
        } catch (error) {
          outcomes.push(error instanceof Error ? error.message : String(error));
        }
      }

      return outcomes;
    }

    expect(runSequence()).toEqual(runSequence());
  });
});
