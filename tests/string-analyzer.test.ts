import { describe, expect, it } from 'vitest';
import {
  analyzeString,
  calculateShannonEntropy,
} from '../src/scanners/string-analyzer.js';

interface ExpectedStringAnalysis {
  readonly value: string;
  readonly length: number;
  readonly byteLength: number;
  readonly uniqueCharacters: number;
  readonly entropy: number;
}

const functionalCases: readonly ExpectedStringAnalysis[] = [
  { value: '', length: 0, byteLength: 0, uniqueCharacters: 0, entropy: 0 },
  { value: 'A', length: 1, byteLength: 1, uniqueCharacters: 1, entropy: 0 },
  { value: 'aaaa', length: 4, byteLength: 4, uniqueCharacters: 1, entropy: 0 },
  { value: 'ab', length: 2, byteLength: 2, uniqueCharacters: 2, entropy: 1 },
  { value: 'abcd', length: 4, byteLength: 4, uniqueCharacters: 4, entropy: 2 },
  {
    value: 'aaab',
    length: 4,
    byteLength: 4,
    uniqueCharacters: 2,
    entropy: 0.8112781244591328,
  },
  { value: 'abcdefgh', length: 8, byteLength: 8, uniqueCharacters: 8, entropy: 3 },
  { value: 'a a ', length: 4, byteLength: 4, uniqueCharacters: 2, entropy: 1 },
  { value: 'Aa', length: 2, byteLength: 2, uniqueCharacters: 2, entropy: 1 },
  { value: 'éñ', length: 2, byteLength: 4, uniqueCharacters: 2, entropy: 1 },
  { value: '😀', length: 1, byteLength: 4, uniqueCharacters: 1, entropy: 0 },
  { value: '😀😃😄😁', length: 4, byteLength: 16, uniqueCharacters: 4, entropy: 2 },
  { value: 'A😀', length: 2, byteLength: 5, uniqueCharacters: 2, entropy: 1 },
  { value: 'e\u0301', length: 2, byteLength: 3, uniqueCharacters: 2, entropy: 1 },
  { value: '\u0000\u0001\u0002\u0003', length: 4, byteLength: 4, uniqueCharacters: 4, entropy: 2 },
  { value: 'YWJjZGVm', length: 8, byteLength: 8, uniqueCharacters: 8, entropy: 3 },
];

function expectAnalysis(value: string, expected: ExpectedStringAnalysis): void {
  const analysis = analyzeString(value);

  expect(analysis.length).toBe(expected.length);
  expect(analysis.byteLength).toBe(expected.byteLength);
  expect(analysis.uniqueCharacters).toBe(expected.uniqueCharacters);
  if (Number.isInteger(expected.entropy)) {
    expect(analysis.entropy).toBe(expected.entropy);
  } else {
    expect(analysis.entropy).toBeCloseTo(expected.entropy, 12);
  }
  if (Number.isInteger(expected.entropy)) {
    expect(calculateShannonEntropy(value)).toBe(expected.entropy);
  } else {
    expect(calculateShannonEntropy(value)).toBeCloseTo(expected.entropy, 12);
  }
}

describe('string analyzer functional coverage', () => {
  it.each(functionalCases)(
    'analyzes $value with explicit code point, UTF-8 and entropy expectations',
    (expected) => {
      expectAnalysis(expected.value, expected);
    },
  );
});

describe('string analyzer security and robustness', () => {
  it('counts embedded null characters as inert Unicode code points', () => {
    expectAnalysis('A\u0000B\u0000', {
      value: 'A\u0000B\u0000',
      length: 4,
      byteLength: 4,
      uniqueCharacters: 3,
      entropy: 1.5,
    });
  });

  it('counts terminal control characters as inert data', () => {
    expectAnalysis('\u001b[31m', {
      value: '\u001b[31m',
      length: 5,
      byteLength: 5,
      uniqueCharacters: 5,
      entropy: 2.321928094887362,
    });
  });

  it('handles an unpaired UTF-16 surrogate as one code point', () => {
    expectAnalysis('\uD800', {
      value: '\uD800',
      length: 1,
      byteLength: 3,
      uniqueCharacters: 1,
      entropy: 0,
    });
  });

  it('analyzes a bounded large repeated string', () => {
    const value = 'z'.repeat(10_000);
    expectAnalysis(value, {
      value,
      length: 10_000,
      byteLength: 10_000,
      uniqueCharacters: 1,
      entropy: 0,
    });
  });

  it('analyzes a bounded large string with multiple character frequencies', () => {
    const value = 'a'.repeat(2_048) + 'b'.repeat(1_024) + 'c'.repeat(1_024);
    expectAnalysis(value, {
      value,
      length: 4_096,
      byteLength: 4_096,
      uniqueCharacters: 3,
      entropy: 1.5,
    });
  });

  it('returns deterministic results across repeated calls', () => {
    const value = 'aab😀😀c';
    const firstAnalysis = analyzeString(value);
    const secondAnalysis = analyzeString(value);
    const firstEntropy = calculateShannonEntropy(value);
    const secondEntropy = calculateShannonEntropy(value);

    expect(secondAnalysis).toEqual(firstAnalysis);
    expect(secondEntropy).toBe(firstEntropy);
  });

  it('returns finite non-negative entropy for representative inputs', () => {
    const values = ['', 'a', 'aaab', 'abcdefgh', 'é😀\u0000'];

    for (const value of values) {
      const entropy = calculateShannonEntropy(value);
      expect(Number.isFinite(entropy)).toBe(true);
      expect(entropy).toBeGreaterThanOrEqual(0);
    }
  });

  it('keeps analyzeString and calculateShannonEntropy consistent', () => {
    const values = ['', 'x', 'xxxy', 'aabbccdd', 'éñ😀'];

    for (const value of values) {
      expect(analyzeString(value).entropy).toBe(calculateShannonEntropy(value));
    }
  });
});
