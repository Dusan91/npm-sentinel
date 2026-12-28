import { describe, expect, it } from 'vitest';
import {
  analyzeBase64,
  LARGE_BASE64_LENGTH,
  MAX_BASE64_LENGTH,
  MIN_BASE64_LENGTH,
} from '../src/scanners/base64-analyzer.js';

interface Base64TestCase {
  readonly name: string;
  readonly value: string;
  readonly expected: {
    readonly isBase64: boolean;
    readonly encodedLength: number;
    readonly decodedByteLength: number;
    readonly isLarge: boolean;
  };
}

const functionalCases: readonly Base64TestCase[] = [
  {
    name: 'empty input',
    value: '',
    expected: { isBase64: false, encodedLength: 0, decodedByteLength: 0, isLarge: false },
  },
  {
    name: 'valid canonical Base64 below the minimum length',
    value: 'YWJj',
    expected: { isBase64: false, encodedLength: 4, decodedByteLength: 0, isLarge: false },
  },
  {
    name: 'canonical Base64 at the exact minimum length',
    value: 'A'.repeat(16),
    expected: { isBase64: true, encodedLength: 16, decodedByteLength: 12, isLarge: false },
  },
  {
    name: 'canonical Base64 without padding',
    value: 'YWJjZGVmZ2hpamts',
    expected: { isBase64: true, encodedLength: 16, decodedByteLength: 12, isLarge: false },
  },
  {
    name: 'canonical Base64 with one padding character',
    value: 'YWJjZGVmZ2hpamk=',
    expected: { isBase64: true, encodedLength: 16, decodedByteLength: 11, isLarge: false },
  },
  {
    name: 'canonical Base64 with two padding characters',
    value: 'YWJjZGVmZ2hpag==',
    expected: { isBase64: true, encodedLength: 16, decodedByteLength: 10, isLarge: false },
  },
  {
    name: 'invalid alphabet character',
    value: `${'A'.repeat(15)}!`,
    expected: { isBase64: false, encodedLength: 16, decodedByteLength: 0, isLarge: false },
  },
  {
    name: 'encoded length not divisible by four',
    value: 'A'.repeat(17),
    expected: { isBase64: false, encodedLength: 17, decodedByteLength: 0, isLarge: false },
  },
  {
    name: 'excessive padding',
    value: `${'A'.repeat(13)}===`,
    expected: { isBase64: false, encodedLength: 16, decodedByteLength: 0, isLarge: false },
  },
  {
    name: 'padding inside encoded content',
    value: `${'A'.repeat(7)}=${'A'.repeat(8)}`,
    expected: { isBase64: false, encodedLength: 16, decodedByteLength: 0, isLarge: false },
  },
  {
    name: 'noncanonical unused padding bits',
    value: `${'A'.repeat(12)}AB==`,
    expected: { isBase64: false, encodedLength: 16, decodedByteLength: 0, isLarge: false },
  },
  {
    name: 'Base64URL-specific alphabet characters',
    value: `${'A'.repeat(14)}-_`,
    expected: { isBase64: false, encodedLength: 16, decodedByteLength: 0, isLarge: false },
  },
  {
    name: 'embedded whitespace',
    value: `${'A'.repeat(7)} ${'A'.repeat(8)}`,
    expected: { isBase64: false, encodedLength: 16, decodedByteLength: 0, isLarge: false },
  },
  {
    name: 'exact decoded byte length for unpadded canonical input',
    value: 'A'.repeat(16),
    expected: { isBase64: true, encodedLength: 16, decodedByteLength: 12, isLarge: false },
  },
  {
    name: 'exact encoded length',
    value: 'YWJjZGVmZ2hpamts',
    expected: { isBase64: true, encodedLength: 16, decodedByteLength: 12, isLarge: false },
  },
  {
    name: 'complete rejected analysis metadata',
    value: `${'A'.repeat(15)}!`,
    expected: { isBase64: false, encodedLength: 16, decodedByteLength: 0, isLarge: false },
  },
];

describe('Base64 analyzer functional coverage', () => {
  it('exports the documented length limits', () => {
    expect(MIN_BASE64_LENGTH).toBe(16);
    expect(LARGE_BASE64_LENGTH).toBe(256);
    expect(MAX_BASE64_LENGTH).toBe(65_536);
  });

  it.each(functionalCases)('$name', ({ value, expected }) => {
    expect(analyzeBase64(value)).toEqual(expected);
  });
});

describe('Base64 analyzer security and boundary coverage', () => {
  it('accepts canonical input of encoded length 12 only as below the configured minimum', () => {
    expect(analyzeBase64('A'.repeat(12))).toEqual({
      isBase64: false,
      encodedLength: 12,
      decodedByteLength: 0,
      isLarge: false,
    });
  });

  it('accepts canonical input of encoded length 252 as not large', () => {
    expect(analyzeBase64('A'.repeat(252))).toEqual({
      isBase64: true,
      encodedLength: 252,
      decodedByteLength: 189,
      isLarge: false,
    });
  });

  it('classifies canonical input of encoded length 256 as large', () => {
    expect(analyzeBase64('A'.repeat(256))).toEqual({
      isBase64: true,
      encodedLength: 256,
      decodedByteLength: 192,
      isLarge: true,
    });
  });

  it('accepts canonical input of encoded length 260 as large', () => {
    expect(analyzeBase64('A'.repeat(260))).toEqual({
      isBase64: true,
      encodedLength: 260,
      decodedByteLength: 195,
      isLarge: true,
    });
  });

  it('accepts canonical input of encoded length 65532', () => {
    expect(analyzeBase64('A'.repeat(65_532))).toEqual({
      isBase64: true,
      encodedLength: 65_532,
      decodedByteLength: 49_149,
      isLarge: true,
    });
  });

  it('accepts canonical input at the maximum encoded length', () => {
    expect(analyzeBase64('A'.repeat(65_536))).toEqual({
      isBase64: true,
      encodedLength: 65_536,
      decodedByteLength: 49_152,
      isLarge: true,
    });
  });

  it('rejects canonical alphabet input above the maximum encoded length', () => {
    expect(analyzeBase64('A'.repeat(65_540))).toEqual({
      isBase64: false,
      encodedLength: 65_540,
      decodedByteLength: 0,
      isLarge: false,
    });
  });

  it('treats embedded null characters as invalid input data', () => {
    const value = `${'A'.repeat(7)}\u0000${'A'.repeat(8)}`;
    expect(analyzeBase64(value)).toEqual({
      isBase64: false,
      encodedLength: 16,
      decodedByteLength: 0,
      isLarge: false,
    });
  });

  it('treats terminal escape characters as invalid input data', () => {
    const value = `${'A'.repeat(7)}\u001b${'A'.repeat(8)}`;
    expect(analyzeBase64(value)).toEqual({
      isBase64: false,
      encodedLength: 16,
      decodedByteLength: 0,
      isLarge: false,
    });
  });

  it('rejects non-ASCII characters while retaining JavaScript encodedLength', () => {
    const value = `${'A'.repeat(14)}😀`;
    expect(analyzeBase64(value)).toEqual({
      isBase64: false,
      encodedLength: 16,
      decodedByteLength: 0,
      isLarge: false,
    });
  });

  it('rejects a bounded oversized input and preserves rejected metadata', () => {
    const value = 'A'.repeat(65_537);
    expect(analyzeBase64(value)).toEqual({
      isBase64: false,
      encodedLength: 65_537,
      decodedByteLength: 0,
      isLarge: false,
    });
  });

  it('returns deterministic complete results across repeated calls', () => {
    const value = `${'A'.repeat(252)}====`;
    const first = analyzeBase64(value);
    const second = analyzeBase64(value);

    expect(second).toEqual(first);
    expect(first).toEqual({
      isBase64: false,
      encodedLength: 256,
      decodedByteLength: 0,
      isLarge: false,
    });
  });

  it('reports the maximum accepted decoded size for unpadded canonical input', () => {
    const analysis = analyzeBase64('A'.repeat(65_536));

    expect(analysis.isBase64).toBe(true);
    expect(analysis.encodedLength).toBe(65_536);
    expect(analysis.decodedByteLength).toBe(49_152);
    expect(analysis.isLarge).toBe(true);
  });

  it('never classifies an invalid large input as large', () => {
    const analysis = analyzeBase64('A'.repeat(65_540));

    expect(analysis.isBase64).toBe(false);
    expect(analysis.encodedLength).toBe(65_540);
    expect(analysis.decodedByteLength).toBe(0);
    expect(analysis.isLarge).toBe(false);
  });
});
