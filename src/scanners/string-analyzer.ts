export interface StringAnalysis {
  readonly length: number;
  readonly byteLength: number;
  readonly uniqueCharacters: number;
  readonly entropy: number;
}

function countCharacterFrequencies(value: string): Map<string, number> {
  const frequencies = new Map<string, number>();

  for (const character of value) {
    frequencies.set(character, (frequencies.get(character) ?? 0) + 1);
  }

  return frequencies;
}

function calculateEntropyFromFrequencies(
  frequencies: ReadonlyMap<string, number>,
  length: number,
): number {
  if (length === 0 || frequencies.size <= 1) {
    return 0;
  }

  let entropy = 0;
  for (const frequency of frequencies.values()) {
    const probability = frequency / length;
    entropy -= probability * Math.log2(probability);
  }

  return entropy;
}

export function calculateShannonEntropy(value: string): number {
  const frequencies = countCharacterFrequencies(value);
  let length = 0;

  for (const frequency of frequencies.values()) {
    length += frequency;
  }

  return calculateEntropyFromFrequencies(frequencies, length);
}

export function analyzeString(value: string): StringAnalysis {
  const frequencies = countCharacterFrequencies(value);
  let length = 0;

  for (const frequency of frequencies.values()) {
    length += frequency;
  }

  return {
    length,
    byteLength: Buffer.byteLength(value, 'utf8'),
    uniqueCharacters: frequencies.size,
    entropy: calculateEntropyFromFrequencies(frequencies, length),
  };
}
