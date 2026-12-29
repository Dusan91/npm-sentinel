import { createHash } from 'node:crypto';
import { readBoundedArtifact } from './artifact-reader.js';
import type { CalculatedIntegrityDigest, IntegrityAlgorithm } from './integrity.types.js';

export interface ArtifactHashResult {
  readonly artifactIdentity: string;
  readonly artifactSize: number;
  readonly digests: readonly CalculatedIntegrityDigest[];
}

const ALGORITHMS: readonly IntegrityAlgorithm[] = ['sha256', 'sha384', 'sha512'];

/** Hashes raw bytes in one bounded pass using built-in Node.js crypto. */
export async function hashArtifact(filePath: string): Promise<ArtifactHashResult> {
  const hashers = new Map(ALGORITHMS.map((algorithm) => [algorithm, createHash(algorithm)]));
  const artifactSize = await readBoundedArtifact(filePath, (chunk) => {
    for (const hasher of hashers.values()) hasher.update(chunk);
  });
  const digests = ALGORITHMS.map((algorithm): CalculatedIntegrityDigest => {
    const digest = hashers.get(algorithm)!.digest();
    return { algorithm, hex: digest.toString('hex'), base64: digest.toString('base64'), bytes: digest.length };
  });
  return { artifactIdentity: filePath, artifactSize, digests };
}
