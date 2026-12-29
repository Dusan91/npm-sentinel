import { timingSafeEqual } from 'node:crypto';
import { MAX_INTEGRITY_ARTIFACT_BYTES } from './artifact-reader.js';
import { MAX_INTEGRITY_METADATA_LENGTH, parseIntegrityMetadata } from './integrity-metadata-parser.js';
import type { ArtifactHashResult } from './integrity-hasher.js';
import type {
  CalculatedIntegrityDigest,
  ExpectedIntegrityMetadata,
  IntegrityAlgorithm,
  IntegrityConflictEvidence,
  IntegrityVerificationEntry,
  IntegrityVerificationResult,
  IntegrityVerificationStatus,
  ParsedIntegrityToken,
} from './integrity.types.js';

// Input strings use UTF-16 code-unit limits.
export const MAX_INTEGRITY_METADATA_SOURCES = 64;
export const MAX_INTEGRITY_IDENTITY_LENGTH = 4_096;
export const MAX_INTEGRITY_LOCKFILE_PACKAGE_PATH_LENGTH = 2_048;
const ALGORITHMS: readonly IntegrityAlgorithm[] = ['sha256', 'sha384', 'sha512'];
const DIGEST_LENGTHS: Readonly<Record<IntegrityAlgorithm, number>> = { sha256: 32, sha384: 48, sha512: 64 };
const STRENGTH: Readonly<Record<IntegrityAlgorithm, number>> = { sha256: 1, sha384: 2, sha512: 3 };
const CANONICAL_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function strongestSupported(tokens: readonly ParsedIntegrityToken[]): IntegrityAlgorithm | undefined {
  let selected: IntegrityAlgorithm | undefined;
  for (const token of tokens) {
    if (token.strength !== 'supported') continue;
    const algorithm = token.algorithm as IntegrityAlgorithm;
    if (selected === undefined || STRENGTH[algorithm] > STRENGTH[selected]) selected = algorithm;
  }
  return selected;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function ownData(record: object, key: string, label: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
    throw new Error(`${label} ${key} must be an own data property.`);
  }
  return descriptor.value;
}

function validateHashResult(value: unknown): ArtifactHashResult {
  if (!isPlainRecord(value)) throw new Error('Calculated artifact hash must be an ordinary data object.');
  const keys = Object.getOwnPropertyNames(value);
  if (Object.getOwnPropertySymbols(value).length > 0 || keys.length !== 3 ||
    keys.some((key) => !['artifactIdentity', 'artifactSize', 'digests'].includes(key))) {
    throw new Error('Calculated artifact hash has an unsupported object shape.');
  }
  const artifactIdentity = ownData(value, 'artifactIdentity', 'Calculated artifact hash');
  const artifactSize = ownData(value, 'artifactSize', 'Calculated artifact hash');
  const rawDigests = ownData(value, 'digests', 'Calculated artifact hash');
  if (typeof artifactIdentity !== 'string' || artifactIdentity.length === 0 ||
    artifactIdentity.length > MAX_INTEGRITY_IDENTITY_LENGTH) {
    throw new Error(`Calculated artifact identity must be nonempty and at most ${MAX_INTEGRITY_IDENTITY_LENGTH} code units.`);
  }
  if (!Number.isSafeInteger(artifactSize) || (artifactSize as number) < 0 ||
    (artifactSize as number) > MAX_INTEGRITY_ARTIFACT_BYTES) {
    throw new Error('Calculated artifact size is outside the supported artifact byte limit.');
  }
  if (!Array.isArray(rawDigests) || Object.getPrototypeOf(rawDigests) !== Array.prototype ||
    rawDigests.length !== ALGORITHMS.length) {
    throw new Error('Calculated artifact digests must be a standard array containing exactly three records.');
  }
  if (Object.getOwnPropertySymbols(rawDigests).length > 0 ||
    Object.getOwnPropertyNames(rawDigests).length !== rawDigests.length + 1) {
    throw new Error('Calculated artifact digests must be a dense standard array.');
  }
  const seen = new Set<string>();
  const digests: CalculatedIntegrityDigest[] = [];
  for (let index = 0; index < rawDigests.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(rawDigests, String(index));
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
      throw new Error('Calculated artifact digest elements must be own data properties.');
    }
    const rawDigest: unknown = descriptor.value;
    if (!isPlainRecord(rawDigest)) throw new Error('Calculated digest must be an ordinary data object.');
    const digestKeys = Object.getOwnPropertyNames(rawDigest);
    if (Object.getOwnPropertySymbols(rawDigest).length > 0 || digestKeys.length !== 4 ||
      digestKeys.some((key) => !['algorithm', 'hex', 'base64', 'bytes'].includes(key))) {
      throw new Error('Calculated digest has an unsupported object shape.');
    }
    const algorithm = ownData(rawDigest, 'algorithm', 'Calculated digest');
    const hex = ownData(rawDigest, 'hex', 'Calculated digest');
    const base64 = ownData(rawDigest, 'base64', 'Calculated digest');
    const bytes = ownData(rawDigest, 'bytes', 'Calculated digest');
    if (typeof algorithm !== 'string' || !ALGORITHMS.includes(algorithm as IntegrityAlgorithm)) {
      throw new Error('Calculated digest uses an unsupported algorithm identity.');
    }
    const typedAlgorithm = algorithm as IntegrityAlgorithm;
    const expectedBytes = DIGEST_LENGTHS[typedAlgorithm];
    if (seen.has(typedAlgorithm)) throw new Error(`Calculated digest algorithm ${typedAlgorithm} is duplicated.`);
    const expectedBase64Length = Math.ceil(expectedBytes / 3) * 4;
    if (typeof bytes !== 'number' || bytes !== expectedBytes || typeof hex !== 'string' ||
      hex.length !== expectedBytes * 2 || !/^[0-9a-f]+$/.test(hex) || typeof base64 !== 'string' ||
      base64.length !== expectedBase64Length || !CANONICAL_BASE64.test(base64)) {
      throw new Error(`Calculated ${typedAlgorithm} digest has invalid byte length or encoding.`);
    }
    const decoded = Buffer.from(base64, 'base64');
    if (decoded.length !== expectedBytes || decoded.toString('base64') !== base64 || decoded.toString('hex') !== hex) {
      throw new Error(`Calculated ${typedAlgorithm} digest has inconsistent canonical encodings.`);
    }
    seen.add(typedAlgorithm);
    digests.push({ algorithm: typedAlgorithm, hex, base64, bytes: expectedBytes });
  }
  if (ALGORITHMS.some((algorithm) => !seen.has(algorithm))) {
    throw new Error('Calculated artifact hash is missing a required supported digest.');
  }
  digests.sort((left, right) => STRENGTH[left.algorithm] - STRENGTH[right.algorithm]);
  return { artifactIdentity, artifactSize: artifactSize as number, digests };
}

function verifyEntry(expected: ExpectedIntegrityMetadata, hashes: ArtifactHashResult['digests']): IntegrityVerificationEntry {
  if (expected.metadata === undefined) {
    return { identity: expected.identity, status: 'missing-metadata', expectedDigests: [],
      invalidTokenCount: 0, unsupportedSyntaxCount: 0, weakAlgorithms: [], unsupportedAlgorithms: [] };
  }
  const parsed = parseIntegrityMetadata(expected.metadata);
  const algorithm = strongestSupported(parsed.tokens);
  const weakAlgorithms = [...new Set(parsed.tokens.filter((token) => token.strength === 'weak').map((token) => token.algorithm))].sort();
  const unsupportedAlgorithms = [...new Set(parsed.tokens.filter((token) => token.strength === 'unsupported').map((token) => token.algorithm))].sort();
  let selectedAlgorithm: string | undefined;
  let expectedDigests: string[] = [];
  let actualDigest: string | undefined;
  let digestMismatch = false;
  if (algorithm !== undefined) {
    const expectedTokens = parsed.tokens.filter((token) => token.algorithm === algorithm);
    const calculated = hashes.find((digest) => digest.algorithm === algorithm);
    if (calculated === undefined) throw new Error(`Calculated ${algorithm} digest is unavailable.`);
    const actual = Buffer.from(calculated.base64, 'base64');
    const matches = expectedTokens.some((token) => {
      const digest = Buffer.from(token.digestBase64, 'base64');
      return digest.length === actual.length && timingSafeEqual(digest, actual);
    });
    selectedAlgorithm = algorithm;
    expectedDigests = expectedTokens.map((token) => token.digestBase64).sort();
    actualDigest = calculated.base64;
    digestMismatch = !matches;
  }

  // Fail-closed precedence within a source: invalid token, unsupported SRI
  // syntax, unsupported algorithm, supported digest mismatch, supported match,
  // weak-only, then empty/otherwise invalid. Recognized weak tokens alongside
  // supported valid tokens remain informational and do not block that match.
  const status: IntegrityVerificationStatus = parsed.invalidTokens.length > 0 ? 'invalid-metadata'
    : parsed.unsupportedSyntax.length > 0 ? 'unsupported-syntax'
      : unsupportedAlgorithms.length > 0 ? 'unsupported-algorithm'
        : algorithm !== undefined ? (digestMismatch ? 'mismatch' : 'match')
          : weakAlgorithms.length > 0 ? 'weak-algorithm' : 'invalid-metadata';
  return { identity: expected.identity, status,
    ...(selectedAlgorithm === undefined ? {} : { selectedAlgorithm }), expectedDigests,
    ...(actualDigest === undefined ? {} : { actualDigest }),
    invalidTokenCount: parsed.invalidTokens.length, unsupportedSyntaxCount: parsed.unsupportedSyntax.length,
    weakAlgorithms, unsupportedAlgorithms };
}

function findConflicts(entries: readonly IntegrityVerificationEntry[]): IntegrityConflictEvidence[] {
  const byAlgorithm = new Map<IntegrityAlgorithm, IntegrityVerificationEntry[]>();
  for (const entry of entries) {
    if (entry.selectedAlgorithm === undefined) continue;
    const algorithm = entry.selectedAlgorithm as IntegrityAlgorithm;
    const group = byAlgorithm.get(algorithm) ?? [];
    group.push(entry);
    byAlgorithm.set(algorithm, group);
  }
  const conflicts: IntegrityConflictEvidence[] = [];
  for (const algorithm of ALGORITHMS) {
    const entriesForAlgorithm = byAlgorithm.get(algorithm) ?? [];
    if (entriesForAlgorithm.length < 2) continue;
    const sets = entriesForAlgorithm.map((entry) => new Set(entry.expectedDigests));
    const intersection = [...sets[0]!].filter((digest) => sets.every((set) => set.has(digest)));
    if (intersection.length === 0) {
      conflicts.push({ algorithm, sourceIdentities: entriesForAlgorithm.map((entry) => entry.identity).sort() });
    }
  }
  return conflicts;
}

function overallStatus(entries: readonly IntegrityVerificationEntry[], conflicts: readonly IntegrityConflictEvidence[]): IntegrityVerificationStatus {
  // Stable overall precedence: conflict, mismatch, invalid, unsupported syntax,
  // unsupported algorithm, weak-only, missing, match, then unverified.
  if (conflicts.length > 0) return 'conflicting-metadata';
  const statuses = entries.map((entry) => entry.status);
  for (const status of ['mismatch', 'invalid-metadata', 'unsupported-syntax', 'unsupported-algorithm', 'weak-algorithm', 'missing-metadata'] as const) {
    if (statuses.includes(status)) return status;
  }
  if (statuses.length > 0 && statuses.every((status) => status === 'match')) return 'match';
  return 'unverified';
}

/**
 * Verifies explicit metadata using the supported SRI subset. Any invalid
 * token, unsupported algorithm, or unsupported option syntax prevents a full
 * match for that source; valid weak tokens are informational alongside a
 * valid supported digest. This is a conservative project policy, not complete
 * SRI compatibility. The supplied
 * hash records are shape/encoding checked, but this cannot prove that an
 * ordinary caller-created digest was calculated from artifact bytes. Callers
 * should pass hashArtifact output. Arbitrary hostile Proxy objects remain
 * outside the documented ordinary-data-object trust boundary.
 */
export function verifyIntegrity(
  artifact: ArtifactHashResult,
  expectedSources: readonly ExpectedIntegrityMetadata[],
): IntegrityVerificationResult {
  const validatedArtifact = validateHashResult(artifact);
  if (!Array.isArray(expectedSources) || Object.getPrototypeOf(expectedSources) !== Array.prototype ||
    expectedSources.length > MAX_INTEGRITY_METADATA_SOURCES) {
    throw new Error(`Integrity metadata source count exceeds the maximum of ${MAX_INTEGRITY_METADATA_SOURCES}.`);
  }
  if (Object.getOwnPropertySymbols(expectedSources).length > 0 ||
    Object.getOwnPropertyNames(expectedSources).length !== expectedSources.length + 1) {
    throw new Error('Integrity metadata sources must be a dense standard array.');
  }
  const seen = new Set<string>();
  const normalizedSources: ExpectedIntegrityMetadata[] = [];
  for (let index = 0; index < expectedSources.length; index += 1) {
    const sourceDescriptor = Object.getOwnPropertyDescriptor(expectedSources, String(index));
    if (sourceDescriptor === undefined || !Object.prototype.hasOwnProperty.call(sourceDescriptor, 'value')) {
      throw new Error('Integrity metadata source elements must be own data properties.');
    }
    const source: unknown = sourceDescriptor.value;
    if (!isPlainRecord(source)) throw new Error('Integrity metadata source must be an ordinary data object.');
    const keys = Object.getOwnPropertyNames(source);
    if (keys.some((key) => key !== 'identity' && key !== 'metadata') || Object.getOwnPropertySymbols(source).length > 0) {
      throw new Error('Integrity metadata source contains unsupported properties.');
    }
    const identity = ownData(source, 'identity', 'Integrity metadata source');
    const metadataDescriptor = Object.getOwnPropertyDescriptor(source, 'metadata');
    if (metadataDescriptor !== undefined && !Object.prototype.hasOwnProperty.call(metadataDescriptor, 'value')) {
      throw new Error('Integrity metadata source metadata must be an own data property.');
    }
    const metadata = metadataDescriptor?.value;
    if (typeof identity !== 'string' || identity.length === 0 || identity.length > MAX_INTEGRITY_IDENTITY_LENGTH) {
      throw new Error(`Integrity metadata identity must be nonempty and at most ${MAX_INTEGRITY_IDENTITY_LENGTH} code units.`);
    }
    if (seen.has(identity)) throw new Error(`Duplicate integrity metadata identity: ${identity}`);
    if (metadata !== undefined && (typeof metadata !== 'string' || metadata.length > MAX_INTEGRITY_METADATA_LENGTH)) {
      throw new Error(`Integrity metadata must be a string of at most ${MAX_INTEGRITY_METADATA_LENGTH} code units.`);
    }
    seen.add(identity);
    normalizedSources.push({ identity, ...(metadata === undefined ? {} : { metadata }) });
  }
  const entries = normalizedSources.sort((left, right) => left.identity < right.identity ? -1 : left.identity > right.identity ? 1 : 0)
    .map((source) => verifyEntry(source, validatedArtifact.digests));
  const conflicts = findConflicts(entries);
  return { artifactIdentity: validatedArtifact.artifactIdentity, artifactSize: validatedArtifact.artifactSize,
    digests: validatedArtifact.digests, status: overallStatus(entries, conflicts), entries,
    hasConflictingMetadata: conflicts.length > 0, conflicts };
}
