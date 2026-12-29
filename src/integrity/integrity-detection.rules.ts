import type { IntegrityRuleId, IntegritySecurityFinding, IntegrityVerificationEntry, IntegrityVerificationResult } from './integrity.types.js';

export interface IntegrityRuleDefinition {
  readonly id: IntegrityRuleId;
  readonly name: string;
  readonly description: string;
  readonly severity: IntegritySecurityFinding['severity'];
  readonly weight: number;
}

export const INTEGRITY_RULES: Readonly<Record<IntegrityRuleId, IntegrityRuleDefinition>> = Object.freeze({
  'INT-001': { id: 'INT-001', name: 'Package integrity mismatch', description: 'The artifact digest does not match an expected supported digest.', severity: 'critical', weight: 70 },
  'INT-002': { id: 'INT-002', name: 'Invalid integrity metadata', description: 'Integrity metadata contains malformed or noncanonical digest tokens.', severity: 'medium', weight: 15 },
  'INT-003': { id: 'INT-003', name: 'Weak integrity algorithm', description: 'Integrity metadata includes MD5 or SHA-1, which is insufficient for verification.', severity: 'medium', weight: 15 },
  'INT-004': { id: 'INT-004', name: 'Unsupported integrity algorithm or syntax', description: 'Integrity metadata contains an algorithm or SRI option syntax that this analyzer does not verify.', severity: 'low', weight: 5 },
  'INT-005': { id: 'INT-005', name: 'Conflicting integrity metadata', description: 'Independent expected integrity sources have no common digest for the same strongest supported algorithm.', severity: 'high', weight: 30 },
  'INT-006': { id: 'INT-006', name: 'Empty package artifact', description: 'The explicitly supplied package artifact contains no bytes.', severity: 'medium', weight: 15 },
});

export function integrityEntryRuleIds(entry: IntegrityVerificationEntry): readonly IntegrityRuleId[] {
  const ids: IntegrityRuleId[] = [];
  const supportedDigestMismatch = entry.selectedAlgorithm !== undefined && entry.actualDigest !== undefined &&
    !entry.expectedDigests.includes(entry.actualDigest);
  if (entry.status === 'mismatch' || supportedDigestMismatch) ids.push('INT-001');
  if (entry.invalidTokenCount > 0 || entry.status === 'invalid-metadata') ids.push('INT-002');
  if (entry.weakAlgorithms.length > 0 || entry.status === 'weak-algorithm') ids.push('INT-003');
  if (entry.unsupportedAlgorithms.length > 0 || entry.unsupportedSyntaxCount > 0 ||
    entry.status === 'unsupported-algorithm' || entry.status === 'unsupported-syntax') ids.push('INT-004');
  return ids;
}

export function integrityArtifactRuleIds(result: IntegrityVerificationResult): readonly IntegrityRuleId[] {
  return [
    ...(result.hasConflictingMetadata ? ['INT-005' as const] : []),
    ...(result.artifactSize === 0 ? ['INT-006' as const] : []),
  ];
}
