import { integrityArtifactRuleIds, integrityEntryRuleIds, INTEGRITY_RULES } from './integrity-detection.rules.js';
import { MAX_INTEGRITY_METADATA_SOURCES } from './integrity-verifier.js';
import type { IntegrityAnalysisResult, IntegrityConflictEvidence, IntegrityRuleId, IntegritySecurityFinding, IntegrityVerificationEntry, IntegrityVerificationResult } from './integrity.types.js';

// Headroom beyond 64 metadata sources times the possible source-level rules.
export const MAX_INTEGRITY_FINDINGS = 512;
export const MAX_INTEGRITY_FINDING_TEXT_LENGTH = 1_048_576;

function makeFinding(
  ruleId: IntegrityRuleId,
  result: IntegrityVerificationResult,
  identity: string,
  status: IntegritySecurityFinding['verificationStatus'],
  entry?: IntegrityVerificationEntry,
  conflictEvidence?: readonly IntegrityConflictEvidence[],
): IntegritySecurityFinding {
  const rule = INTEGRITY_RULES[ruleId];
  return {
    ruleId: rule.id,
    name: rule.name,
    description: rule.description,
    severity: rule.severity,
    category: 'integrity',
    artifactIdentity: result.artifactIdentity,
    expectedMetadataIdentity: identity,
    verificationStatus: status,
    ...(entry?.selectedAlgorithm === undefined ? {} : { algorithm: entry.selectedAlgorithm }),
    ...(entry?.expectedDigests[0] === undefined ? {} : { expectedDigest: entry.expectedDigests[0] }),
    ...(entry?.actualDigest === undefined ? {} : { actualDigest: entry.actualDigest }),
    ...(conflictEvidence === undefined ? {} : { conflictEvidence }),
  };
}

function findingTextLength(finding: IntegritySecurityFinding): number {
  return finding.ruleId.length + finding.name.length + finding.description.length + finding.severity.length +
    finding.category.length + finding.artifactIdentity.length + finding.expectedMetadataIdentity.length +
    finding.verificationStatus.length + (finding.algorithm?.length ?? 0) +
    (finding.expectedDigest?.length ?? 0) + (finding.actualDigest?.length ?? 0) +
    (finding.conflictEvidence?.reduce((total, evidence) => total + evidence.algorithm.length +
      evidence.sourceIdentities.reduce((sourceTotal, identity) => sourceTotal + identity.length, 0), 0) ?? 0);
}

export function analyzeIntegrity(verification: IntegrityVerificationResult): IntegrityAnalysisResult {
  if (typeof verification.artifactIdentity !== 'string' || verification.artifactIdentity.length === 0 ||
    !Number.isSafeInteger(verification.artifactSize) || verification.artifactSize < 0 ||
    !Array.isArray(verification.entries) || verification.entries.length > MAX_INTEGRITY_METADATA_SOURCES ||
    !Array.isArray(verification.digests) || verification.digests.length > 3) {
    throw new Error('Integrity verification result has an unsupported shape or exceeds its resource limits.');
  }
  const orderedEntries = [...verification.entries].sort((left, right) => left.identity < right.identity ? -1 : left.identity > right.identity ? 1 : 0);
  const events: Array<{ ruleId: IntegrityRuleId; identity: string; status: IntegritySecurityFinding['verificationStatus']; entry?: IntegrityVerificationEntry; conflictEvidence?: readonly IntegrityConflictEvidence[] }> = [];
  for (const entry of orderedEntries) {
    for (const ruleId of integrityEntryRuleIds(entry)) events.push({ ruleId, identity: entry.identity, status: entry.status, entry });
  }
  for (const ruleId of integrityArtifactRuleIds(verification)) {
    if (ruleId === 'INT-005') {
      events.push({ ruleId, identity: 'conflict', status: verification.status, conflictEvidence: verification.conflicts });
    } else {
      events.push({ ruleId, identity: 'artifact-observation', status: verification.status });
    }
  }
  events.sort((left, right) => left.ruleId < right.ruleId ? -1 : left.ruleId > right.ruleId ? 1 :
    left.identity < right.identity ? -1 : left.identity > right.identity ? 1 : 0);

  if (events.length > MAX_INTEGRITY_FINDINGS) {
    throw new Error(`Integrity findings exceed the maximum of ${MAX_INTEGRITY_FINDINGS}.`);
  }
  const findings: IntegritySecurityFinding[] = [];
  let textLength = 0;
  for (const event of events) {
    const finding = makeFinding(event.ruleId, verification, event.identity, event.status, event.entry, event.conflictEvidence);
    const length = findingTextLength(finding);
    if (length > MAX_INTEGRITY_FINDING_TEXT_LENGTH - textLength) {
      throw new Error(`Integrity finding text exceeds the maximum of ${MAX_INTEGRITY_FINDING_TEXT_LENGTH} UTF-16 code units.`);
    }
    textLength += length;
    findings.push(finding);
  }
  return { verification, findings };
}
