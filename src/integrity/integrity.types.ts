export type IntegrityAlgorithm = 'sha256' | 'sha384' | 'sha512';

export type IntegrityVerificationStatus =
  | 'match'
  | 'mismatch'
  | 'missing-metadata'
  | 'invalid-metadata'
  | 'unsupported-algorithm'
  | 'weak-algorithm'
  | 'unsupported-syntax'
  | 'conflicting-metadata'
  | 'unverified';

export interface ParsedIntegrityToken {
  readonly algorithm: string;
  readonly digestBase64: string;
  readonly digestBytes: number;
  readonly strength: 'supported' | 'weak' | 'unsupported';
}

export interface ParsedIntegrityMetadata {
  readonly original: string;
  readonly tokens: readonly ParsedIntegrityToken[];
  readonly invalidTokens: readonly string[];
  readonly unsupportedSyntax: readonly string[];
}

export interface ExpectedIntegrityMetadata {
  readonly identity: string;
  readonly metadata?: string;
}

export interface CalculatedIntegrityDigest {
  readonly algorithm: IntegrityAlgorithm;
  readonly hex: string;
  readonly base64: string;
  readonly bytes: number;
}

export interface IntegrityVerificationEntry {
  readonly identity: string;
  readonly status: IntegrityVerificationStatus;
  readonly selectedAlgorithm?: string;
  readonly expectedDigests: readonly string[];
  readonly actualDigest?: string;
  readonly invalidTokenCount: number;
  readonly unsupportedSyntaxCount: number;
  readonly weakAlgorithms: readonly string[];
  readonly unsupportedAlgorithms: readonly string[];
}

export interface IntegrityConflictEvidence {
  readonly algorithm: IntegrityAlgorithm;
  readonly sourceIdentities: readonly string[];
}

export interface IntegrityVerificationResult {
  readonly artifactIdentity: string;
  readonly artifactSize: number;
  readonly digests: readonly CalculatedIntegrityDigest[];
  readonly status: IntegrityVerificationStatus;
  readonly entries: readonly IntegrityVerificationEntry[];
  readonly hasConflictingMetadata: boolean;
  readonly conflicts: readonly IntegrityConflictEvidence[];
}

export type IntegrityRuleId = 'INT-001' | 'INT-002' | 'INT-003' | 'INT-004' | 'INT-005' | 'INT-006';

export interface IntegritySecurityFinding {
  readonly ruleId: IntegrityRuleId;
  readonly name: string;
  readonly description: string;
  readonly severity: 'low' | 'medium' | 'high' | 'critical';
  readonly category: 'integrity';
  readonly artifactIdentity: string;
  readonly expectedMetadataIdentity: string;
  readonly verificationStatus: IntegrityVerificationStatus;
  readonly algorithm?: string;
  readonly expectedDigest?: string;
  readonly actualDigest?: string;
  readonly conflictEvidence?: readonly IntegrityConflictEvidence[];
}

export interface IntegrityAnalysisResult {
  readonly verification: IntegrityVerificationResult;
  readonly findings: readonly IntegritySecurityFinding[];
}
