import type { SecurityFinding, Severity } from '../detection/detection.types.js';
import type { JavaScriptSecurityFinding } from '../detection/javascript-detection.types.js';
import type { ObfuscationSecurityFinding } from '../detection/obfuscation-detection.types.js';
import type { DependencySecurityFinding, DependencyType } from '../dependencies/dependency.types.js';
import type { IntegrityConflictEvidence, IntegritySecurityFinding, IntegrityVerificationStatus } from '../integrity/integrity.types.js';

export type RiskRuleId =
  | 'NPM-001'
  | 'NPM-002'
  | 'JS-001'
  | 'JS-002'
  | 'OBF-001'
  | 'OBF-002'
  | 'OBF-003'
  | 'OBF-004'
  | 'OBF-005'
  | 'OBF-006'
  | 'OBF-007'
  | 'OBF-008'
  | 'DEP-001'
  | 'DEP-002'
  | 'DEP-003'
  | 'DEP-004'
  | 'DEP-005'
  | 'DEP-006'
  | 'DEP-007'
  | 'DEP-008'
  | 'INT-001'
  | 'INT-002'
  | 'INT-003'
  | 'INT-004'
  | 'INT-005'
  | 'INT-006';

export type RiskFindingOrigin = 'lifecycle' | 'javascript' | 'obfuscation' | 'dependency' | 'integrity';

export type RiskCategory =
  | 'network'
  | 'execution'
  | 'encoding'
  | 'permissions'
  | 'environment'
  | 'sensitive-files'
  | 'filesystem'
  | 'obfuscation'
  | 'dependency'
  | 'integrity';

export type RiskLevel = 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface RiskSourceLocation {
  readonly line: number;
  readonly column: number;
}

/** Common, immutable view of an existing detector finding. */
export interface RiskFinding {
  readonly ruleId: RiskRuleId;
  readonly name: string;
  readonly description: string;
  readonly severity: Severity;
  readonly category: RiskCategory;
  readonly origin: RiskFindingOrigin;
  readonly filePath?: string;
  readonly nodeType?: string;
  readonly location?: RiskSourceLocation;
  readonly lifecycleScript?: 'preinstall' | 'install' | 'postinstall';
  readonly command?: string;
  readonly matchedText?: string;
  readonly evidence?: string;
  readonly sourceIdentity?: string;
  readonly dependencyName?: string;
  readonly dependencySpecifier?: string;
  readonly dependencyType?: DependencyType;
  readonly installedPath?: string;
  readonly resolved?: string;
  readonly relatedReference?: string;
  readonly dependencyScope?: 'manifest' | 'reachable-lockfile' | 'unreachable-lockfile';
  readonly artifactIdentity?: string;
  readonly expectedMetadataIdentity?: string;
  readonly integrityStatus?: IntegrityVerificationStatus;
  readonly integrityAlgorithm?: string;
  readonly expectedDigest?: string;
  readonly actualDigest?: string;
  readonly conflictEvidence?: readonly IntegrityConflictEvidence[];
}

export interface RiskAssessmentInput {
  readonly lifecycleFindings: readonly SecurityFinding[];
  readonly javascriptFindings: readonly JavaScriptSecurityFinding[];
  readonly obfuscationFindings: readonly ObfuscationSecurityFinding[];
  readonly dependencyFindings?: readonly DependencySecurityFinding[];
  readonly integrityFindings?: readonly IntegritySecurityFinding[];
  /** Package file path supplied by the caller when lifecycle findings have one. */
  readonly lifecycleFilePath?: string;
}

export interface RiskRuleBreakdown {
  readonly ruleId: RiskRuleId;
  readonly findingCount: number;
  readonly weightPerFinding: number;
  readonly rawWeightedScore: number;
}

export interface RiskAdjustmentExplanation {
  readonly kind: 'deduplication' | 'correlation';
  readonly ruleIds: readonly RiskRuleId[];
  readonly groupCount: number;
  readonly findingCount: number;
  readonly scoreAdjustment: number;
  readonly explanation: string;
}

export interface RiskAssessment {
  readonly originalFindingCount: number;
  readonly uniqueFindingCount: number;
  readonly rawWeightedScore: number;
  readonly deduplicationAdjustment: number;
  readonly correlationAdjustment: number;
  readonly adjustedScore: number;
  readonly finalScore: number;
  readonly riskLevel: RiskLevel;
  readonly ruleBreakdown: readonly RiskRuleBreakdown[];
  readonly explanations: readonly RiskAdjustmentExplanation[];
}
