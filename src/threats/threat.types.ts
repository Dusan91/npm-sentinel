import type { LifecycleScriptName } from '../scanners/lifecycle-scanner.js';
import type { DependencyType } from '../dependencies/dependency.types.js';
import type { IntegrityVerificationStatus } from '../integrity/integrity.types.js';
import type { RiskAssessment } from '../risk/risk.types.js';
import type { JavaScriptSourceType } from '../scanners/javascript-parser.js';

export type ThreatRuleId = 'SCT-001' | 'SCT-002' | 'SCT-003' | 'SCT-004' | 'SCT-005' | 'SCT-006' | 'SCT-007' | 'SCT-008';
export type ThreatSeverity = 'high' | 'critical';
/** Evidence strength labels, not calibrated probabilities of maliciousness. */
export type EvidenceConfidence = 'limited' | 'moderate' | 'strong';
export type ThreatAnalysisCompleteness = 'complete' | 'partial';
export type ThreatEvidenceCategory = 'lifecycle' | 'javascript' | 'obfuscation' | 'dependency' | 'integrity';
export type ThreatEvidenceProvenance =
  | 'inspected-package-json'
  | 'inspected-javascript'
  | 'dependency-manifest'
  | 'reachable-lockfile'
  | 'unreachable-lockfile'
  | 'integrity-verification'
  | 'caller-declared-association'
  | 'caller-supplied-policy'
  | 'caller-supplied-trusted-reference';
export type ThreatEvidenceKind = 'base-finding' | 'inspected-record' | 'context-policy' | 'declared-relationship';

export interface ThreatPackageIdentity {
  readonly name: string;
  readonly version?: string;
}

export interface ThreatPackageInstanceContext {
  readonly id: string;
  readonly packageName: string;
  readonly version?: string;
  readonly installedPath: string;
}

export interface ThreatJavaScriptInput {
  readonly path: string;
  readonly sourceType?: JavaScriptSourceType;
  /** Caller-declared association. It is not verified from file placement. */
  readonly packageInstanceId?: string;
}

export interface ThreatLifecycleAssociation {
  readonly scriptName: LifecycleScriptName;
  readonly filePath: string;
  /** Caller-declared association, reported as unverified. */
  readonly packageInstanceId?: string;
}

export interface ThreatArtifactContext {
  readonly path: string;
  readonly expectedIntegrity?: string;
  readonly lockfilePackagePath?: string;
  /** Caller-declared package association; artifact identity is never inferred from its filename. */
  readonly packageInstanceId?: string;
}

export interface TrustedPackageIdentityReference {
  readonly packageName: string;
  readonly version?: string;
}

export interface ExpectedRegistryPolicy {
  readonly kind: 'package' | 'scope';
  /** Exact package name, or an @scope selector when kind is scope. */
  readonly selector: string;
  readonly registryHosts: readonly string[];
}

export interface ThreatAnalysisContext {
  readonly packageIdentity: ThreatPackageIdentity;
  readonly packageJson: string;
  readonly packageLock?: string;
  readonly javascriptFiles: readonly ThreatJavaScriptInput[];
  readonly lifecycleAssociations: readonly ThreatLifecycleAssociation[];
  readonly artifact?: ThreatArtifactContext;
  readonly packageInstances: readonly ThreatPackageInstanceContext[];
  readonly trustedPackageIdentities: readonly TrustedPackageIdentityReference[];
  readonly expectedRegistryPolicies: readonly ExpectedRegistryPolicy[];
}

export interface ThreatEvidenceReference {
  readonly evidenceIdentity: string;
  readonly originalIdentity: string;
  readonly evidenceKind: ThreatEvidenceKind;
  readonly ruleId?: string;
  readonly category: ThreatEvidenceCategory;
  readonly provenance: ThreatEvidenceProvenance;
  readonly sourceIdentity: string;
  readonly lifecycleScript?: LifecycleScriptName;
  readonly lifecycleCommand?: string;
  readonly location?: { readonly line: number; readonly column: number };
  readonly dependencyName?: string;
  readonly dependencySpecifier?: string;
  readonly relatedReference?: string;
  readonly dependencyType?: DependencyType;
  readonly dependencyScope?: 'manifest' | 'reachable-lockfile' | 'unreachable-lockfile';
  readonly installedPath?: string;
  readonly integrityStatus?: IntegrityVerificationStatus;
  readonly evidenceSummary?: string;
  readonly packageInstanceIdentity?: string;
  readonly packageInstanceRelationship?: 'inspected' | 'caller-declared' | 'unverified';
}

export interface ThreatFinding {
  readonly threatIdentity: string;
  readonly ruleId: ThreatRuleId;
  readonly name: string;
  readonly description: string;
  readonly severity: ThreatSeverity;
  readonly packageIdentity: string;
  readonly packageInstanceIdentity?: string;
  readonly dependencyScope?: 'manifest' | 'reachable-lockfile' | 'unreachable-lockfile';
  /** Strength of the observed indicators, separate from package attribution. */
  readonly indicatorConfidence: EvidenceConfidence;
  /** Relationship strength for the claimed package instance, or unavailable. */
  readonly packageAttributionConfidence: EvidenceConfidence | 'unavailable';
  readonly evidenceConfidence: EvidenceConfidence;
  readonly confidenceExplanation: string;
  readonly supportingEvidence: readonly ThreatEvidenceReference[];
  readonly unverifiedRelationships: readonly string[];
  readonly explanation: string;
}

export interface ThreatAnalysisResult {
  readonly packageIdentity: string;
  readonly baseFindings: readonly ThreatEvidenceReference[];
  readonly threats: readonly ThreatFinding[];
  readonly analysisCompleteness: ThreatAnalysisCompleteness;
  readonly completenessReasons: readonly string[];
  readonly unverifiedRelationships: readonly string[];
  readonly baseFindingSummary: Readonly<Record<ThreatEvidenceCategory, number>>;
  readonly riskAssessment: RiskAssessment;
  readonly threatCount: number;
  readonly identityConsistency: { readonly status: 'consistent' | 'partial'; readonly reasons: readonly string[] };
  readonly dependencySourceObservations: readonly ThreatDependencySourceObservation[];
}

export interface ThreatDependencySourceObservation {
  readonly packageName: string;
  readonly sourceIdentity: string;
  readonly scope: 'manifest' | 'reachable-lockfile' | 'unreachable-lockfile' | 'unverified';
  readonly installedPath?: string;
  readonly observedVersion?: string;
  readonly expectedPolicyIdentity?: string;
  readonly observedSource?: string;
  readonly status: 'no-policy' | 'compatible' | 'incompatible' | 'missing' | 'malformed' | 'unsupported';
}

export interface ThreatAnalyzerFindings {
  readonly lifecycleFindings: readonly unknown[];
  readonly javascriptFindings: readonly unknown[];
  readonly obfuscationFindings: readonly unknown[];
  readonly dependencyFindings: readonly unknown[];
  readonly integrityFindings: readonly unknown[];
  readonly activeDependencyFindings: readonly unknown[];
  readonly lifecycleScripts: readonly unknown[];
}
