import type { RiskAssessment } from '../risk/risk.types.js';
import type { IntegrityVerificationStatus } from '../integrity/integrity.types.js';
import type { ThreatAnalysisResult, ThreatEvidenceReference, ThreatFinding } from '../threats/threat.types.js';

export const REPORT_SCHEMA_VERSION = '1.2.0' as const;
export const TOOL_VERSION = '1.2.0' as const;
export type ReportFormat = 'json' | 'html' | 'markdown' | 'sarif';
export type ReportAnalysisMode = 'package' | 'javascript' | 'dependencies' | 'hash' | 'integrity' | 'supply-chain-threats';
export type AnalysisAvailability = 'analyzed' | 'not-applicable' | 'not-analyzed' | 'unavailable' | 'unverified' | 'partial';
export interface CanonicalFinding {
  readonly fingerprint: string;
  readonly kind: 'base';
  readonly ruleId: string;
  readonly name: string;
  readonly description: string;
  readonly severity: string;
  readonly category: string;
  readonly evidenceCategory: string;
  readonly identity: string;
  readonly evidenceKind: ThreatEvidenceReference['evidenceKind'];
  readonly provenance: ThreatEvidenceReference['provenance'];
  readonly packageInstanceIdentity?: string;
  readonly sourceIdentity?: string;
  readonly lifecycleScript?: string;
  readonly sourceType?: 'script' | 'module';
  readonly location?: { readonly line: number; readonly column: number };
  readonly dependencyScope?: string;
  readonly dependencyName?: string;
  readonly dependencySpecifier?: string;
  readonly dependencyType?: string;
  readonly installedPath?: string;
  readonly integrityStatus?: IntegrityVerificationStatus;
  readonly evidence: string;
  readonly remediation: string;
}
export interface CanonicalThreat extends Omit<ThreatFinding, 'supportingEvidence'> {
  readonly fingerprint: string;
  readonly kind: 'threat';
  readonly supportingEvidence: readonly (ThreatEvidenceReference & { readonly fingerprint: string })[];
  readonly remediation: string;
}
export interface CanonicalReport {
  readonly schemaVersion: typeof REPORT_SCHEMA_VERSION;
  readonly tool: { readonly name: 'NPM Sentinel'; readonly version: '1.0.0' | '1.1.0' | typeof TOOL_VERSION };
  readonly reportIdentity: string;
  readonly analysisMode: ReportAnalysisMode;
  readonly scope: { readonly packageIdentity: string | null; readonly completeness: 'complete' | 'partial'; readonly reasons: readonly string[]; readonly configurationIdentity: string; readonly contentIdentity: string | null; readonly availableAnalyzers: readonly string[]; readonly ruleSetIdentity: string };
  readonly packageIdentities: { readonly claimed: string | null; readonly observed: string | null; readonly identityConsistency: 'consistent' | 'partial' | 'unavailable'; readonly installedInstances: readonly { readonly identity: string; readonly packageName: string; readonly version: string | null; readonly installedPath: string; readonly provenance: 'caller-claimed' }[] };
  readonly analyzedInputs: readonly string[];
  readonly baseFindings: readonly CanonicalFinding[];
  readonly dependencyReachability: { readonly available: boolean; readonly sourceObservations: ThreatAnalysisResult['dependencySourceObservations']; readonly unavailableReason?: string };
  readonly integrity: { readonly status: AnalysisAvailability; readonly findingCount: number; readonly results: readonly { readonly identity: string; readonly verificationStatus: IntegrityVerificationStatus; readonly ruleId?: string; readonly selectedAlgorithm?: string }[]; readonly artifactSize?: number; readonly digests?: readonly { readonly algorithm: string; readonly hex: string; readonly base64: string; readonly bytes: number }[]; readonly limitation?: string };
  readonly analysisAvailability: Readonly<Record<'lifecycle' | 'javascript' | 'obfuscation' | 'dependencies' | 'dependencyReachability' | 'integrity' | 'threatCorrelation', AnalysisAvailability>>;
  readonly lifecycleObservations: { readonly status: AnalysisAvailability; readonly scripts: readonly { readonly name: string; readonly commandPresent: boolean }[] };
  readonly javascriptSources: readonly { readonly sourceIdentity: string; readonly sourceType: 'script' | 'module' }[];
  readonly dependencyDeclarations: { readonly status: AnalysisAvailability; readonly items: readonly { readonly name: string; readonly specifier: string; readonly type: string; readonly sourceKind: string }[] };
  readonly dependencyGraph: {
    readonly status: AnalysisAvailability; readonly nodeCount: number | null; readonly edgeCount: number | null; readonly unresolvedCount: number | null;
    readonly reachableCount: number | null; readonly unreachableCount: number | null;
    readonly records: readonly { readonly identity: string; readonly packageName: string; readonly version: string | null; readonly installedPath: string | null; readonly sourceIdentity: string; readonly reachable: boolean; readonly link: boolean }[];
    readonly edges: readonly { readonly fromIdentity: string; readonly toIdentity: string | null; readonly dependencyName: string; readonly sourceCompatibility: string; readonly versionCompatibility: string; readonly unresolved: boolean; readonly reason?: string }[];
  };
  readonly threats: readonly CanonicalThreat[];
  readonly unverifiedRelationships: readonly string[];
  readonly riskAssessment: RiskAssessment;
  readonly riskScoreStatus: 'internally-consistent-unverified';
  readonly executiveSummary: string;
  readonly remediationGuidance: readonly string[];
  readonly analysisLimitations: readonly string[];
  readonly malwareVerdict: 'Unknown';
}
export interface ReportComparisonEntry {
  readonly fingerprint: string;
  readonly kind: 'base' | 'threat';
  readonly status: 'new' | 'persistent' | 'changed' | 'not-observed';
  readonly ruleId: string;
  readonly scopeQualified: boolean;
}
export interface ReportComparison {
  readonly schemaVersion: typeof REPORT_SCHEMA_VERSION;
  readonly compatibleScope: boolean;
  readonly inputContentChanged: boolean;
  readonly inputContentStatus: 'same' | 'changed' | 'unavailable';
  readonly scopeExplanation: string;
  readonly findings: readonly ReportComparisonEntry[];
  readonly riskScoreChange: { readonly available: boolean; readonly before?: number; readonly after?: number; readonly explanation: string };
}
