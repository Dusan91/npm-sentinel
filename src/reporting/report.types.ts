import type { RiskAssessment } from '../risk/risk.types.js';
import type { IntegrityVerificationStatus } from '../integrity/integrity.types.js';
import type { ThreatAnalysisResult, ThreatEvidenceReference, ThreatFinding } from '../threats/threat.types.js';

export const REPORT_SCHEMA_VERSION = '1.1.0' as const;
export type ReportFormat = 'json' | 'html' | 'markdown' | 'sarif';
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
  readonly packageInstanceIdentity?: string;
  readonly sourceIdentity?: string;
  readonly lifecycleScript?: string;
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
  readonly tool: { readonly name: 'NPM Sentinel'; readonly version: '0.9.0' };
  readonly reportIdentity: string;
  readonly analysisMode: 'supply-chain-threats';
  readonly scope: { readonly packageIdentity: string; readonly completeness: 'complete' | 'partial'; readonly reasons: readonly string[]; readonly configurationIdentity: string; readonly contentIdentity: string; readonly availableAnalyzers: readonly string[]; readonly ruleSetIdentity: string };
  readonly packageIdentities: { readonly claimed: string; readonly observed: string | null; readonly identityConsistency: 'consistent' | 'partial'; readonly installedInstances: readonly { readonly identity: string; readonly packageName: string; readonly version: string | null; readonly installedPath: string; readonly provenance: 'caller-claimed' }[] };
  readonly analyzedInputs: readonly string[];
  readonly baseFindings: readonly CanonicalFinding[];
  readonly dependencyReachability: { readonly available: boolean; readonly sourceObservations: ThreatAnalysisResult['dependencySourceObservations']; readonly unavailableReason?: string };
  readonly integrity: { readonly status: 'available' | 'unavailable'; readonly findingCount: number; readonly results: readonly { readonly identity: string; readonly verificationStatus: IntegrityVerificationStatus; readonly ruleId: string }[]; readonly limitation?: string };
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
  readonly scopeExplanation: string;
  readonly findings: readonly ReportComparisonEntry[];
  readonly riskScoreChange: { readonly available: boolean; readonly before?: number; readonly after?: number; readonly explanation: string };
}
