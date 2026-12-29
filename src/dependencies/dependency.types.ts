import type { Severity } from '../detection/detection.types.js';

export type DependencyType =
  | 'dependencies'
  | 'devDependencies'
  | 'peerDependencies'
  | 'optionalDependencies';

export type DependencySpecifierKind =
  | 'exact-version'
  | 'version-range'
  | 'unrestricted-range'
  | 'registry-tag'
  | 'git-source'
  | 'remote-archive'
  | 'local-source'
  | 'workspace-reference'
  | 'npm-alias'
  | 'unknown';

export interface DependencySpecifierClassification {
  readonly kind: DependencySpecifierKind;
  readonly original: string;
  readonly aliasTarget?: string;
  readonly aliasSpecifier?: string;
}

export interface DependencyDeclaration {
  readonly name: string;
  readonly specifier: string;
  readonly type: DependencyType;
  readonly sourceIdentity: string;
  readonly classification: DependencySpecifierClassification;
}

export interface DependencyManifest {
  readonly sourceIdentity: string;
  readonly name?: string;
  readonly version?: string;
  readonly declarations: readonly DependencyDeclaration[];
  readonly counts: Readonly<Record<DependencyType, number>>;
}

export interface LockPackageRecord {
  readonly installedPath: string;
  readonly name?: string;
  readonly version?: string;
  readonly resolved?: string;
  /** Preserved lock metadata; presence does not prove authenticity or integrity. */
  readonly integrity?: string;
  readonly dependencies: ReadonlyMap<string, string>;
  readonly devDependencies?: ReadonlyMap<string, string>;
  readonly peerDependencies?: ReadonlyMap<string, string>;
  readonly optionalDependencies: ReadonlyMap<string, string>;
  readonly dev: boolean;
  readonly optional: boolean;
  readonly devOptional: boolean;
  readonly link: boolean;
  readonly inBundle: boolean;
  readonly hasInstallScript: boolean;
  readonly declarationSections?: readonly DependencyType[];
}

export interface ParsedLockfile {
  readonly sourceIdentity: string;
  readonly lockfileVersion: 2 | 3;
  readonly root: LockPackageRecord;
  readonly packages: readonly LockPackageRecord[];
}

export interface DependencyGraphNode {
  readonly identity: string;
  readonly name: string;
  readonly version?: string;
  readonly installedPath?: string;
  readonly declaredSpecifier?: string;
  readonly dependencyType?: DependencyType;
  readonly resolved?: string;
  readonly integrity?: string;
  readonly isDirect: boolean;
  readonly isRoot: boolean;
  readonly link: boolean;
  readonly sourceIdentity: string;
}

export interface DependencyGraphEdge {
  readonly from: string;
  readonly to: string | null;
  readonly dependencyName: string;
  readonly dependencyType?: DependencyType;
  readonly declaredSpecifier?: string;
  readonly unresolved: boolean;
  readonly candidateInstalledPath?: string;
  readonly sourceCompatibility: 'compatible' | 'incompatible' | 'unverified' | 'unsupported';
  readonly versionCompatibility: 'matched' | 'mismatched' | 'unchecked' | 'not-applicable';
  readonly reason?: 'missing-lock-entry' | 'ambiguous-resolution' | 'unsupported-specifier' |
    'unsupported-source' | 'unsupported-workspace' | 'missing-source-metadata' | 'incompatible-source' | 'version-mismatch' | 'unsupported-link';
}

export interface DependencyGraph {
  readonly nodes: readonly DependencyGraphNode[];
  readonly edges: readonly DependencyGraphEdge[];
  readonly directDependencyCount: number;
  readonly transitiveDependencyCount: number;
  readonly unresolvedCount: number;
  readonly traversalWork: number;
  readonly reachableInstalledPaths: ReadonlySet<string>;
}

export type DependencyRuleId =
  | 'DEP-001'
  | 'DEP-002'
  | 'DEP-003'
  | 'DEP-004'
  | 'DEP-005'
  | 'DEP-006'
  | 'DEP-007'
  | 'DEP-008';

export interface DependencySecurityFinding {
  readonly ruleId: DependencyRuleId;
  readonly name: string;
  readonly description: string;
  readonly severity: Severity;
  readonly category: 'dependency';
  readonly dependencyName: string;
  readonly specifier: string;
  readonly dependencyType: DependencyType;
  readonly sourceIdentity: string;
  readonly installedPath?: string;
  readonly resolved?: string;
  readonly relatedReference?: string;
  readonly scope: 'manifest' | 'reachable-lockfile' | 'unreachable-lockfile';
}

export interface DependencyConsistencyResult {
  readonly declarationName: string;
  readonly dependencyType: DependencyType;
  readonly manifestSpecifier?: string;
  readonly lockfileSpecifier?: string;
  readonly status: 'matched' | 'mismatched' | 'unchecked' | 'unsupported' | 'missing' | 'extra';
  readonly reason?: string;
}

export interface DependencyRootIdentityResult {
  readonly status: 'matched' | 'mismatched' | 'unchecked';
  readonly manifestName?: string;
  readonly lockfileName?: string;
  readonly manifestVersion?: string;
  readonly lockfileVersion?: string;
}

export interface DependencyDetectionContext {
  readonly declaration?: DependencyDeclaration;
  readonly packageRecord?: LockPackageRecord;
  readonly dependencyName: string;
  readonly specifier: string;
  readonly dependencyType: DependencyType;
  readonly sourceIdentity: string;
  readonly referenceNames: readonly string[];
  readonly registryHosts: ReadonlySet<string>;
  readonly consumeTypoWork: () => void;
  readonly scope: 'manifest' | 'reachable-lockfile' | 'unreachable-lockfile';
}

export interface DependencyDetectionRule {
  readonly id: DependencyRuleId;
  readonly name: string;
  readonly description: string;
  readonly severity: Severity;
  readonly weight: number;
  readonly match: (context: DependencyDetectionContext) => DependencySecurityFinding | null;
}

export interface DependencyAnalysisOptions {
  readonly typosquattingReferenceNames?: readonly string[];
  readonly registryHosts?: readonly string[];
}

export interface DependencyAnalysisResult {
  readonly manifest: DependencyManifest;
  readonly lockfile?: ParsedLockfile;
  readonly graph?: DependencyGraph;
  readonly findings: readonly DependencySecurityFinding[];
  readonly activeFindings: readonly DependencySecurityFinding[];
  readonly unreachableFindings: readonly DependencySecurityFinding[];
  readonly consistency: readonly DependencyConsistencyResult[];
  readonly rootIdentity?: DependencyRootIdentityResult;
  readonly analysisCompleteness: 'complete' | 'partial';
  readonly declarationCount: number;
  readonly countsByType: Readonly<Record<DependencyType, number>>;
}
