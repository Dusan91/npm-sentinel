import { createHash } from 'node:crypto';
import type { RiskAssessment } from '../risk/risk.types.js';
import type { ThreatEvidenceCategory, ThreatEvidenceKind, ThreatEvidenceProvenance } from '../threats/threat.types.js';
import { baseFindingFingerprint } from './fingerprints.js';
import { REMEDIATION_CATALOG } from './remediation-catalog.js';
import { REPORT_RULE_REGISTRY, REPORT_RULE_SET_ID } from './rule-registry.js';
import { validateCanonicalReport } from './report-validation.js';
import { redactText } from './redaction.js';
import { REPORT_SCHEMA_VERSION, TOOL_VERSION, type AnalysisAvailability, type CanonicalFinding, type CanonicalReport, type ReportAnalysisMode } from './report.types.js';

export interface ModeFindingInput {
  readonly ruleId: string;
  readonly identity: string;
  readonly evidenceCategory: ThreatEvidenceCategory;
  readonly evidenceKind: ThreatEvidenceKind;
  readonly provenance: ThreatEvidenceProvenance;
  readonly description?: string;
  readonly evidence: string;
  readonly sourceIdentity?: string;
  readonly packageInstanceIdentity?: string;
  readonly lifecycleScript?: string;
  readonly sourceType?: 'script' | 'module';
  readonly location?: { readonly line: number; readonly column: number };
  readonly dependencyScope?: 'manifest' | 'reachable-lockfile' | 'unreachable-lockfile';
  readonly dependencyName?: string;
  readonly dependencySpecifier?: string;
  readonly dependencyType?: string;
  readonly installedPath?: string;
  readonly integrityStatus?: import('../integrity/integrity.types.js').IntegrityVerificationStatus;
}
export interface ModeReportInput {
  readonly analysisMode: Exclude<ReportAnalysisMode, 'supply-chain-threats'>;
  readonly analyzedInputs: readonly string[];
  readonly findings: readonly ModeFindingInput[];
  readonly riskAssessment: RiskAssessment;
  readonly claimedPackageIdentity?: string | null;
  readonly observedPackageIdentity?: string | null;
  readonly completeness?: 'complete' | 'partial';
  readonly limitations?: readonly string[];
  readonly availability: CanonicalReport['analysisAvailability'];
  readonly lifecycleScripts?: readonly { readonly name: string; readonly commandPresent: boolean }[];
  readonly javascriptSources?: readonly { readonly sourceIdentity: string; readonly sourceType: 'script' | 'module' }[];
  readonly dependencyDeclarations?: CanonicalReport['dependencyDeclarations'];
  readonly dependencyGraph?: CanonicalReport['dependencyGraph'];
  readonly dependencyReachability?: CanonicalReport['dependencyReachability'];
  readonly integrity?: CanonicalReport['integrity'];
}

function hash(value: unknown): string { return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex'); }
function cloneInput(value: unknown, label: string, state: { nodes: number; text: number; seen: WeakSet<object> }, depth = 0): unknown {
  if (depth > 32 || ++state.nodes > 250_000) throw new Error(`${label} exceeds its input complexity limit.`);
  if (typeof value === 'string') {
    state.text += value.length;
    if (value.length > 1_048_576 || state.text > 8_388_608) throw new Error(`${label} exceeds its text limit.`);
    return value;
  }
  if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error(`${label} contains an invalid number.`);
    return value;
  }
  if (typeof value !== 'object') throw new Error(`${label} contains an unsupported value.`);
  if (state.seen.has(value)) throw new Error(`${label} cannot contain cycles or shared object references.`);
  state.seen.add(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || value.length > 100_000 ||
      Reflect.ownKeys(value).length !== value.length + 1 || Object.getOwnPropertySymbols(value).length !== 0) {
      throw new Error(`${label} arrays must be standard dense arrays.`);
    }
    const copy: unknown[] = [];
    for (let i = 0; i < value.length; i += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
      if (descriptor === undefined || !('value' in descriptor)) throw new Error(`${label} arrays cannot contain accessors or holes.`);
      copy.push(cloneInput(descriptor.value, label, state, depth + 1));
    }
    return copy;
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw new Error(`${label} records must be ordinary objects.`);
  const keys = Reflect.ownKeys(value);
  if (keys.some((key) => typeof key !== 'string')) throw new Error(`${label} records cannot contain symbol properties.`);
  const copy: Record<string, unknown> = {};
  for (const key of keys as string[]) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') throw new Error(`${label} records contain an unsupported key.`);
    state.text += key.length;
    if (state.text > 8_388_608) throw new Error(`${label} exceeds its text limit.`);
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined || !('value' in descriptor)) throw new Error(`${label} records cannot contain accessors.`);
    copy[key] = cloneInput(descriptor.value, label, state, depth + 1);
  }
  return copy;
}
export function buildModeCanonicalReport(input: ModeReportInput): CanonicalReport {
  if (input === null || typeof input !== 'object' || Array.isArray(input) ||
      (Object.getPrototypeOf(input) !== Object.prototype && Object.getPrototypeOf(input) !== null)) throw new Error('Mode report adapter input must be an ordinary record.');
  for (const [key, maximum] of [['findings', 50_000], ['analyzedInputs', 35]] as const) {
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    if (descriptor === undefined || !('value' in descriptor) || !Array.isArray(descriptor.value) || Object.getPrototypeOf(descriptor.value) !== Array.prototype || descriptor.value.length > maximum) throw new Error(`Mode report ${key} collection exceeds its configured limit.`);
  }
  const safe = cloneInput(input, 'Mode report adapter input', { nodes: 0, text: 0, seen: new WeakSet<object>() }) as ModeReportInput;
  const allowed = new Set(['analysisMode','analyzedInputs','findings','riskAssessment','claimedPackageIdentity','observedPackageIdentity','completeness','limitations','availability','lifecycleScripts','javascriptSources','dependencyDeclarations','dependencyGraph','dependencyReachability','integrity']);
  if (Object.keys(safe).some((key) => !allowed.has(key))) throw new Error('Mode report adapter input contains an unsupported field.');
  input = safe;
  if (input === null || typeof input !== 'object' || Object.getPrototypeOf(input) !== Object.prototype) throw new Error('Mode report adapter input must be an ordinary record.');
  if (!Array.isArray(input.findings) || input.findings.length > 50_000 || !Array.isArray(input.analyzedInputs) || input.analyzedInputs.length > 35) throw new Error('Mode report adapter collection limit exceeded.');
  const findingKeys = new Set(['ruleId','identity','evidenceCategory','evidenceKind','provenance','description','evidence','sourceIdentity','packageInstanceIdentity','lifecycleScript','sourceType','location','dependencyScope','dependencyName','dependencySpecifier','dependencyType','installedPath','integrityStatus']);
  for (const item of input.findings) {
    if (item === null || typeof item !== 'object' || Object.keys(item).some((key) => !findingKeys.has(key))) throw new Error('Mode finding input has an unsupported shape.');
    for (const key of ['ruleId','identity','evidenceCategory','evidenceKind','provenance','evidence'] as const) if (typeof item[key] !== 'string' || item[key].length === 0 || item[key].length > 1_048_576) throw new Error(`Mode finding ${key} is invalid.`);
  }
  if (input.analyzedInputs.some((item) => typeof item !== 'string' || item.length === 0 || item.length > 4_096)) throw new Error('Mode analyzed input identity is invalid.');
  const clean = (value: string): string => redactText(value);
  const packageIdentity = input.observedPackageIdentity == null ? (input.claimedPackageIdentity == null ? null : clean(input.claimedPackageIdentity)) : clean(input.observedPackageIdentity);
  const findings: CanonicalFinding[] = input.findings.map((item) => {
    const rule = REPORT_RULE_REGISTRY[item.ruleId]; const remediation = REMEDIATION_CATALOG[item.ruleId];
    if (rule?.kind !== 'base' || remediation === undefined) throw new Error(`Unknown base rule in mode report: ${item.ruleId}`);
    const identityMaterial = { evidenceIdentity: clean(item.identity), originalIdentity: clean(item.identity), evidenceKind: item.evidenceKind, ruleId: item.ruleId,
      category: item.evidenceCategory, provenance: item.provenance, sourceIdentity: item.sourceIdentity ?? 'unavailable',
      ...(item.packageInstanceIdentity === undefined ? {} : { packageInstanceIdentity: item.packageInstanceIdentity }),
      ...(item.lifecycleScript === undefined ? {} : { lifecycleScript: item.lifecycleScript as never }),
      ...(item.location === undefined ? {} : { location: item.location }), ...(item.dependencyScope === undefined ? {} : { dependencyScope: item.dependencyScope }),
      ...(item.dependencyName === undefined ? {} : { dependencyName: item.dependencyName }), ...(item.dependencySpecifier === undefined ? {} : { dependencySpecifier: item.dependencySpecifier }),
      ...(item.dependencyType === undefined ? {} : { dependencyType: item.dependencyType as never }), ...(item.installedPath === undefined ? {} : { installedPath: item.installedPath }),
      ...(item.integrityStatus === undefined ? {} : { integrityStatus: item.integrityStatus }) };
    return { fingerprint: baseFindingFingerprint(identityMaterial as never), kind: 'base' as const, ruleId: item.ruleId, name: rule.name,
      description: clean(item.description ?? rule.description), severity: rule.severity, category: rule.category, evidenceCategory: item.evidenceCategory,
      identity: clean(item.identity), evidenceKind: item.evidenceKind, provenance: item.provenance,
      ...(item.packageInstanceIdentity === undefined ? {} : { packageInstanceIdentity: clean(item.packageInstanceIdentity) }),
      ...(item.sourceIdentity === undefined ? {} : { sourceIdentity: clean(item.sourceIdentity) }), ...(item.lifecycleScript === undefined ? {} : { lifecycleScript: clean(item.lifecycleScript) }),
      ...(item.sourceType === undefined ? {} : { sourceType: item.sourceType }), ...(item.location === undefined ? {} : { location: item.location }),
      ...(item.dependencyScope === undefined ? {} : { dependencyScope: item.dependencyScope }), ...(item.dependencyName === undefined ? {} : { dependencyName: clean(item.dependencyName) }),
      ...(item.dependencySpecifier === undefined ? {} : { dependencySpecifier: clean(item.dependencySpecifier) }), ...(item.dependencyType === undefined ? {} : { dependencyType: clean(item.dependencyType) }),
      ...(item.installedPath === undefined ? {} : { installedPath: clean(item.installedPath) }), ...(item.integrityStatus === undefined ? {} : { integrityStatus: item.integrityStatus }),
      evidence: clean(item.evidence), remediation: remediation.guidance };
  }).sort((a,b) => a.fingerprint.localeCompare(b.fingerprint));
  if (new Set(findings.map((item) => item.fingerprint)).size !== findings.length) throw new Error('Mode report contains duplicate finding identities.');
  const inputs = [...new Set(input.analyzedInputs.map(clean))].sort();
  const configIdentity = `scope-v2:${hash({ mode: input.analysisMode, inputs, availability: input.availability })}`;
  const identityConsistency = input.claimedPackageIdentity === undefined && input.observedPackageIdentity === undefined ? 'unavailable'
    : input.claimedPackageIdentity === undefined || input.observedPackageIdentity === undefined || input.claimedPackageIdentity !== input.observedPackageIdentity ? 'partial' : 'consistent';
  const report: CanonicalReport = {
    schemaVersion: REPORT_SCHEMA_VERSION, tool: { name: 'NPM Sentinel', version: TOOL_VERSION },
    reportIdentity: `report-v2:${hash([input.analysisMode, configIdentity, findings.map((item) => item.fingerprint), input.riskAssessment.finalScore])}`,
    analysisMode: input.analysisMode,
    scope: { packageIdentity, completeness: input.completeness ?? 'complete', reasons: input.completeness === 'partial' ? [...(input.limitations ?? ['Analysis is partial.'])] : [],
      configurationIdentity: configIdentity, contentIdentity: null, availableAnalyzers: Object.entries(input.availability).filter(([, status]) => status === 'analyzed').map(([name]) => name).sort(), ruleSetIdentity: REPORT_RULE_SET_ID },
    packageIdentities: { claimed: input.claimedPackageIdentity ?? null, observed: input.observedPackageIdentity ?? null, identityConsistency, installedInstances: [] },
    analyzedInputs: inputs, baseFindings: findings,
    dependencyReachability: input.dependencyReachability ?? { available: false, sourceObservations: [], unavailableReason: input.analysisMode === 'dependencies' ? 'No lockfile was supplied.' : 'Dependency analysis was not performed.' },
    integrity: input.integrity ?? { status: input.analysisMode === 'hash' ? 'unverified' : 'not-analyzed', findingCount: findings.filter((item) => item.evidenceCategory === 'integrity').length, results: [], limitation: input.analysisMode === 'hash' ? 'Digests were computed, but no expected metadata was supplied; no integrity match is claimed.' : 'Integrity verification was not performed.' },
    analysisAvailability: input.availability,
    lifecycleObservations: { status: input.availability.lifecycle, scripts: [...(input.lifecycleScripts ?? [])].sort((a,b) => a.name.localeCompare(b.name)) },
    javascriptSources: [...(input.javascriptSources ?? [])].sort((a,b) => a.sourceIdentity.localeCompare(b.sourceIdentity)),
    dependencyDeclarations: input.dependencyDeclarations ?? { status: input.availability.dependencies, items: [] },
    dependencyGraph: input.dependencyGraph ?? { status: input.availability.dependencyReachability, nodeCount: null, edgeCount: null, unresolvedCount: null, reachableCount: null, unreachableCount: null, records: [], edges: [] },
    threats: [], unverifiedRelationships: [], riskAssessment: input.riskAssessment, riskScoreStatus: 'internally-consistent-unverified',
    executiveSummary: `${findings.length} base finding(s); risk score ${input.riskAssessment.finalScore}/100. Threat correlation ${input.availability.threatCorrelation}. Malware verdict remains Unknown.`,
    remediationGuidance: [...new Set(findings.map((item) => item.remediation))].sort(),
    analysisLimitations: [...(input.limitations ?? []), 'Standalone analysis reports do not contain cross-engine threat correlation.', 'Input content identity is unavailable in this adapter; fingerprints are identity aids, not report authenticity proofs.', 'Heuristic indicators do not confirm malicious behavior.'].sort(),
    malwareVerdict: 'Unknown',
  };
  return validateCanonicalReport(report);
}
