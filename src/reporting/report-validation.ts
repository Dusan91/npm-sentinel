import { classifyRiskScore } from '../risk/risk-classifier.js';
import { RISK_WEIGHTS } from '../risk/risk.weights.js';
import { REMEDIATION_CATALOG } from './remediation-catalog.js';
import { redactText } from './redaction.js';
import { MAX_REDACTION_WORK, MAX_REPORT_BASE_FINDINGS, MAX_REPORT_EVIDENCE_REFERENCES, MAX_REPORT_IDENTITY_CODE_UNITS, MAX_REPORT_MODEL_CODE_UNITS, MAX_REPORT_THREATS, MAX_REPORT_TEXT_CODE_UNITS } from './report-limits.js';
import { REPORT_SCHEMA_VERSION, type CanonicalReport } from './report.types.js';
import { REPORT_RULE_REGISTRY } from './rule-registry.js';
import { baseFindingFingerprint, threatFingerprint } from './fingerprints.js';

interface CloneBudget { modelBytes: number; redactionUnits: number; nodes: number; seen: WeakSet<object>; }
function cloneSafe(value: unknown, budget: CloneBudget, depth = 0): unknown {
  if (depth > 20) throw new Error('Report model nesting exceeds its limit.');
  budget.nodes += 1;
  if (budget.nodes > 500_000) throw new Error('Report model node limit exceeded.');
  if (value === null || typeof value === 'boolean' || typeof value === 'number') {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('Report contains an invalid number.');
    return value;
  }
  if (typeof value === 'string') {
    if (value.length > MAX_REPORT_TEXT_CODE_UNITS) throw new Error('Report text exceeds its limit.');
    budget.modelBytes += Buffer.byteLength(value, 'utf8');
    budget.redactionUnits += value.length;
    if (budget.modelBytes > MAX_REPORT_MODEL_CODE_UNITS) throw new Error('Report model UTF-8 byte budget exceeded.');
    if (budget.redactionUnits > MAX_REDACTION_WORK) throw new Error('Report redaction work budget exceeded.');
    return redactText(value);
  }
  if (typeof value !== 'object' || value === undefined) throw new Error('Report contains an unsupported value.');
  if (budget.seen.has(value)) throw new Error('Report model cannot contain cycles or shared object references.');
  budget.seen.add(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype) throw new Error('Report arrays must be ordinary arrays.');
    if (value.length > MAX_REPORT_EVIDENCE_REFERENCES) throw new Error('Report array exceeds its limit.');
    const keys = Reflect.ownKeys(value);
    for (const key of keys) {
      if (key === 'length') continue;
      if (typeof key !== 'string' || !/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= value.length) throw new Error('Report array has unsupported properties.');
    }
    const result: unknown[] = [];
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
      if (descriptor === undefined || !('value' in descriptor)) throw new Error('Report arrays must be dense and contain data properties.');
      result.push(cloneSafe(descriptor.value, budget, depth + 1));
    }
    return result;
  }
  if (Object.getPrototypeOf(value) !== Object.prototype) throw new Error('Report records must be ordinary objects.');
  const output: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string' || key === '__proto__' || key === 'constructor' || key === 'prototype') throw new Error('Report record contains an unsupported key.');
    budget.modelBytes += Buffer.byteLength(key, 'utf8');
    if (budget.modelBytes > MAX_REPORT_MODEL_CODE_UNITS) throw new Error('Report model UTF-8 byte budget exceeded.');
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined || !('value' in descriptor) || descriptor.get !== undefined || descriptor.set !== undefined) throw new Error('Report records cannot contain accessors.');
    output[key] = cloneSafe(descriptor.value, budget, depth + 1);
  }
  return output;
}
function record(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${label} must be a record.`);
  return value as Record<string, unknown>;
}
function exactKeys(value: unknown, allowed: readonly string[], label: string): Record<string, unknown> {
  const item = record(value, label);
  for (const key of Object.keys(item)) if (!allowed.includes(key)) throw new Error(`${label} contains unsupported property ${key}.`);
  return item;
}
function string(value: unknown, label: string, max = MAX_REPORT_TEXT_CODE_UNITS): asserts value is string {
  if (typeof value !== 'string' || value.length > max) throw new Error(`${label} is invalid.`);
}
function preflightReportCollections(input: unknown): void {
  if (input === null || typeof input !== 'object' || Array.isArray(input) || Object.getPrototypeOf(input) !== Object.prototype) throw new Error('Report must be an ordinary data object.');
  for (const key of ['baseFindings','threats']) {
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    if (descriptor === undefined || !('value' in descriptor) || !Array.isArray(descriptor.value) || Object.getPrototypeOf(descriptor.value) !== Array.prototype) throw new Error(`Report ${key} must be a standard dense array.`);
    const lengthDescriptor = Object.getOwnPropertyDescriptor(descriptor.value, 'length');
    if (lengthDescriptor === undefined || !('value' in lengthDescriptor) || !Number.isSafeInteger(lengthDescriptor.value)) throw new Error(`Report ${key} has an invalid length.`);
    const limit = key === 'baseFindings' ? MAX_REPORT_BASE_FINDINGS : MAX_REPORT_THREATS;
    if ((lengthDescriptor.value as number) > limit) throw new Error(`Report ${key} exceeds its configured limit.`);
  }
}
export function validateCanonicalReport(input: unknown): CanonicalReport {
  preflightReportCollections(input);
  const budget: CloneBudget = { modelBytes: 0, redactionUnits: 0, nodes: 0, seen: new WeakSet<object>() };
  const cloned = exactKeys(cloneSafe(input, budget), ['schemaVersion','tool','reportIdentity','analysisMode','scope','packageIdentities','analyzedInputs','baseFindings','dependencyReachability','integrity','threats','unverifiedRelationships','riskAssessment','riskScoreStatus','executiveSummary','remediationGuidance','analysisLimitations','malwareVerdict'], 'report');
  if (cloned.schemaVersion !== REPORT_SCHEMA_VERSION) throw new Error('Unsupported report schema version.');
  if (cloned.analysisMode !== 'supply-chain-threats' || cloned.malwareVerdict !== 'Unknown') throw new Error('Report mode or malware verdict is invalid.');
  const tool = exactKeys(cloned.tool, ['name','version'], 'tool');
  if (tool.name !== 'NPM Sentinel' || tool.version !== '0.9.0') throw new Error('Unsupported report tool identity.');
  const scope = exactKeys(cloned.scope, ['packageIdentity','completeness','reasons','configurationIdentity','contentIdentity','availableAnalyzers','ruleSetIdentity'], 'scope');
  string(scope.packageIdentity, 'scope package identity', MAX_REPORT_IDENTITY_CODE_UNITS);
  if (scope.completeness !== 'complete' && scope.completeness !== 'partial') throw new Error('Invalid completeness state.');
  if (!Array.isArray(scope.reasons) || scope.reasons.some((item) => typeof item !== 'string')) throw new Error('Completeness reasons are invalid.');
  if ((scope.completeness === 'complete' && scope.reasons.length !== 0) || (scope.completeness === 'partial' && scope.reasons.length === 0)) throw new Error('Completeness state and reasons disagree.');
  if (typeof scope.configurationIdentity !== 'string' || !/^scope-v1:[a-f0-9]{64}$/.test(scope.configurationIdentity) || typeof scope.contentIdentity !== 'string' || !/^content-v1:[a-f0-9]{64}$/.test(scope.contentIdentity) || typeof scope.ruleSetIdentity !== 'string' || scope.ruleSetIdentity.length === 0 || !Array.isArray(scope.availableAnalyzers) || scope.availableAnalyzers.length > 16 || scope.availableAnalyzers.some((item) => typeof item !== 'string') || new Set(scope.availableAnalyzers).size !== scope.availableAnalyzers.length) throw new Error('Report scope identity is invalid.');
  const identities = exactKeys(cloned.packageIdentities, ['claimed','observed','identityConsistency','installedInstances'], 'packageIdentities');
  string(identities.claimed, 'claimed identity', MAX_REPORT_IDENTITY_CODE_UNITS);
  if (identities.observed !== null) string(identities.observed, 'observed identity', MAX_REPORT_IDENTITY_CODE_UNITS);
  if (identities.identityConsistency !== 'consistent' && identities.identityConsistency !== 'partial') throw new Error('Invalid identity consistency.');
  if (identities.identityConsistency === 'consistent' && (identities.observed === null || identities.claimed !== identities.observed)) throw new Error('Consistent package identities must agree with an observed identity.');
  if (!Array.isArray(identities.installedInstances) || identities.installedInstances.length > 128) throw new Error('Installed package identities are invalid.');
  const instanceIds = new Set<string>();
  for (const value of identities.installedInstances) {
    const instance = exactKeys(value, ['identity','packageName','version','installedPath','provenance'], 'installed package identity');
    for (const key of ['identity','packageName','installedPath'] as const) string(instance[key], `installed package ${key}`, MAX_REPORT_IDENTITY_CODE_UNITS);
    if (instance.version !== null) string(instance.version, 'installed package version', MAX_REPORT_IDENTITY_CODE_UNITS);
    if (instance.provenance !== 'caller-claimed' || instanceIds.has(instance.identity as string)) throw new Error('Installed package identity is duplicate or has invalid provenance.');
    instanceIds.add(instance.identity as string);
  }
  const bases = cloned.baseFindings;
  const threats = cloned.threats;
  if (!Array.isArray(bases) || bases.length > MAX_REPORT_BASE_FINDINGS || !Array.isArray(threats) || threats.length > MAX_REPORT_THREATS) throw new Error('Report finding collections are invalid or oversized.');
  const ids = new Set<string>();
  const unresolvedEvidenceReferences: Array<Record<string, unknown>> = [];
  let evidenceCount = 0;
  for (const item of bases) {
    const finding = exactKeys(item, ['fingerprint','kind','ruleId','name','description','severity','category','evidenceCategory','identity','packageInstanceIdentity','sourceIdentity','lifecycleScript','location','dependencyScope','dependencyName','dependencySpecifier','dependencyType','installedPath','integrityStatus','evidence','remediation'], 'base finding');
    string(finding.fingerprint, 'finding fingerprint', 80); string(finding.ruleId, 'finding rule ID', 16);
    const rule = REPORT_RULE_REGISTRY[finding.ruleId as string];
    if (rule === undefined || rule.kind !== 'base' || REMEDIATION_CATALOG[finding.ruleId as string] === undefined) throw new Error('Unknown base finding rule ID.');
    if (!/^base-v1:[a-f0-9]{64}$/.test(finding.fingerprint) || finding.name !== rule.name || finding.severity !== rule.severity || finding.category !== rule.category || finding.remediation !== REMEDIATION_CATALOG[finding.ruleId as string]!.guidance || !['lifecycle','javascript','obfuscation','dependency','integrity'].includes(finding.evidenceCategory as string)) throw new Error('Base finding metadata does not match its registered rule.');
    if (finding.kind !== 'base' || ids.has(finding.fingerprint)) throw new Error('Invalid or duplicate base finding identity.');
    for (const key of ['name','description','severity','category','identity','evidence','remediation'] as const) string(finding[key], `base finding ${key}`);
    if (!['critical','high','medium','low'].includes(finding.severity as string)) throw new Error('Base finding severity is invalid.');
    if (finding.sourceIdentity !== undefined) string(finding.sourceIdentity, 'base finding source identity', MAX_REPORT_IDENTITY_CODE_UNITS);
    for (const key of ['packageInstanceIdentity','dependencyName','dependencySpecifier','dependencyType','installedPath'] as const) if (finding[key] !== undefined) string(finding[key], `base finding ${key}`, MAX_REPORT_IDENTITY_CODE_UNITS);
    if (finding.dependencyScope !== undefined && !['manifest','reachable-lockfile','unreachable-lockfile'].includes(finding.dependencyScope as string)) throw new Error('Base finding dependency scope is invalid.');
    if (finding.integrityStatus !== undefined && !['match','mismatch','missing-metadata','invalid-metadata','unsupported-algorithm','weak-algorithm','unsupported-syntax','conflicting-metadata','unverified'].includes(finding.integrityStatus as string)) throw new Error('Integrity status is invalid.');
    if (finding.location !== undefined) {
      const location = exactKeys(finding.location, ['line','column'], 'finding location');
      if (!Number.isSafeInteger(location.line) || (location.line as number) < 1 || !Number.isSafeInteger(location.column) || (location.column as number) < 0) throw new Error('Finding location is invalid.');
    }
    const computedFingerprint = baseFindingFingerprint({ evidenceIdentity: finding.identity as string, originalIdentity: finding.identity as string,
      evidenceKind: 'base-finding', category: finding.evidenceCategory as never, provenance: 'inspected-javascript', sourceIdentity: (finding.sourceIdentity as string | undefined) ?? 'unavailable',
      ...(finding.ruleId === undefined ? {} : { ruleId: finding.ruleId as string }),
      ...(finding.packageInstanceIdentity === undefined ? {} : { packageInstanceIdentity: finding.packageInstanceIdentity as string }),
      ...(finding.lifecycleScript === undefined ? {} : { lifecycleScript: finding.lifecycleScript as never }),
      ...(finding.location === undefined ? {} : { location: finding.location as { line: number; column: number } }),
      ...(finding.dependencyScope === undefined ? {} : { dependencyScope: finding.dependencyScope as never }),
      ...(finding.dependencyName === undefined ? {} : { dependencyName: finding.dependencyName as string }),
      ...(finding.dependencySpecifier === undefined ? {} : { dependencySpecifier: finding.dependencySpecifier as string }),
      ...(finding.dependencyType === undefined ? {} : { dependencyType: finding.dependencyType as never }),
      ...(finding.installedPath === undefined ? {} : { installedPath: finding.installedPath as string }),
      ...(finding.integrityStatus === undefined ? {} : { integrityStatus: finding.integrityStatus as never }),
    });
    if (computedFingerprint !== finding.fingerprint) throw new Error('Base finding fingerprint does not match its canonical identity material.');
    ids.add(finding.fingerprint); evidenceCount += 1;
  }
  const threatIds = new Set<string>();
  for (const item of threats) {
    const finding = exactKeys(item, ['fingerprint','kind','threatIdentity','ruleId','name','description','severity','packageIdentity','packageInstanceIdentity','dependencyScope','indicatorConfidence','packageAttributionConfidence','evidenceConfidence','confidenceExplanation','supportingEvidence','unverifiedRelationships','explanation','remediation'], 'threat');
    string(finding.fingerprint, 'threat fingerprint', 128); string(finding.ruleId, 'threat rule ID', 16);
    const threatRule = REPORT_RULE_REGISTRY[finding.ruleId as string];
    if (threatRule === undefined || threatRule.kind !== 'threat' || !/^threat-v1:[a-f0-9]{64}$/.test(finding.fingerprint) || finding.kind !== 'threat' || threatIds.has(finding.fingerprint)) throw new Error('Unknown or duplicate threat identity.');
    for (const key of ['threatIdentity','name','description','severity','packageIdentity','indicatorConfidence','packageAttributionConfidence','evidenceConfidence','confidenceExplanation','explanation','remediation'] as const) string(finding[key], `threat ${key}`);
    if (finding.name !== threatRule.name || finding.severity !== threatRule.severity || finding.remediation !== REMEDIATION_CATALOG[finding.ruleId as string]?.guidance || finding.category !== undefined) throw new Error('Threat metadata does not match its registered rule.');
    if (!['limited','moderate','strong'].includes(finding.indicatorConfidence as string) || !['limited','moderate','strong','unavailable'].includes(finding.packageAttributionConfidence as string) || !['limited','moderate','strong'].includes(finding.evidenceConfidence as string)) throw new Error('Threat confidence is invalid.');
    if (finding.dependencyScope !== undefined && !['manifest','reachable-lockfile','unreachable-lockfile'].includes(finding.dependencyScope as string)) throw new Error('Threat dependency scope is invalid.');
    if (!Array.isArray(finding.supportingEvidence)) throw new Error('Threat evidence references are invalid.');
    const supporting = finding.supportingEvidence as Array<Record<string, unknown>>;
    const computedThreatFingerprint = threatFingerprint({ ruleId: finding.ruleId as never, packageIdentity: finding.packageIdentity as string,
      ...(finding.packageInstanceIdentity === undefined ? {} : { packageInstanceIdentity: finding.packageInstanceIdentity as string }),
      ...(finding.dependencyScope === undefined ? {} : { dependencyScope: finding.dependencyScope as never }) } as never,
    supporting.map((ref) => ref.fingerprint as string));
    if (computedThreatFingerprint !== finding.fingerprint) throw new Error('Threat fingerprint does not match its canonical identity material.');
    threatIds.add(finding.fingerprint);
    evidenceCount += finding.supportingEvidence.length;
    for (const ref of finding.supportingEvidence) {
      const refRecord = exactKeys(ref, ['evidenceIdentity','originalIdentity','evidenceKind','ruleId','category','provenance','sourceIdentity','lifecycleScript','lifecycleCommand','location','dependencyName','dependencySpecifier','relatedReference','dependencyType','dependencyScope','installedPath','integrityStatus','evidenceSummary','packageInstanceIdentity','packageInstanceRelationship','fingerprint'], 'supporting evidence');
      if (typeof refRecord.fingerprint !== 'string') throw new Error('Threat evidence fingerprint is invalid.');
      if (!/^base-v1:[a-f0-9]{64}$/.test(refRecord.fingerprint)) throw new Error('Threat evidence fingerprint is malformed.');
      const { fingerprint: unusedFingerprint, ...identityMaterial } = refRecord;
      void unusedFingerprint;
      if (baseFindingFingerprint(identityMaterial as never) !== refRecord.fingerprint) throw new Error('Threat evidence reference fingerprint does not match its canonical identity material.');
      if (!ids.has(refRecord.fingerprint as string)) unresolvedEvidenceReferences.push(refRecord);
    }
  }
  // Reconcile the raw risk breakdown against the report's score-eligible base
  // findings. Unreachable lockfile findings remain reportable but are excluded.
  const eligibleCounts = new Map<string, number>();
  for (const item of bases) {
    const finding = item as Record<string, unknown>;
    if (finding.dependencyScope === 'unreachable-lockfile') continue;
    eligibleCounts.set(finding.ruleId as string, (eligibleCounts.get(finding.ruleId as string) ?? 0) + 1);
  }
  if (evidenceCount > MAX_REPORT_EVIDENCE_REFERENCES) throw new Error('Report evidence reference limit exceeded.');
  const risk = exactKeys(cloned.riskAssessment, ['originalFindingCount','uniqueFindingCount','rawWeightedScore','deduplicationAdjustment','correlationAdjustment','adjustedScore','finalScore','riskLevel','ruleBreakdown','explanations'], 'risk assessment');
  if (cloned.riskScoreStatus !== 'internally-consistent-unverified') throw new Error('Risk score provenance is unsupported.');
  if (!Number.isSafeInteger(risk.finalScore) || typeof risk.finalScore !== 'number' || risk.finalScore < 0 || risk.finalScore > 100 || risk.riskLevel !== classifyRiskScore(risk.finalScore)) throw new Error('Risk assessment is inconsistent.');
  for (const key of ['originalFindingCount','uniqueFindingCount','rawWeightedScore','adjustedScore'] as const) {
    if (typeof risk[key] !== 'number' || !Number.isSafeInteger(risk[key]) || risk[key] < 0) throw new Error(`Risk assessment ${key} is invalid.`);
  }
  for (const key of ['deduplicationAdjustment','correlationAdjustment'] as const) if (typeof risk[key] !== 'number' || !Number.isSafeInteger(risk[key])) throw new Error(`Risk assessment ${key} is invalid.`);
  if (!Array.isArray(risk.ruleBreakdown) || !Array.isArray(risk.explanations) || risk.ruleBreakdown.length > 26 || risk.explanations.length > 10_000) throw new Error('Risk assessment collections are invalid.');
  const breakdownIds = new Set<string>();
  for (const item of risk.ruleBreakdown) {
    const row = exactKeys(item, ['ruleId','findingCount','weightPerFinding','rawWeightedScore'], 'risk breakdown');
    if (typeof row.ruleId !== 'string' || REPORT_RULE_REGISTRY[row.ruleId]?.kind !== 'base' || breakdownIds.has(row.ruleId) ||
      !Number.isSafeInteger(row.findingCount) || (row.findingCount as number) < 0 || !Number.isSafeInteger(row.weightPerFinding) ||
      (row.weightPerFinding as number) < 0 || !Number.isSafeInteger(row.rawWeightedScore) || (row.rawWeightedScore as number) < 0 ||
      row.weightPerFinding !== RISK_WEIGHTS[row.ruleId as keyof typeof RISK_WEIGHTS] || row.rawWeightedScore !== (row.findingCount as number) * (row.weightPerFinding as number) || row.findingCount !== eligibleCounts.get(row.ruleId) ) throw new Error('Risk breakdown entry is invalid.');
    breakdownIds.add(row.ruleId);
  }
  for (const [ruleId, count] of eligibleCounts) if (count > 0 && !breakdownIds.has(ruleId)) throw new Error('Risk breakdown omits score-eligible findings.');
  const sumRaw = risk.ruleBreakdown.reduce((sum, item) => sum + (item as Record<string, number>).rawWeightedScore, 0);
  const sumCount = risk.ruleBreakdown.reduce((sum, item) => sum + (item as Record<string, number>).findingCount, 0);
  if (sumRaw !== risk.rawWeightedScore || sumCount !== risk.originalFindingCount || (risk.uniqueFindingCount as number) > (risk.originalFindingCount as number) ||
    risk.adjustedScore !== Math.max(0, (risk.rawWeightedScore as number) + (risk.deduplicationAdjustment as number) + (risk.correlationAdjustment as number)) ||
    risk.finalScore !== Math.min(100, risk.adjustedScore as number)) throw new Error('Risk assessment totals are inconsistent.');
  for (const item of risk.explanations) {
    const row = exactKeys(item, ['kind','ruleIds','groupCount','findingCount','scoreAdjustment','explanation'], 'risk explanation');
    if ((row.kind !== 'deduplication' && row.kind !== 'correlation') || !Array.isArray(row.ruleIds) || typeof row.explanation !== 'string' ||
      !Number.isSafeInteger(row.groupCount) || !Number.isSafeInteger(row.findingCount) || !Number.isSafeInteger(row.scoreAdjustment)) throw new Error('Risk explanation is invalid.');
  }
  const explainedDedup = (risk.explanations as Array<Record<string, unknown>>).filter((row) => row.kind === 'deduplication').reduce((sum, row) => sum + (row.scoreAdjustment as number), 0);
  const explainedCorrelation = (risk.explanations as Array<Record<string, unknown>>).filter((row) => row.kind === 'correlation').reduce((sum, row) => sum + (row.scoreAdjustment as number), 0);
  if (explainedDedup !== risk.deduplicationAdjustment || explainedCorrelation !== risk.correlationAdjustment) throw new Error('Risk adjustment explanations do not reconcile with score arithmetic.');
  if (typeof cloned.reportIdentity !== 'string' || !/^report-v1:[a-f0-9]{64}$/.test(cloned.reportIdentity)) throw new Error('Report identity is invalid.');
  for (const field of ['analyzedInputs','unverifiedRelationships','remediationGuidance','analysisLimitations'] as const) if (!Array.isArray(cloned[field])) throw new Error(`${field} must be an array.`);
  for (const field of ['analyzedInputs','unverifiedRelationships','remediationGuidance','analysisLimitations'] as const) {
    if ((cloned[field] as unknown[]).some((item) => typeof item !== 'string')) throw new Error(`${field} contains a non-text value.`);
  }
  string(cloned.executiveSummary, 'executive summary');
  const reachability = exactKeys(cloned.dependencyReachability, ['available','sourceObservations','unavailableReason'], 'dependency reachability');
  if (typeof reachability.available !== 'boolean' || !Array.isArray(reachability.sourceObservations) || reachability.sourceObservations.length > 100_000) throw new Error('Dependency reachability is invalid.');
  if (!reachability.available && reachability.sourceObservations.length > 0) throw new Error('Unavailable dependency reachability cannot contain observations.');
  if (reachability.unavailableReason !== undefined) string(reachability.unavailableReason, 'dependency reachability reason');
  for (const observation of reachability.sourceObservations) {
    const row = exactKeys(observation, ['packageName','sourceIdentity','scope','installedPath','observedVersion','expectedPolicyIdentity','observedSource','status'], 'dependency source observation');
    for (const key of ['packageName','sourceIdentity','scope','status'] as const) string(row[key], `dependency source ${key}`);
    if (!['manifest','reachable-lockfile','unreachable-lockfile','unverified'].includes(row.scope as string) || !['no-policy','compatible','incompatible','missing','malformed','unsupported'].includes(row.status as string)) throw new Error('Dependency source observation state is invalid.');
  }
  for (const reference of unresolvedEvidenceReferences) {
    const isExplicitClaim = reference.evidenceKind === 'context-policy' && (reference.provenance === 'caller-supplied-policy' || reference.provenance === 'caller-supplied-trusted-reference');
    const isObservedRecord = reference.evidenceKind === 'inspected-record' && (reachability.sourceObservations as Array<Record<string, unknown>>).some((raw) => {
      const observed = raw as Record<string, unknown>;
      return observed.sourceIdentity === reference.sourceIdentity && observed.scope === (reference.dependencyScope ?? 'unverified') &&
        (reference.dependencyName === undefined || observed.packageName === reference.dependencyName) &&
        (reference.installedPath === undefined || observed.installedPath === reference.installedPath);
    });
    if (!isExplicitClaim && !isObservedRecord) throw new Error('Threat evidence reference does not resolve to a base finding or represented source observation.');
  }
  const integrity = exactKeys(cloned.integrity, ['status','findingCount','results','limitation'], 'integrity');
  if ((integrity.status !== 'available' && integrity.status !== 'unavailable') || !Number.isSafeInteger(integrity.findingCount) || (integrity.findingCount as number) < 0 || (integrity.status === 'unavailable' && integrity.findingCount !== 0) || !Array.isArray(integrity.results)) throw new Error('Integrity summary is invalid.');
  if (integrity.results.length !== integrity.findingCount) throw new Error('Integrity result count is inconsistent.');
  if (integrity.findingCount !== bases.filter((item) => (item as Record<string, unknown>).category === 'integrity').length) throw new Error('Integrity summary does not reconcile with base findings.');
  for (const value of integrity.results) {
    const entry = exactKeys(value, ['identity','verificationStatus','ruleId'], 'integrity result');
    string(entry.identity, 'integrity result identity', MAX_REPORT_IDENTITY_CODE_UNITS); string(entry.ruleId, 'integrity result rule ID', 16);
    if (!['match','mismatch','missing-metadata','invalid-metadata','unsupported-algorithm','weak-algorithm','unsupported-syntax','conflicting-metadata','unverified'].includes(entry.verificationStatus as string)) throw new Error('Integrity result state is invalid.');
  }
  if (integrity.limitation !== undefined) string(integrity.limitation, 'integrity limitation');
  if (risk.originalFindingCount !== sumCount || (risk.ruleBreakdown as Array<Record<string, unknown>>).some((row) => !Number.isSafeInteger(row.findingCount))) throw new Error('Risk finding count does not reconcile.');
  return cloned as unknown as CanonicalReport;
}
