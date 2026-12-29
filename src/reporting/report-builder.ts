import { createHash } from 'node:crypto';
import { dirname, isAbsolute, relative, win32 } from 'node:path';
import type { ThreatContextRun } from '../threats/threat-context-analyzer.js';
import { baseFindingFingerprint, threatFingerprint } from './fingerprints.js';
import { REMEDIATION_CATALOG } from './remediation-catalog.js';
import { validateCanonicalReport } from './report-validation.js';
import { REPORT_SCHEMA_VERSION, type CanonicalFinding, type CanonicalReport, type CanonicalThreat } from './report.types.js';
import { REPORT_RULE_REGISTRY, REPORT_RULE_SET_ID } from './rule-registry.js';
import { MAX_REPORT_BASE_FINDINGS, MAX_REPORT_EVIDENCE_REFERENCES, MAX_REPORT_THREATS } from './report-limits.js';

function assertOrdinaryTree(value: unknown, label: string): void {
  const stack: Array<{ value: unknown; depth: number }> = [{ value, depth: 0 }];
  let work = 0;
  while (stack.length > 0) {
    const current = stack.pop()!; work += 1;
    if (work > 500_000 || current.depth > 32) throw new Error(`${label} exceeds the report input validation budget.`);
    const item = current.value;
    if (item === null || typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean' || item === undefined) continue;
    if (typeof item !== 'object') throw new Error(`${label} contains an unsupported value.`);
    if (Array.isArray(item)) {
      if (Object.getPrototypeOf(item) !== Array.prototype || item.length > 100_000 || Reflect.ownKeys(item).length !== item.length + 1) throw new Error(`${label} arrays must be standard dense arrays.`);
      for (let index = 0; index < item.length; index += 1) {
        const descriptor = Object.getOwnPropertyDescriptor(item, String(index));
        if (descriptor === undefined || !('value' in descriptor)) throw new Error(`${label} arrays cannot contain accessors or holes.`);
        stack.push({ value: descriptor.value, depth: current.depth + 1 });
      }
      continue;
    }
    if (Object.getPrototypeOf(item) !== Object.prototype) throw new Error(`${label} records must be ordinary objects.`);
    for (const key of Reflect.ownKeys(item)) {
      if (typeof key !== 'string') throw new Error(`${label} cannot contain symbol keys.`);
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (descriptor === undefined || !('value' in descriptor)) throw new Error(`${label} cannot contain accessors.`);
      stack.push({ value: descriptor.value, depth: current.depth + 1 });
    }
  }
}

function safeIdentity(value: string): string { return value; }
function safeSourceIdentity(value: string, run: ThreatContextRun): string {
  if (isAbsolute(value)) {
    const candidate = relative(dirname(run.contextPath), value);
    if (candidate.length > 0 && candidate !== '..' && !candidate.startsWith('..' + (process.platform === 'win32' ? '\\' : '/')) && !isAbsolute(candidate)) return candidate;
  }
  if (win32.isAbsolute(value)) return value;
  return value;
}
function inputIds(run: ThreatContextRun): string[] {
  const values = [run.context.packageJson, ...(run.context.packageLock === undefined ? [] : [run.context.packageLock]),
    ...run.context.javascriptFiles.map((item) => item.path), ...(run.context.artifact === undefined ? [] : [run.context.artifact.path])];
  return [...new Set(values.map(safeIdentity))].sort();
}
export function buildCanonicalReport(run: ThreatContextRun): CanonicalReport {
  if (run === null || typeof run !== 'object' || Object.getPrototypeOf(run) !== Object.prototype) throw new Error('Threat analysis result must be an ordinary record.');
  for (const key of ['context','contextPath','analyzedInputs','inputContentIdentities','dependencyAnalysis','result']) {
    const descriptor = Object.getOwnPropertyDescriptor(run, key);
    if (descriptor === undefined || !('value' in descriptor)) throw new Error('Threat analysis result is missing ordinary data properties.');
  }
  assertOrdinaryTree(run.context, 'Threat context');
  assertOrdinaryTree(run.analyzedInputs, 'Analyzed input identities');
  assertOrdinaryTree(run.inputContentIdentities, 'Input content identities');
  if (!Array.isArray(run.inputContentIdentities) || run.inputContentIdentities.length > 35 || run.inputContentIdentities.some((item) => item === null || typeof item !== 'object' || typeof item.identity !== 'string' || typeof item.digest !== 'string' || !/^[a-f0-9]{64}$/.test(item.digest)) || new Set(run.inputContentIdentities.map((item) => item.identity)).size !== run.inputContentIdentities.length) throw new Error('Input content identity data is invalid.');
  assertOrdinaryTree(run.result, 'Threat analysis result');
  if (run.dependencyAnalysis === null || typeof run.dependencyAnalysis !== 'object' || Object.getPrototypeOf(run.dependencyAnalysis) !== Object.prototype) throw new Error('Dependency analysis result must be an ordinary record.');
  const manifestDescriptor = Object.getOwnPropertyDescriptor(run.dependencyAnalysis, 'manifest');
  const graphDescriptor = Object.getOwnPropertyDescriptor(run.dependencyAnalysis, 'graph');
  if (manifestDescriptor === undefined || !('value' in manifestDescriptor) || (graphDescriptor !== undefined && !('value' in graphDescriptor))) throw new Error('Dependency analysis result contains an accessor or missing field.');
  assertOrdinaryTree(run.dependencyAnalysis.manifest, 'Dependency manifest');
  const result = run.result;
  if (result.baseFindings.length > MAX_REPORT_BASE_FINDINGS || result.threats.length > MAX_REPORT_THREATS) throw new Error('Report finding limit exceeded.');
  const refCount = result.baseFindings.length + result.threats.reduce((sum, item) => sum + item.supportingEvidence.length, 0);
  if (refCount > MAX_REPORT_EVIDENCE_REFERENCES) throw new Error('Report evidence reference limit exceeded.');
  const fingerprints = new Map(result.baseFindings.map((item) => [item.evidenceIdentity,
    baseFindingFingerprint({ ...item, sourceIdentity: safeSourceIdentity(item.sourceIdentity, run) })]));
  const baseFindings: CanonicalFinding[] = result.baseFindings.map((item) => {
    const ruleId = item.ruleId ?? 'UNKNOWN';
    const catalog = REMEDIATION_CATALOG[ruleId];
    const rule = REPORT_RULE_REGISTRY[ruleId];
    if (catalog === undefined || rule === undefined || rule.kind !== 'base') throw new Error(`Unknown base rule in report input: ${ruleId}`);
    const sourceIdentity = item.sourceIdentity.length === 0 ? undefined : safeSourceIdentity(item.sourceIdentity, run);
    return {
      fingerprint: baseFindingFingerprint({ ...item, sourceIdentity: sourceIdentity ?? '' }), kind: 'base' as const, ruleId, name: catalog.title,
      description: item.evidenceSummary ?? rule.description, severity: rule.severity,
      category: rule.category, evidenceCategory: item.category, identity: safeIdentity(item.originalIdentity),
      ...(item.packageInstanceIdentity === undefined ? {} : { packageInstanceIdentity: item.packageInstanceIdentity }),
      ...(sourceIdentity === undefined ? {} : { sourceIdentity }),
      ...(item.lifecycleScript === undefined ? {} : { lifecycleScript: item.lifecycleScript }),
      ...(item.location === undefined ? {} : { location: item.location }),
      ...(item.dependencyScope === undefined ? {} : { dependencyScope: item.dependencyScope }),
      ...(item.dependencyName === undefined ? {} : { dependencyName: item.dependencyName }),
      ...(item.dependencySpecifier === undefined ? {} : { dependencySpecifier: item.dependencySpecifier }),
      ...(item.dependencyType === undefined ? {} : { dependencyType: item.dependencyType }),
      ...(item.installedPath === undefined ? {} : { installedPath: item.installedPath }),
      ...(item.integrityStatus === undefined ? {} : { integrityStatus: item.integrityStatus }),
      evidence: item.evidenceSummary ?? `${item.evidenceKind}; ${item.provenance}`, remediation: catalog.guidance,
    };
  }).sort((a,b) => a.fingerprint.localeCompare(b.fingerprint));
  const threats: CanonicalThreat[] = result.threats.map((item) => {
    const refs = item.supportingEvidence.map((evidence) => {
      const sourceIdentity = safeSourceIdentity(evidence.sourceIdentity, run);
      return { ...evidence, evidenceIdentity: safeIdentity(evidence.evidenceIdentity), originalIdentity: safeIdentity(evidence.originalIdentity), sourceIdentity,
        fingerprint: fingerprints.get(evidence.evidenceIdentity) ?? baseFindingFingerprint({ ...evidence, sourceIdentity }),
      };
    }).sort((a,b) => a.fingerprint.localeCompare(b.fingerprint));
    const catalog = REMEDIATION_CATALOG[item.ruleId];
    if (catalog === undefined) throw new Error(`Unknown threat rule in report input: ${item.ruleId}`);
    return { ...item, threatIdentity: safeIdentity(item.threatIdentity), packageIdentity: safeIdentity(item.packageIdentity),
      unverifiedRelationships: [...item.unverifiedRelationships].sort(),
      supportingEvidence: refs, fingerprint: threatFingerprint(item, refs.map((ref) => ref.fingerprint)), kind: 'threat' as const, remediation: catalog.guidance };
  }).sort((a,b) => a.fingerprint.localeCompare(b.fingerprint));
  const analyzedInputs = inputIds(run);
  const context = run.context;
  const configuration = {
    mode: 'supply-chain-threats', package: { name: context.packageIdentity.name, version: context.packageIdentity.version ?? null },
    inputs: analyzedInputs,
    javascript: context.javascriptFiles.map((item) => ({ path: safeIdentity(item.path), sourceType: item.sourceType ?? null, packageInstanceId: item.packageInstanceId ?? null })).sort((a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    lifecycle: context.lifecycleAssociations.map((item) => ({ scriptName: item.scriptName, filePath: safeIdentity(item.filePath), packageInstanceId: item.packageInstanceId ?? null })).sort((a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    instances: context.packageInstances.map((item) => ({ id: item.id, packageName: item.packageName, version: item.version ?? null, installedPath: item.installedPath })).sort((a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    trusted: context.trustedPackageIdentities.map((item) => ({ packageName: item.packageName, version: item.version ?? null })).sort((a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    registries: context.expectedRegistryPolicies.map((item) => ({ kind: item.kind, selector: item.selector, registryHosts: [...item.registryHosts].map((host) => host.toLowerCase().replace(/\.$/, '')).sort() })).sort((a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
    artifact: context.artifact === undefined ? null : { path: safeIdentity(context.artifact.path), lockfilePackagePath: context.artifact.lockfilePackagePath ?? null, packageInstanceId: context.artifact.packageInstanceId ?? null, expectedIntegrity: context.artifact.expectedIntegrity ?? null },
  };
  const configurationIdentity = `scope-v1:${createHash('sha256').update(JSON.stringify(configuration), 'utf8').digest('hex')}`;
  const contentIdentity = `content-v1:${createHash('sha256').update(JSON.stringify([...run.inputContentIdentities].map((item) => [item.identity, item.digest]).sort((a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b)))), 'utf8').digest('hex')}`;
  const availableAnalyzers = ['lifecycle','javascript','obfuscation','dependency','integrity','threat-correlation'].sort();
  const observed = run.dependencyAnalysis.manifest.name === undefined ? null : `${run.dependencyAnalysis.manifest.name}${run.dependencyAnalysis.manifest.version === undefined ? '' : `@${run.dependencyAnalysis.manifest.version}`}`;
  const limitations = [...result.completenessReasons, ...result.identityConsistency.reasons,
    'Heuristic indicators do not confirm malicious behavior.', 'Caller-supplied identities, policies and associations are claims.',
    'Heuristic redaction cannot guarantee removal of every sensitive value.', 'A valid fingerprint is an identity aid, not proof of report authenticity.'];
  const report: CanonicalReport = {
    schemaVersion: REPORT_SCHEMA_VERSION, tool: { name: 'NPM Sentinel', version: '0.9.0' },
    reportIdentity: `report-v1:${createHash('sha256').update(JSON.stringify([result.packageIdentity, configurationIdentity, contentIdentity, REPORT_RULE_SET_ID, analyzedInputs, result.analysisCompleteness, baseFindings.map((item) => item.fingerprint), threats.map((item) => item.fingerprint)])).digest('hex')}`,
    analysisMode: 'supply-chain-threats', scope: { packageIdentity: safeIdentity(result.packageIdentity), completeness: result.analysisCompleteness, reasons: [...result.completenessReasons].sort(), configurationIdentity, contentIdentity, availableAnalyzers, ruleSetIdentity: REPORT_RULE_SET_ID },
    packageIdentities: { claimed: run.context.packageIdentity.name + (run.context.packageIdentity.version === undefined ? '' : `@${run.context.packageIdentity.version}`), observed, identityConsistency: result.identityConsistency.status,
      installedInstances: run.context.packageInstances.map((item) => ({ identity: item.id, packageName: item.packageName, version: item.version ?? null, installedPath: item.installedPath, provenance: 'caller-claimed' as const })).sort((a,b) => a.identity.localeCompare(b.identity)) },
    analyzedInputs, baseFindings, dependencyReachability: { available: run.dependencyAnalysis.graph !== undefined,
      sourceObservations: result.dependencySourceObservations.map((item) => ({ ...item, sourceIdentity: safeSourceIdentity(item.sourceIdentity, run) })) },
    integrity: { status: result.baseFindings.some((item) => item.category === 'integrity') ? 'available' : 'unavailable',
      findingCount: result.baseFindings.filter((item) => item.category === 'integrity').length,
      results: result.baseFindings.filter((item) => item.category === 'integrity' && item.integrityStatus !== undefined).map((item) => ({ identity: item.originalIdentity, verificationStatus: item.integrityStatus!, ruleId: item.ruleId ?? 'INT-004' })).sort((a,b) => a.identity.localeCompare(b.identity)),
      ...(result.baseFindings.some((item) => item.category === 'integrity') ? {} : { limitation: 'No integrity result was available in this analysis.' }) },
    threats, unverifiedRelationships: [...result.unverifiedRelationships].sort(), riskAssessment: result.riskAssessment, riskScoreStatus: 'internally-consistent-unverified',
    executiveSummary: `${baseFindings.length} base finding(s), ${threats.length} correlated threat pattern(s); risk score ${result.riskAssessment.finalScore}/100. Malware verdict remains Unknown.`,
    remediationGuidance: [...new Set([...baseFindings.map((item) => item.remediation), ...threats.map((item) => item.remediation)])].sort(),
    analysisLimitations: [...new Set(limitations)].sort(), malwareVerdict: 'Unknown',
  };
  return validateCanonicalReport(report);
}
