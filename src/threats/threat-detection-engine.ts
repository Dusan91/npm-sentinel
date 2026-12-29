import { assessRisk } from '../risk/risk-scoring-engine.js';
import { normalizeThreatEvidence } from './evidence-normalizer.js';
import { validateThreatContext } from './analysis-context.js';
import { correlateThreats, MAX_THREAT_OUTPUT_TEXT } from './threat-correlator.js';
import type { DependencyAnalysisResult } from '../dependencies/dependency.types.js';
import type { ThreatAnalysisContext, ThreatAnalysisResult, ThreatAnalyzerFindings } from './threat.types.js';
import type { ThreatDependencySourceObservation } from './threat.types.js';

interface DependencyCompletenessSummary {
  readonly status: 'complete' | 'partial';
  readonly unresolvedCount: number;
  readonly unreachableFindingCount: number;
  readonly manifestName?: string;
  readonly manifestVersion?: string;
  readonly rootIdentityStatus?: 'matched' | 'mismatched' | 'unchecked';
  readonly lockfilePresent: boolean;
}

function readOwnData(record: object, key: string, label: string, optional = false): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined) {
    if (optional) return undefined;
    throw new Error(`${label} is missing ${key}.`);
  }
  if (!Object.prototype.hasOwnProperty.call(descriptor, 'value')) throw new Error(`${label} ${key} must be an own data property.`);
  return descriptor.value;
}

function ordinaryRecord(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(`${label} must be an ordinary data object.`);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw new Error(`${label} must be an ordinary data object.`);
  if (Object.getOwnPropertySymbols(value).length > 0 || Object.getOwnPropertyNames(value).length > 64) throw new Error(`${label} has unsupported properties.`);
  for (const key of Object.getOwnPropertyNames(value)) readOwnData(value, key, label);
  return value as Record<string, unknown>;
}

function ownValue(value: object, key: string): unknown {
  return Object.getOwnPropertyDescriptor(value, key)?.value;
}

function uniqueRiskFindings(values: readonly unknown[], category: 'lifecycle' | 'javascript' | 'obfuscation' | 'dependency' | 'integrity'): readonly unknown[] {
  const seen = new Set<string>();
  const result: unknown[] = [];
  for (const raw of values) {
    const item = raw as Record<string, unknown>;
    const common = ['ruleId', 'name', 'description', 'severity', 'category'].map((key) => ownValue(item, key));
    let detail: unknown[];
    if (category === 'lifecycle') detail = ['lifecycleScript', 'command', 'matchedText'].map((key) => ownValue(item, key));
    else if (category === 'javascript' || category === 'obfuscation') {
      const location = ownValue(item, 'location');
      const line = typeof location === 'object' && location !== null ? ownValue(location, 'line') : undefined;
      const column = typeof location === 'object' && location !== null ? ownValue(location, 'column') : undefined;
      detail = [ownValue(item, 'filePath'), ownValue(item, 'nodeType'), line, column, ownValue(item, 'matchedSource'),
        ...(category === 'obfuscation' ? [ownValue(item, 'evidence')] : [])];
    } else if (category === 'dependency') {
      detail = ['dependencyName', 'specifier', 'dependencyType', 'sourceIdentity', 'installedPath', 'resolved', 'relatedReference', 'scope']
        .map((key) => ownValue(item, key));
    } else {
      detail = ['artifactIdentity', 'expectedMetadataIdentity', 'verificationStatus', 'algorithm', 'expectedDigest', 'actualDigest']
        .map((key) => ownValue(item, key));
      const conflicts = ownValue(item, 'conflictEvidence');
      if (Array.isArray(conflicts) && Object.getPrototypeOf(conflicts) === Array.prototype) {
        const parts: unknown[] = [];
        for (let index = 0; index < conflicts.length; index += 1) {
          const descriptor = Object.getOwnPropertyDescriptor(conflicts, String(index));
          const entry = descriptor !== undefined && Object.prototype.hasOwnProperty.call(descriptor, 'value') ? descriptor.value : undefined;
          if (typeof entry === 'object' && entry !== null) {
            const rawSources = ownValue(entry, 'sourceIdentities');
            const sources: unknown[] = [];
            if (Array.isArray(rawSources) && Object.getPrototypeOf(rawSources) === Array.prototype && rawSources.length <= 64) {
              for (let sourceIndex = 0; sourceIndex < rawSources.length; sourceIndex += 1) {
                const sourceDescriptor = Object.getOwnPropertyDescriptor(rawSources, String(sourceIndex));
                sources.push(sourceDescriptor !== undefined && Object.prototype.hasOwnProperty.call(sourceDescriptor, 'value')
                  ? sourceDescriptor.value : null);
              }
            }
            parts.push([ownValue(entry, 'algorithm'), sources]);
          } else parts.push(null);
        }
        detail.push(parts);
      } else detail.push(conflicts === undefined ? undefined : 'invalid-conflict-evidence');
    }
    const key = JSON.stringify([common, detail]);
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(raw);
  }
  return result;
}

function denseDataArray(value: unknown, label: string, maximum: number): unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > maximum ||
      Object.getOwnPropertySymbols(value).length > 0 || Object.getOwnPropertyNames(value).length !== value.length + 1) {
    throw new Error(`${label} must be a bounded dense standard array.`);
  }
  const result: unknown[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) throw new Error(`${label} entries must be data properties.`);
    result.push(descriptor.value);
  }
  return result;
}

function selectedRegistryPolicy(context: ThreatAnalysisContext, packageName: string) {
  const name = packageName.toLowerCase();
  const exact = context.expectedRegistryPolicies.find((policy) => policy.kind === 'package' && policy.selector.toLowerCase() === name);
  if (exact !== undefined) return exact;
  const slash = name.indexOf('/');
  return name.startsWith('@') && slash > 0
    ? context.expectedRegistryPolicies.find((policy) => policy.kind === 'scope' && policy.selector.toLowerCase() === name.slice(0, slash))
    : undefined;
}

function dependencySourceObservations(context: ThreatAnalysisContext, analysis: DependencyAnalysisResult | undefined): readonly ThreatDependencySourceObservation[] {
  if (analysis === undefined) return [];
  const analysisRecord = ordinaryRecord(analysis, 'Threat dependency analysis');
  const manifestRecord = ordinaryRecord(readOwnData(analysisRecord, 'manifest', 'Threat dependency analysis'), 'Threat dependency manifest');
  const observations: ThreatDependencySourceObservation[] = [];
  let textLength = 0;
  const add = (observation: ThreatDependencySourceObservation): void => {
    textLength += observation.packageName.length + observation.sourceIdentity.length + (observation.installedPath?.length ?? 0) +
      (observation.observedVersion?.length ?? 0) +
      (observation.expectedPolicyIdentity?.length ?? 0) + (observation.observedSource?.length ?? 0);
    if (textLength > MAX_THREAT_OUTPUT_TEXT) throw new Error(`Threat source observation text exceeds ${MAX_THREAT_OUTPUT_TEXT} UTF-16 code units.`);
    observations.push(observation);
  };
  const declarationArray = denseDataArray(readOwnData(manifestRecord, 'declarations', 'Threat dependency manifest'), 'Threat dependency declarations', 20_000);
  for (const raw of declarationArray) {
    const declaration = ordinaryRecord(raw, 'Threat dependency declaration');
    const name = readOwnData(declaration, 'name', 'Threat dependency declaration');
    const specifier = readOwnData(declaration, 'specifier', 'Threat dependency declaration');
    const sourceIdentity = readOwnData(declaration, 'sourceIdentity', 'Threat dependency declaration');
    if (typeof name !== 'string' || name.length > 214 || typeof specifier !== 'string' || specifier.length > 4_096 ||
        typeof sourceIdentity !== 'string' || sourceIdentity.length > 4_096) throw new Error('Threat dependency declaration source data is invalid.');
    const policy = selectedRegistryPolicy(context, name);
    let status: ThreatDependencySourceObservation['status'] = 'no-policy';
    if (policy !== undefined) {
      status = /^(?:git\+|git:|github:|gitlab:|bitbucket:|file:|link:|workspace:|https?:\/\/|\.\.?\/|\/)/i.test(specifier) ? 'incompatible' : 'missing';
    }
    add({ packageName: name, sourceIdentity, scope: 'manifest', ...(policy === undefined ? {} : { expectedPolicyIdentity: `${policy.kind}:${policy.selector}` }), status });
  }
  const lockValue = readOwnData(analysisRecord, 'lockfile', 'Threat dependency analysis', true);
  const lock = lockValue === undefined ? undefined : ordinaryRecord(lockValue, 'Threat parsed lockfile');
  if (lock !== undefined) {
    const lockSource = readOwnData(lock, 'sourceIdentity', 'Threat parsed lockfile');
    if (typeof lockSource !== 'string' || lockSource.length > 4_096) throw new Error('Threat lockfile source identity is invalid.');
    const records = denseDataArray(readOwnData(lock, 'packages', 'Threat parsed lockfile'), 'Threat lockfile records', 99_999);
    const graphValue = readOwnData(analysisRecord, 'graph', 'Threat dependency analysis', true);
    const graph = graphValue === undefined ? undefined : ordinaryRecord(graphValue, 'Threat dependency graph');
    let reachable: Set<string> | undefined;
    if (graph !== undefined) {
      const reachableSet = readOwnData(graph, 'reachableInstalledPaths', 'Threat dependency graph');
      if (!(reachableSet instanceof Set) || Object.getPrototypeOf(reachableSet) !== Set.prototype || reachableSet.size > 100_000) {
        throw new Error('Threat reachable package paths are invalid.');
      }
      reachable = reachableSet;
    }
    for (const raw of records) {
      const record = ordinaryRecord(raw, 'Threat lockfile record');
      const path = readOwnData(record, 'installedPath', 'Threat lockfile record');
      const recordName = readOwnData(record, 'name', 'Threat lockfile record', true);
      const recordVersion = readOwnData(record, 'version', 'Threat lockfile record', true);
      const resolved = readOwnData(record, 'resolved', 'Threat lockfile record', true);
      if (typeof path !== 'string' || path.length > 4_096 || (recordName !== undefined && (typeof recordName !== 'string' || recordName.length > 214)) ||
          (recordVersion !== undefined && (typeof recordVersion !== 'string' || recordVersion.length > 4_096)) ||
          (resolved !== undefined && (typeof resolved !== 'string' || resolved.length > 4_096))) throw new Error('Threat lockfile source data is invalid.');
      const packageName = recordName ?? path.split('/').at(-1) ?? path;
      const policy = selectedRegistryPolicy(context, packageName);
      let status: ThreatDependencySourceObservation['status'];
      if (resolved === undefined) status = 'missing';
      else {
        try {
          const parsed = new URL(resolved);
          if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') status = 'unsupported';
          else if (parsed.hostname.length === 0) status = 'malformed';
          else if (policy === undefined) status = 'no-policy';
          else status = policy.registryHosts.includes(parsed.hostname.toLowerCase()) ? 'compatible' : 'incompatible';
        } catch { status = 'malformed'; }
      }
      add({ packageName, sourceIdentity: lockSource, scope: reachable === undefined ? 'unverified'
        : Set.prototype.has.call(reachable, path) ? 'reachable-lockfile' : 'unreachable-lockfile', installedPath: path,
        ...(typeof recordVersion === 'string' ? { observedVersion: recordVersion } : {}),
        ...(policy === undefined ? {} : { expectedPolicyIdentity: `${policy.kind}:${policy.selector}` }),
        ...(resolved === undefined ? {} : { observedSource: resolved }), status });
    }
  }
  return observations.sort((left, right) => {
    const a = JSON.stringify([left.scope, left.packageName, left.installedPath ?? '', left.sourceIdentity, left.status]);
    const b = JSON.stringify([right.scope, right.packageName, right.installedPath ?? '', right.sourceIdentity, right.status]);
    return a < b ? -1 : a > b ? 1 : 0;
  });
}

function dependencySummary(value: DependencyAnalysisResult | undefined): DependencyCompletenessSummary | undefined {
  if (value === undefined) return undefined;
  const result = ordinaryRecord(value, 'Threat dependency analysis result');
  const manifest = ordinaryRecord(readOwnData(result, 'manifest', 'Threat dependency analysis result'), 'Threat dependency manifest');
  const manifestName = readOwnData(manifest, 'name', 'Threat dependency manifest', true);
  const manifestVersion = readOwnData(manifest, 'version', 'Threat dependency manifest', true);
  if ((manifestName !== undefined && (typeof manifestName !== 'string' || manifestName.length > 214)) ||
      (manifestVersion !== undefined && (typeof manifestVersion !== 'string' || manifestVersion.length > 4_096))) {
    throw new Error('Threat dependency manifest identity is invalid.');
  }
  const status = readOwnData(result, 'analysisCompleteness', 'Threat dependency analysis result');
  if (status !== 'complete' && status !== 'partial') throw new Error('Threat dependency analysis completeness is invalid.');
  const graphValue = readOwnData(result, 'graph', 'Threat dependency analysis result', true);
  const lockfilePresent = readOwnData(result, 'lockfile', 'Threat dependency analysis result', true) !== undefined;
  let unresolvedCount = 0;
  if (graphValue !== undefined) {
    const graph = ordinaryRecord(graphValue, 'Threat dependency graph');
    const unresolved = readOwnData(graph, 'unresolvedCount', 'Threat dependency graph');
    if (!Number.isSafeInteger(unresolved) || (unresolved as number) < 0) throw new Error('Threat dependency unresolved count is invalid.');
    unresolvedCount = unresolved as number;
  }
  const unreachable = readOwnData(result, 'unreachableFindings', 'Threat dependency analysis result');
  if (!Array.isArray(unreachable) || Object.getPrototypeOf(unreachable) !== Array.prototype ||
    Object.getOwnPropertySymbols(unreachable).length > 0 || Object.getOwnPropertyNames(unreachable).length !== unreachable.length + 1) {
    throw new Error('Threat dependency unreachable findings must be a dense standard array.');
  }
  const rootRaw = readOwnData(result, 'rootIdentity', 'Threat dependency analysis result', true);
  let rootIdentityStatus: DependencyCompletenessSummary['rootIdentityStatus'];
  if (rootRaw !== undefined) {
    const root = ordinaryRecord(rootRaw, 'Threat lockfile root identity');
    const rootStatus = readOwnData(root, 'status', 'Threat lockfile root identity');
    if (rootStatus !== 'matched' && rootStatus !== 'mismatched' && rootStatus !== 'unchecked') throw new Error('Threat lockfile root identity status is invalid.');
    rootIdentityStatus = rootStatus;
  }
  return { status, unresolvedCount, unreachableFindingCount: unreachable.length,
    lockfilePresent,
    ...(typeof manifestName === 'string' ? { manifestName } : {}), ...(typeof manifestVersion === 'string' ? { manifestVersion } : {}),
    ...(rootIdentityStatus === undefined ? {} : { rootIdentityStatus }) };
}

/** Correlates existing findings without changing the base Risk Score. */
export function analyzeThreats(
  contextValue: unknown,
  findings: ThreatAnalyzerFindings,
  dependencyAnalysis?: DependencyAnalysisResult,
): ThreatAnalysisResult {
  const context: ThreatAnalysisContext = validateThreatContext(contextValue);
  const dependencyStatus = dependencySummary(dependencyAnalysis);
  const baseFindings = normalizeThreatEvidence(context, findings);
  const sourceObservations = dependencySourceObservations(context, dependencyAnalysis);
  const identityContradiction = dependencyStatus !== undefined &&
    ((dependencyStatus.manifestName !== undefined && dependencyStatus.manifestName !== context.packageIdentity.name) ||
      (context.packageIdentity.version !== undefined && dependencyStatus.manifestVersion !== undefined &&
       dependencyStatus.manifestVersion !== context.packageIdentity.version) || dependencyStatus.rootIdentityStatus === 'mismatched' ||
      context.packageInstances.some((claim) => {
        const observation = sourceObservations.find((item) => item.installedPath === claim.installedPath);
        return observation !== undefined && ((observation.packageName !== claim.packageName) ||
          (claim.version !== undefined && observation.observedVersion !== undefined && claim.version !== observation.observedVersion));
      }));
  let outputText = sourceObservations.reduce((total, item) => total + item.packageName.length + item.sourceIdentity.length +
    (item.installedPath?.length ?? 0) + (item.expectedPolicyIdentity?.length ?? 0) + (item.observedSource?.length ?? 0) + item.status.length + item.scope.length, 0) +
    baseFindings.reduce((total, item) => total + [item.evidenceIdentity, item.originalIdentity, item.ruleId ?? '', item.category,
    item.provenance, item.sourceIdentity, item.lifecycleScript ?? '', item.lifecycleCommand ?? '', item.dependencyName ?? '',
    item.dependencySpecifier ?? '', item.relatedReference ?? '', item.dependencyType ?? '', item.dependencyScope ?? '', item.installedPath ?? '',
    item.integrityStatus ?? '', item.evidenceSummary ?? '', item.packageInstanceIdentity ?? '', item.packageInstanceRelationship ?? '']
    .reduce((sum, value) => sum + value.length, 0), 0);
  if (outputText > MAX_THREAT_OUTPUT_TEXT) throw new Error(`Threat cumulative output text exceeds ${MAX_THREAT_OUTPUT_TEXT} UTF-16 code units.`);
  const threats = correlateThreats({ context, evidence: baseFindings, lifecycleScripts: findings.lifecycleScripts,
    ...(dependencyAnalysis === undefined ? {} : { dependencyAnalysis }), identityContradiction, outputTextBudget: MAX_THREAT_OUTPUT_TEXT - outputText });
  for (const threat of threats) {
    outputText += threat.name.length + threat.description.length + threat.explanation.length + threat.packageIdentity.length +
      threat.confidenceExplanation.length + threat.unverifiedRelationships.reduce((sum, relationship) => sum + relationship.length, 0);
    if (outputText > MAX_THREAT_OUTPUT_TEXT) throw new Error(`Threat cumulative output text exceeds ${MAX_THREAT_OUTPUT_TEXT} UTF-16 code units.`);
  }
  const riskAssessment = assessRisk({
    lifecycleFindings: uniqueRiskFindings(findings.lifecycleFindings, 'lifecycle') as Parameters<typeof assessRisk>[0]['lifecycleFindings'],
    javascriptFindings: uniqueRiskFindings(findings.javascriptFindings, 'javascript') as Parameters<typeof assessRisk>[0]['javascriptFindings'],
    obfuscationFindings: uniqueRiskFindings(findings.obfuscationFindings, 'obfuscation') as Parameters<typeof assessRisk>[0]['obfuscationFindings'],
    dependencyFindings: uniqueRiskFindings(findings.activeDependencyFindings, 'dependency') as NonNullable<Parameters<typeof assessRisk>[0]['dependencyFindings']>,
    integrityFindings: uniqueRiskFindings(findings.integrityFindings, 'integrity') as NonNullable<Parameters<typeof assessRisk>[0]['integrityFindings']>,
  });
  const baseFindingSummary = {
    lifecycle: baseFindings.filter((item) => item.category === 'lifecycle').length,
    javascript: baseFindings.filter((item) => item.category === 'javascript').length,
    obfuscation: baseFindings.filter((item) => item.category === 'obfuscation').length,
    dependency: baseFindings.filter((item) => item.category === 'dependency').length,
    integrity: baseFindings.filter((item) => item.category === 'integrity').length,
  } as const;
  const completenessReasons: string[] = [];
  if (dependencyStatus === undefined || dependencyStatus.status === 'partial') completenessReasons.push('Dependency graph analysis was unavailable or partial.');
  if (dependencyStatus?.unresolvedCount) completenessReasons.push(`${dependencyStatus.unresolvedCount} dependency graph relationship(s) were unresolved.`);
  if (dependencyStatus?.unreachableFindingCount) completenessReasons.push('Unreachable lockfile records were analyzed separately and are not evidence of active dependency use.');
  if (context.lifecycleAssociations.length > 0) completenessReasons.push('Lifecycle script-to-file mappings are caller-declared and unverified.');
  if (context.javascriptFiles.some((item) => item.packageInstanceId !== undefined) || context.artifact?.packageInstanceId !== undefined) {
    completenessReasons.push('Caller-declared package-instance associations are not independently verified.');
  }
  if (context.expectedRegistryPolicies.length > 0) completenessReasons.push('Expected registry policies are caller-provided claims; registry precedence and package ownership are not inferred.');
  if (context.trustedPackageIdentities.length > 0) completenessReasons.push('Trusted package references are caller-provided claims.');
  const identityReasons: string[] = [];
  const manifestName = dependencyStatus?.manifestName;
  const manifestVersion = dependencyStatus?.manifestVersion;
  if (manifestName === undefined) identityReasons.push('Observed manifest package identity is unavailable.');
  else if (manifestName !== context.packageIdentity.name || (context.packageIdentity.version !== undefined && manifestVersion !== undefined && context.packageIdentity.version !== manifestVersion)) {
    identityReasons.push('Caller package identity contradicts the inspected manifest identity.');
  }
  if (context.packageIdentity.version !== undefined && manifestName !== undefined && manifestVersion === undefined) {
    identityReasons.push('Observed manifest package version is unavailable for comparison.');
  }
  if (dependencyStatus?.rootIdentityStatus === 'mismatched') identityReasons.push('Inspected manifest and lockfile root identities contradict each other.');
  if (dependencyStatus?.rootIdentityStatus === 'unchecked') identityReasons.push('Lockfile root identity could not be fully compared.');
  if (dependencyStatus?.lockfilePresent) {
    for (const claim of context.packageInstances) {
      const record = sourceObservations.find((item) => item.installedPath === claim.installedPath);
      if (record === undefined) identityReasons.push(`Installed package claim ${claim.installedPath} was not found in the inspected lockfile.`);
      else if (record.packageName !== claim.packageName ||
          (claim.version !== undefined && record.observedVersion !== undefined && record.observedVersion !== claim.version)) {
        identityReasons.push(`Installed package claim ${claim.installedPath} contradicts the inspected lockfile record.`);
      }
      else if (record.observedVersion === undefined || claim.version === undefined) {
        identityReasons.push(`Installed package identity at ${claim.installedPath} is only partially verifiable.`);
      }
    }
  }
  completenessReasons.push(...identityReasons);
  const uniqueReasons = [...new Set(completenessReasons)].sort();
  const unverifiedRelationships = [...new Set(threats.flatMap((threat) => threat.unverifiedRelationships))].sort();
  return { packageIdentity: `${context.packageIdentity.name}@${context.packageIdentity.version ?? '?'}`, baseFindings, threats,
    analysisCompleteness: uniqueReasons.length === 0 ? 'complete' : 'partial', completenessReasons: uniqueReasons,
    unverifiedRelationships, baseFindingSummary, riskAssessment, threatCount: threats.length,
    identityConsistency: { status: identityReasons.length === 0 ? 'consistent' : 'partial', reasons: [...new Set(identityReasons)].sort() },
    dependencySourceObservations: sourceObservations };
}
