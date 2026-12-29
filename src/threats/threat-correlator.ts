import { createHash } from 'node:crypto';
import type { ThreatAnalysisContext, ThreatEvidenceReference, ThreatFinding, ThreatRuleId } from './threat.types.js';
import { THREAT_RULES } from './threat-detection.rules.js';
import type { DependencyAnalysisResult } from '../dependencies/dependency.types.js';
import { validateThreatContext } from './analysis-context.js';

export const MAX_THREAT_CORRELATION_WORK = 500_000;
export const MAX_THREAT_FINDINGS = 10_000;
export const MAX_THREAT_OUTPUT_TEXT = 8_388_608;

function identity(parts: readonly unknown[]): string {
  return createHash('sha256').update(JSON.stringify(parts)).digest('hex');
}
function evidenceKey(item: ThreatEvidenceReference): string {
  return item.evidenceIdentity;
}
function sortedEvidence(items: readonly ThreatEvidenceReference[]): ThreatEvidenceReference[] {
  const map = new Map<string, ThreatEvidenceReference>();
  for (const item of items) map.set(item.evidenceIdentity, item);
  return [...map.values()].sort((a, b) => evidenceKey(a) < evidenceKey(b) ? -1 : evidenceKey(a) > evidenceKey(b) ? 1 : 0);
}
function evidenceTextLength(item: ThreatEvidenceReference): number {
  return [item.evidenceIdentity, item.originalIdentity, item.ruleId ?? '', item.category, item.provenance, item.sourceIdentity,
    item.lifecycleScript ?? '', item.lifecycleCommand ?? '', item.dependencyName ?? '', item.dependencySpecifier ?? '', item.relatedReference ?? '',
    item.dependencyType ?? '', item.dependencyScope ?? '', item.installedPath ?? '', item.integrityStatus ?? '', item.evidenceSummary ?? '',
    item.packageInstanceIdentity ?? '', item.packageInstanceRelationship ?? ''].reduce((sum, value) => sum + value.length, 0);
}
function makeThreat(
  ruleId: ThreatRuleId,
  packageIdentity: string,
  evidence: readonly ThreatEvidenceReference[],
  explanation: string,
  confidence: ThreatFinding['evidenceConfidence'],
  unverified: readonly string[] = [],
  packageInstanceIdentity?: string,
): ThreatFinding {
  const rule = THREAT_RULES[ruleId];
  const supportingEvidence = sortedEvidence(evidence);
  const dependencyScope = supportingEvidence.some((item) => item.dependencyScope === 'unreachable-lockfile') ? 'unreachable-lockfile'
    : supportingEvidence.some((item) => item.dependencyScope === 'reachable-lockfile') ? 'reachable-lockfile'
      : supportingEvidence.some((item) => item.dependencyScope === 'manifest') ? 'manifest' : undefined;
  const threatIdentity = `${ruleId}:${identity([ruleId, packageIdentity, packageInstanceIdentity ?? '', supportingEvidence.map((item) => item.evidenceIdentity)])}`;
  return { threatIdentity, ruleId, name: rule.name, description: rule.description, severity: rule.severity, packageIdentity,
    ...(packageInstanceIdentity === undefined ? {} : { packageInstanceIdentity }),
    ...(dependencyScope === undefined ? {} : { dependencyScope }), indicatorConfidence: confidence === 'limited' ? 'moderate' : confidence,
    packageAttributionConfidence: packageInstanceIdentity === undefined ? 'unavailable' : unverified.length > 0 ? 'limited' : 'moderate',
    evidenceConfidence: confidence,
    confidenceExplanation: confidence === 'strong' ? 'The required base evidence and inspected relationship are present; this is not a probability of maliciousness.'
      : confidence === 'moderate' ? 'Multiple relevant indicators are present, with some relationship or provenance limits; this is not a probability of maliciousness.'
        : 'This pattern depends on caller-provided association or policy claims and is not a probability of maliciousness.',
    supportingEvidence, unverifiedRelationships: [...new Set(unverified)].sort(), explanation };
}

function matchingPolicy(policies: ReadonlyMap<string, ThreatAnalysisContext['expectedRegistryPolicies'][number][]>, name: string) {
  const lowerName = name.toLowerCase();
  const exact = policies.get(`package\0${lowerName}`) ?? [];
  if (exact.length > 1) return undefined;
  if (exact.length === 1) return exact[0];
  const slash = lowerName.indexOf('/');
  const scoped = lowerName.startsWith('@') && slash > 0 ? policies.get(`scope\0${lowerName.slice(0, slash)}`) ?? [] : [];
  return scoped.length === 1 ? scoped[0] : undefined;
}
function observedHost(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  try {
    const parsed = new URL(value);
    if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || parsed.hostname.length === 0) return undefined;
    return parsed.hostname.toLowerCase();
  } catch { return undefined; }
}
function sourceIsIncompatible(specifier: string, resolved: string | undefined, hosts: readonly string[]): boolean {
  const normalized = specifier.trim().toLowerCase();
  if (/^(?:git\+|git:|github:|gitlab:|bitbucket:|file:|link:|workspace:|https?:\/\/|\.\.?\/|\/)/.test(normalized)) return true;
  const host = observedHost(resolved);
  return host !== undefined && !hosts.includes(host);
}

export interface ThreatCorrelationInput {
  readonly context: ThreatAnalysisContext;
  readonly evidence: readonly ThreatEvidenceReference[];
  readonly lifecycleScripts: readonly unknown[];
  readonly dependencyAnalysis?: DependencyAnalysisResult;
  readonly identityContradiction?: boolean;
  readonly outputTextBudget?: number;
}

/** Bounded, indexed correlations over base evidence only. Threats are never re-ingested. */
function correlateThreatsUnchecked(input: ThreatCorrelationInput): readonly ThreatFinding[] {
  const { context, evidence } = input;
  if (evidence.length > 50_000 || context.expectedRegistryPolicies.length > 128 || context.trustedPackageIdentities.length > 256 ||
      input.lifecycleScripts.length > 3 || context.lifecycleAssociations.length > 64 || context.packageInstances.length > 128) {
    throw new Error('Threat correlation input exceeds its collection limits.');
  }
  let work = 0;
  const charge = (units = 1): void => { work += units; if (work > MAX_THREAT_CORRELATION_WORK) throw new Error(`Threat correlation work exceeds ${MAX_THREAT_CORRELATION_WORK}.`); };
  charge(evidence.length + context.expectedRegistryPolicies.length + context.trustedPackageIdentities.length + input.lifecycleScripts.length);
  const findings: ThreatFinding[] = [];
  let outputTextReserved = 0;
  const outputTextBudget = input.outputTextBudget ?? MAX_THREAT_OUTPUT_TEXT;
  const rootIdentity = `root:${context.packageIdentity.name}@${context.packageIdentity.version ?? '?'}`;
  const lifecycleEvidenceByScript = new Map<string, ThreatEvidenceReference[]>();
  const javascriptEvidenceByFile = new Map<string, ThreatEvidenceReference[]>();
  for (const item of evidence) {
    charge();
    if (item.category === 'lifecycle' && item.lifecycleScript !== undefined) {
      const group = lifecycleEvidenceByScript.get(item.lifecycleScript) ?? []; group.push(item); lifecycleEvidenceByScript.set(item.lifecycleScript, group);
    }
    if (item.category === 'javascript') {
      const group = javascriptEvidenceByFile.get(item.sourceIdentity) ?? []; group.push(item); javascriptEvidenceByFile.set(item.sourceIdentity, group);
    }
  }
  const trustedByName = new Map(context.trustedPackageIdentities.map((item) => [item.packageName.toLowerCase(), item]));
  const policies = new Map<string, ThreatAnalysisContext['expectedRegistryPolicies'][number][]>();
  for (const policy of context.expectedRegistryPolicies) {
    const key = `${policy.kind}\0${policy.selector.toLowerCase()}`;
    const group = policies.get(key) ?? []; group.push(policy); policies.set(key, group);
  }
  const add = (...args: Parameters<typeof makeThreat>): void => {
    if (findings.length >= MAX_THREAT_FINDINGS) throw new Error(`Threat findings exceed ${MAX_THREAT_FINDINGS}.`);
    const rule = THREAT_RULES[args[0]];
    const confidenceText = args[4] === 'strong' ? 'The required base evidence and inspected relationship are present; this is not a probability of maliciousness.'
      : args[4] === 'moderate' ? 'Multiple relevant indicators are present, with some relationship or provenance limits; this is not a probability of maliciousness.'
        : 'This pattern depends on caller-provided association or policy claims and is not a probability of maliciousness.';
    const estimate = args[0].length + args[1].length + args[3].length + rule.name.length + rule.description.length + confidenceText.length + args[4].length +
      (args[5]?.reduce((n, value) => n + value.length, 0) ?? 0) +
      args[2].reduce((n, e) => n + evidenceTextLength(e), 0);
    if (outputTextReserved + estimate > outputTextBudget) throw new Error(`Threat output text exceeds ${outputTextBudget} UTF-16 code units.`);
    outputTextReserved += estimate;
    charge(args[2].length * Math.max(1, Math.ceil(Math.log2(args[2].length + 1))) + Math.ceil(estimate / 64) + Math.ceil(Math.log2(findings.length + 2)));
    findings.push(makeThreat(...args));
  };

  // SCT-001 consumes inspected manifest/lock source observations, not synthetic DEP findings.
  const seenPolicyObservations = new Set<string>();
  const sourceObservations: ThreatEvidenceReference[] = [];
  const dependencyAnalysis = input.dependencyAnalysis;
  if (dependencyAnalysis !== undefined) {
    for (const declaration of dependencyAnalysis.manifest.declarations) {
      charge();
      sourceObservations.push({ evidenceIdentity: `source:${identity(['manifest', declaration.sourceIdentity, declaration.type, declaration.name, declaration.specifier])}`,
        originalIdentity: `manifest:${declaration.sourceIdentity}:${declaration.type}:${declaration.name}`, evidenceKind: 'inspected-record', category: 'dependency',
        provenance: 'dependency-manifest', sourceIdentity: declaration.sourceIdentity, dependencyName: declaration.name,
        dependencySpecifier: declaration.specifier, dependencyType: declaration.type, dependencyScope: 'manifest', evidenceSummary: '',
        packageInstanceIdentity: `root:${context.packageIdentity.name}@${context.packageIdentity.version ?? '?'}`, packageInstanceRelationship: 'inspected' });
    }
    for (const record of dependencyAnalysis.lockfile?.packages ?? []) {
      charge();
      const scope = dependencyAnalysis.graph?.reachableInstalledPaths.has(record.installedPath) ? 'reachable-lockfile' : 'unreachable-lockfile';
      const name = record.name ?? record.installedPath.split('/').at(-1) ?? record.installedPath;
      sourceObservations.push({ evidenceIdentity: `source:${identity(['lockfile', record.installedPath, record.name ?? '', record.version ?? '', record.resolved ?? ''])}`,
        originalIdentity: `lockfile:${record.installedPath}:${record.name ?? ''}@${record.version ?? ''}`, evidenceKind: 'inspected-record', category: 'dependency',
        provenance: scope, sourceIdentity: dependencyAnalysis.lockfile!.sourceIdentity, dependencyName: name,
        dependencySpecifier: '', dependencyScope: scope, installedPath: record.installedPath,
        ...(record.resolved === undefined ? {} : { evidenceSummary: record.resolved }),
        packageInstanceIdentity: `installed:${record.installedPath}`, packageInstanceRelationship: 'inspected' });
    }
  }
  if (dependencyAnalysis === undefined) {
    for (const item of evidence) {
      if (item.category !== 'dependency' || item.dependencyName === undefined || item.dependencySpecifier === undefined || item.dependencyScope === undefined) continue;
      sourceObservations.push({ ...item, evidenceIdentity: `source:${identity(['finding', item.evidenceIdentity])}`, evidenceKind: 'inspected-record',
        evidenceSummary: '', packageInstanceRelationship: item.packageInstanceRelationship ?? 'inspected' });
    }
  }
  for (const observation of sourceObservations) {
    const policy = observation.dependencyName === undefined ? undefined : matchingPolicy(policies, observation.dependencyName);
    if (policy === undefined) continue;
    const source = observation.evidenceSummary;
    const specifier = observation.dependencySpecifier ?? '';
    const parsedHost = observedHost(source);
    const sourceState = source === undefined && !/^(?:git\+|git:|github:|gitlab:|bitbucket:|file:|link:|workspace:|https?:\/\/|\.\.?\/|\/)/i.test(specifier)
      ? 'missing' : parsedHost === undefined && source !== undefined && /^[a-z][a-z0-9+.-]*:/i.test(source) ? 'unsupported' : 'observed';
    if (sourceState !== 'observed' || !sourceIsIncompatible(specifier, source, policy.registryHosts)) continue;
    charge();
    const key = `${observation.evidenceIdentity}\0${policy.kind}\0${policy.selector}`;
    if (seenPolicyObservations.has(key)) continue;
    seenPolicyObservations.add(key);
    const policyEvidence: ThreatEvidenceReference = { evidenceIdentity: `policy:${identity([policy.kind, policy.selector, policy.registryHosts])}`,
      originalIdentity: `${policy.kind}:${policy.selector}`, evidenceKind: 'context-policy', category: 'dependency', provenance: 'caller-supplied-policy',
      sourceIdentity: policy.selector, ...(observation.dependencyName === undefined ? {} : { dependencyName: observation.dependencyName }),
      ...(observation.dependencySpecifier === undefined ? {} : { dependencySpecifier: observation.dependencySpecifier }),
      ...(observation.dependencyScope === undefined ? {} : { dependencyScope: observation.dependencyScope }), evidenceSummary: `Expected registry hosts: ${policy.registryHosts.join(', ')}` };
    add('SCT-001', `${observation.dependencyName}@?`, [observation, policyEvidence],
      'An explicitly supplied registry policy differs from an inspected source observation. This does not establish private ownership, registry precedence, or an attack.', 'limited',
      ['Registry policy and package ownership are caller-provided claims.'],
      observation.dependencyScope === 'manifest' ? undefined : observation.packageInstanceIdentity);
  }

  // SCT-002: typo rule must explicitly point at a trusted caller reference.
  for (const item of evidence) {
    if (item.ruleId !== 'DEP-006' || item.relatedReference === undefined || item.dependencyName === undefined) continue;
    const trusted = trustedByName.get(item.relatedReference.toLowerCase());
    if (trusted === undefined || trusted.packageName.toLowerCase() === item.dependencyName.toLowerCase()) continue;
    const trustedEvidence: ThreatEvidenceReference = { evidenceIdentity: `trusted:${identity([trusted.packageName, trusted.version])}`,
      originalIdentity: `${trusted.packageName}@${trusted.version ?? '?'}`, evidenceKind: 'context-policy', category: 'dependency',
      provenance: 'caller-supplied-trusted-reference', sourceIdentity: trusted.packageName, dependencyName: trusted.packageName };
    add('SCT-002', item.packageInstanceIdentity ?? rootIdentity, [item, trustedEvidence],
      'Existing name-similarity evidence connects a distinct observed package name to a caller-supplied trusted reference; impersonation is not established.', 'limited',
      ['Trusted package identity is caller-supplied.'], item.packageInstanceIdentity);
  }

  // SCT-003: lifecycle command indicator is already tied to exact script name.
  for (const item of evidence) {
    charge();
    let matchingScript = false;
    for (const raw of input.lifecycleScripts) {
      const script = raw as Record<string, unknown>;
      const name = Object.getOwnPropertyDescriptor(script, 'name')?.value;
      const command = Object.getOwnPropertyDescriptor(script, 'command')?.value;
      if (name === item.lifecycleScript && command === item.lifecycleCommand) matchingScript = true;
    }
    if (item.category === 'lifecycle' && (item.ruleId === 'NPM-001' || item.ruleId === 'NPM-002') && matchingScript) add('SCT-003', rootIdentity, [item],
      'A suspicious network-command syntax indicator exists in this named lifecycle script; no network activity was observed.', 'moderate', [], rootIdentity);
  }

  // SCT-004: only an exact script/file association supplied by the caller can relate JS evidence.
  for (const association of input.identityContradiction === true ? [] : context.lifecycleAssociations) {
    charge();
    let scriptExists = false;
    for (const raw of input.lifecycleScripts) {
      const script = raw as Record<string, unknown>;
      if (Object.getOwnPropertyDescriptor(script, 'name')?.value === association.scriptName) scriptExists = true;
    }
    if (!scriptExists) continue;
    const lifecycle = lifecycleEvidenceByScript.get(association.scriptName) ?? [];
    const declaredScript: ThreatEvidenceReference = { evidenceIdentity: `script:${identity([association.scriptName, association.filePath])}`,
      originalIdentity: `${association.scriptName}:${association.filePath}`, evidenceKind: 'declared-relationship', category: 'lifecycle',
      provenance: 'caller-declared-association', sourceIdentity: association.filePath, lifecycleScript: association.scriptName,
      ...(association.packageInstanceId === undefined ? {} : { packageInstanceIdentity: `installed:${context.packageInstances.find((entry) => entry.id === association.packageInstanceId)?.installedPath ?? association.packageInstanceId}`,
        packageInstanceRelationship: 'caller-declared' as const }) };
    const dynamic = (javascriptEvidenceByFile.get(association.filePath) ?? []).filter((item) => item.ruleId === 'JS-001' || item.ruleId === 'JS-002');
    const associatedIdentity = association.packageInstanceId === undefined ? undefined : association.packageInstanceId === 'root' ? rootIdentity
      : `installed:${context.packageInstances.find((entry) => entry.id === association.packageInstanceId)?.installedPath}`;
    if (dynamic.length === 0 || dynamic.some((item) => item.packageInstanceIdentity !== associatedIdentity &&
      (item.packageInstanceIdentity !== undefined || associatedIdentity !== undefined))) continue;
    const instance = association.packageInstanceId === undefined ? rootIdentity
      : association.packageInstanceId === 'root' ? rootIdentity
        : `installed:${context.packageInstances.find((entry) => entry.id === association.packageInstanceId)?.installedPath ?? association.packageInstanceId}`;
    add('SCT-004', instance, [...lifecycle, declaredScript, ...dynamic],
      'Dynamic-execution syntax evidence is associated with this lifecycle script by an explicit caller-declared file mapping; execution is not established.', 'limited',
      ['The script-to-file association is caller-declared and unverified.', 'Package-instance attribution depends on caller-provided mapping.'], instance);
  }

  // SCT-005: OBF-008 is the existing same-expression combined indicator.
  for (const item of evidence) if (item.category === 'obfuscation' && item.ruleId === 'OBF-008') add('SCT-005',
    item.packageInstanceIdentity ?? `unassociated-source:${item.sourceIdentity}`,
    [item], 'The existing OBF-008 finding reports a combined obfuscation and dynamic-execution expression.', 'moderate',
    item.packageInstanceRelationship === 'caller-declared' ? ['JavaScript-to-package association is caller-declared and unverified.'] :
      item.packageInstanceIdentity === undefined ? ['Package instance identity is unavailable.'] : [], item.packageInstanceIdentity);

  // SCT-006: mismatch only; metadata quality findings are deliberately excluded.
  for (const item of evidence) if (item.category === 'integrity' && item.ruleId === 'INT-001' && item.integrityStatus === 'mismatch') add('SCT-006',
    item.packageInstanceIdentity ?? `unassociated-artifact:${item.sourceIdentity}`, [item], 'Calculated artifact bytes mismatched the selected expected digest metadata; this does not establish malicious modification.',
    'moderate',
    item.packageInstanceIdentity === undefined || item.packageInstanceRelationship === 'caller-declared'
      ? ['Artifact-to-package identity is not independently verified.'] : [], item.packageInstanceIdentity);

  // SCT-007: provenance indicators grouped by exact dependency name, installed identity, and scope.
  charge(evidence.length);
  const provenance = evidence.filter((item) => item.category === 'dependency' && item.ruleId !== undefined && item.dependencyName !== undefined &&
    ['DEP-002', 'DEP-003', 'DEP-004', 'DEP-005', 'DEP-008'].includes(item.ruleId));
  const provenanceGroups = new Map<string, ThreatEvidenceReference[]>();
  for (const item of provenance) {
    const key = JSON.stringify([item.dependencyScope ?? 'unknown', item.dependencyName!.toLowerCase(), item.dependencyType ?? '',
      item.installedPath ?? '', item.dependencySpecifier ?? '', item.sourceIdentity]);
    const group = provenanceGroups.get(key) ?? []; group.push(item); provenanceGroups.set(key, group);
  }
  for (const group of provenanceGroups.values()) {
    if (new Set(group.map((item) => item.ruleId)).size < 2) continue;
    const first = group[0]!;
    add('SCT-007', first.packageInstanceIdentity ?? rootIdentity, group,
      'Multiple independent dependency provenance indicators refer to the same named dependency and scope. Source interpretation remains heuristic.', 'moderate',
      first.dependencyScope === 'unreachable-lockfile' ? ['This lockfile record was unreachable from supported traversal; unreachable does not establish unused or harmless.'] : [], first.packageInstanceIdentity);
  }

  // SCT-008: distinct base categories on one reliable package instance.
  const instanceGroups = new Map<string, ThreatEvidenceReference[]>();
  for (const item of evidence) {
    charge();
    if (item.packageInstanceIdentity === undefined || item.dependencyScope === 'unreachable-lockfile') continue;
    const group = instanceGroups.get(item.packageInstanceIdentity) ?? []; group.push(item); instanceGroups.set(item.packageInstanceIdentity, group);
  }
  for (const [instance, group] of instanceGroups) {
    if (input.identityContradiction === true && instance === rootIdentity) continue;
    if (new Set(group.map((item) => item.category)).size < 3) continue;
    const unverified = group.some((item) => item.packageInstanceRelationship === 'caller-declared') ? ['One or more package-instance associations are caller-declared and unverified.'] : [];
    add('SCT-008', instance, group, 'At least three distinct base evidence categories are associated with this package instance. Association quality is reported with the evidence.',
      unverified.length > 0 ? 'limited' : 'moderate', unverified, instance);
  }

  const unique = new Map<string, ThreatFinding>();
  for (const finding of findings) unique.set(finding.threatIdentity, finding);
  const result = [...unique.values()].sort((a, b) => a.threatIdentity < b.threatIdentity ? -1 : a.threatIdentity > b.threatIdentity ? 1 : 0);
  let outputText = 0;
  for (const finding of result) {
    outputText += finding.name.length + finding.description.length + finding.explanation.length + finding.packageIdentity.length +
      finding.supportingEvidence.reduce((sum, item) => sum + evidenceTextLength(item), 0);
    if (outputText > outputTextBudget) throw new Error(`Threat output text exceeds ${outputTextBudget} UTF-16 code units.`);
  }
  return result;
}

function correlationRecord(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(`${label} must be an ordinary data object.`);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw new Error(`${label} must be an ordinary data object.`);
  const names = Object.getOwnPropertyNames(value);
  if (names.length > 64 || Object.getOwnPropertySymbols(value).length > 0) throw new Error(`${label} has unsupported properties.`);
  for (const name of names) {
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) throw new Error(`${label} accessors are unsupported.`);
  }
  return value as Record<string, unknown>;
}

function correlationArray(value: unknown, label: string, limit: number): unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > limit ||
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

/** Public boundary: validates all ordinary data before invoking the private indexed correlator. */
export function correlateThreats(value: unknown): readonly ThreatFinding[] {
  const input = correlationRecord(value, 'Threat correlation input');
  if (Object.getOwnPropertyNames(input).some((key) => !['context', 'evidence', 'lifecycleScripts', 'dependencyAnalysis', 'identityContradiction', 'outputTextBudget'].includes(key))) {
    throw new Error('Threat correlation input contains unsupported properties.');
  }
  const identityContradiction = Object.getOwnPropertyDescriptor(input, 'identityContradiction')?.value;
  if (identityContradiction !== undefined && typeof identityContradiction !== 'boolean') throw new Error('Threat identity contradiction flag must be boolean.');
  const outputTextBudget = Object.getOwnPropertyDescriptor(input, 'outputTextBudget')?.value;
  if (outputTextBudget !== undefined && (!Number.isSafeInteger(outputTextBudget) || (outputTextBudget as number) < 0 ||
      (outputTextBudget as number) > MAX_THREAT_OUTPUT_TEXT)) throw new Error('Threat output text budget is invalid.');
  const context = validateThreatContext(Object.getOwnPropertyDescriptor(input, 'context')?.value);
  const rawEvidence = correlationArray(Object.getOwnPropertyDescriptor(input, 'evidence')?.value, 'Threat correlation evidence', 50_000);
  const rawScripts = correlationArray(Object.getOwnPropertyDescriptor(input, 'lifecycleScripts')?.value, 'Threat lifecycle scripts', 3);
  const dependencyRaw = Object.getOwnPropertyDescriptor(input, 'dependencyAnalysis')?.value;
  let dependencyAnalysis: DependencyAnalysisResult | undefined;
  if (dependencyRaw !== undefined) {
    let dependencyText = 0;
    const chargeDependencyText = (value: string, maximum: number, label: string): string => {
      if (value.length > maximum) throw new Error(`${label} exceeds its text limit.`);
      dependencyText += value.length;
      if (dependencyText > MAX_THREAT_OUTPUT_TEXT) throw new Error('Threat dependency source text exceeds 8,388,608 UTF-16 code units.');
      return value;
    };
    const dep = correlationRecord(dependencyRaw, 'Threat dependency analysis');
    const manifest = correlationRecord(Object.getOwnPropertyDescriptor(dep, 'manifest')?.value, 'Threat dependency manifest');
    const declarations = correlationArray(Object.getOwnPropertyDescriptor(manifest, 'declarations')?.value, 'Threat dependency declarations', 20_000).map((raw) => {
      const declaration = correlationRecord(raw, 'Threat dependency declaration');
      const get = (key: string): unknown => Object.getOwnPropertyDescriptor(declaration, key)?.value;
      if (typeof get('name') !== 'string' || typeof get('specifier') !== 'string' || typeof get('sourceIdentity') !== 'string' ||
          !['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'].includes(get('type') as string)) {
        throw new Error('Threat dependency declaration shape is invalid.');
      }
      return { name: chargeDependencyText(get('name') as string, 214, 'Dependency name'),
        specifier: chargeDependencyText(get('specifier') as string, 4_096, 'Dependency specifier'), type: get('type') as 'dependencies',
        sourceIdentity: chargeDependencyText(get('sourceIdentity') as string, 4_096, 'Dependency source identity') };
    });
    let lockfile: { sourceIdentity: string; packages: Array<{ installedPath: string; name?: string; version?: string; resolved?: string }> } | undefined;
    const lockRaw = Object.getOwnPropertyDescriptor(dep, 'lockfile')?.value;
    if (lockRaw !== undefined) {
      const lock = correlationRecord(lockRaw, 'Threat parsed lockfile');
      const sourceIdentity = Object.getOwnPropertyDescriptor(lock, 'sourceIdentity')?.value;
      const packages = correlationArray(Object.getOwnPropertyDescriptor(lock, 'packages')?.value, 'Threat lockfile records', 99_999).map((raw) => {
        const record = correlationRecord(raw, 'Threat lockfile record');
        const get = (key: string): unknown => Object.getOwnPropertyDescriptor(record, key)?.value;
        if (typeof get('installedPath') !== 'string') throw new Error('Threat lockfile record path is invalid.');
        const name = get('name'); const version = get('version'); const resolved = get('resolved');
        if ((name !== undefined && typeof name !== 'string') || (version !== undefined && typeof version !== 'string') ||
            (resolved !== undefined && typeof resolved !== 'string')) throw new Error('Threat lockfile record identity is invalid.');
        return { installedPath: chargeDependencyText(get('installedPath') as string, 4_096, 'Installed package path'),
          ...(typeof name === 'string' ? { name: chargeDependencyText(name, 214, 'Installed package name') } : {}),
          ...(typeof version === 'string' ? { version: chargeDependencyText(version, 4_096, 'Installed package version') } : {}),
          ...(typeof resolved === 'string' ? { resolved: chargeDependencyText(resolved, 4_096, 'Resolved package source') } : {}) };
      });
      if (typeof sourceIdentity !== 'string') throw new Error('Threat lockfile source identity is invalid.');
      lockfile = { sourceIdentity: chargeDependencyText(sourceIdentity, 4_096, 'Lockfile source identity'), packages };
    }
    let graph: { reachableInstalledPaths: Set<string> } | undefined;
    const graphRaw = Object.getOwnPropertyDescriptor(dep, 'graph')?.value;
    if (graphRaw !== undefined) {
      const graphRecord = correlationRecord(graphRaw, 'Threat dependency graph');
      const reachable = Object.getOwnPropertyDescriptor(graphRecord, 'reachableInstalledPaths')?.value;
      if (!(reachable instanceof Set) || Object.getPrototypeOf(reachable) !== Set.prototype) throw new Error('Threat reachable paths must be a standard Set.');
      if (reachable.size > 100_000) throw new Error('Threat reachable paths exceed 100,000.');
      const copied = new Set<string>();
      for (const path of Set.prototype.values.call(reachable) as IterableIterator<unknown>) {
        if (typeof path !== 'string' || path.length > 4_096) throw new Error('Threat reachable path is invalid.');
        copied.add(path);
      }
      graph = { reachableInstalledPaths: copied };
    }
    dependencyAnalysis = { manifest: { declarations } as unknown as DependencyAnalysisResult['manifest'],
      ...(lockfile === undefined ? {} : { lockfile: lockfile as unknown as NonNullable<DependencyAnalysisResult['lockfile']> }),
      ...(graph === undefined ? {} : { graph: graph as unknown as NonNullable<DependencyAnalysisResult['graph']> }) } as DependencyAnalysisResult;
  }
  const allowed = {
    lifecycle: new Set(['NPM-001', 'NPM-002']), javascript: new Set(['JS-001', 'JS-002']),
    obfuscation: new Set(['OBF-001', 'OBF-002', 'OBF-003', 'OBF-004', 'OBF-005', 'OBF-006', 'OBF-007', 'OBF-008']),
    dependency: new Set(['DEP-001', 'DEP-002', 'DEP-003', 'DEP-004', 'DEP-005', 'DEP-006', 'DEP-007', 'DEP-008']),
    integrity: new Set(['INT-001', 'INT-002', 'INT-003', 'INT-004', 'INT-005', 'INT-006']),
  } as const;
  const evidence: ThreatEvidenceReference[] = [];
  let inputText = 0;
  for (const raw of rawEvidence) {
    const item = correlationRecord(raw, 'Threat evidence');
    const evidenceKeys = ['evidenceIdentity', 'originalIdentity', 'evidenceKind', 'ruleId', 'category', 'provenance', 'sourceIdentity',
      'lifecycleScript', 'lifecycleCommand', 'location', 'dependencyName', 'dependencySpecifier', 'relatedReference', 'dependencyType',
      'dependencyScope', 'installedPath', 'integrityStatus', 'evidenceSummary', 'packageInstanceIdentity', 'packageInstanceRelationship'];
    if (Object.getOwnPropertyNames(item).some((key) => !evidenceKeys.includes(key))) throw new Error('Threat evidence has unsupported properties.');
    const read = (key: string): unknown => Object.getOwnPropertyDescriptor(item, key)?.value;
    const category = read('category'); const ruleId = read('ruleId');
    if (typeof category !== 'string' || !(category in allowed) || typeof ruleId !== 'string' ||
        !allowed[category as keyof typeof allowed].has(ruleId) || read('evidenceKind') !== 'base-finding') {
      throw new Error('Threat correlation evidence has an unknown rule, derived rule, or incorrect category.');
    }
    for (const key of ['evidenceIdentity', 'originalIdentity', 'sourceIdentity', 'provenance']) {
      if (typeof read(key) !== 'string' || (read(key) as string).length === 0 || (read(key) as string).length > MAX_THREAT_OUTPUT_TEXT) {
        throw new Error(`Threat evidence ${key} is invalid.`);
      }
    }
    for (const key of Object.getOwnPropertyNames(item)) {
      const part = read(key);
      if (typeof part === 'string') {
        if (part.length > 1_048_576) throw new Error(`Threat evidence ${key} is invalid.`);
        inputText += part.length;
        if (inputText > 8_388_608) throw new Error('Threat correlation evidence text exceeds 8,388,608 UTF-16 code units.');
      }
    }
    for (const key of ['lifecycleScript', 'lifecycleCommand', 'dependencyName', 'dependencySpecifier', 'relatedReference', 'dependencyType',
      'dependencyScope', 'installedPath', 'integrityStatus', 'evidenceSummary', 'packageInstanceIdentity', 'packageInstanceRelationship']) {
      const part = read(key);
      if (part !== undefined && typeof part !== 'string') throw new Error(`Threat evidence ${key} must be a string when present.`);
    }
    if (!['inspected-package-json', 'inspected-javascript', 'dependency-manifest', 'reachable-lockfile', 'unreachable-lockfile',
      'integrity-verification', 'caller-declared-association', 'caller-supplied-policy', 'caller-supplied-trusted-reference'].includes(read('provenance') as string)) {
      throw new Error('Threat evidence provenance is invalid.');
    }
    if (read('packageInstanceRelationship') !== undefined && !['inspected', 'caller-declared', 'unverified'].includes(read('packageInstanceRelationship') as string)) {
      throw new Error('Threat package-instance relationship is invalid.');
    }
    if (category === 'lifecycle' && (typeof read('lifecycleScript') !== 'string' || typeof read('lifecycleCommand') !== 'string' ||
        !['preinstall', 'install', 'postinstall'].includes(read('lifecycleScript') as string))) throw new Error('Lifecycle evidence shape is invalid.');
    if (category === 'javascript' || category === 'obfuscation') {
      if (typeof read('evidenceSummary') !== 'string') throw new Error('Source evidence shape is invalid.');
      const location = correlationRecord(read('location'), 'Threat source location');
      const line = Object.getOwnPropertyDescriptor(location, 'line')?.value;
      const column = Object.getOwnPropertyDescriptor(location, 'column')?.value;
      if (!Number.isSafeInteger(line) || (line as number) < 1 || !Number.isSafeInteger(column) || (column as number) < 0 ||
          Object.getOwnPropertyNames(location).some((key) => !['line', 'column'].includes(key))) throw new Error('Threat source location is invalid.');
    }
    if (category === 'dependency' && (typeof read('dependencyName') !== 'string' || typeof read('dependencySpecifier') !== 'string' ||
        !['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'].includes(read('dependencyType') as string) ||
        !['manifest', 'reachable-lockfile', 'unreachable-lockfile'].includes(read('dependencyScope') as string))) throw new Error('Dependency evidence shape is invalid.');
    if (category === 'integrity' && (typeof read('integrityStatus') !== 'string' || !['match', 'mismatch', 'missing-metadata', 'invalid-metadata',
      'unsupported-algorithm', 'weak-algorithm', 'unsupported-syntax', 'conflicting-metadata', 'unverified'].includes(read('integrityStatus') as string))) {
      throw new Error('Integrity evidence shape is invalid.');
    }
    if (category === 'integrity' && (typeof read('evidenceSummary') !== 'string' || read('evidenceSummary') === '' || read('sourceIdentity') === '')) {
      throw new Error('Integrity evidence identity is invalid.');
    }
    if (read('packageInstanceIdentity') !== undefined && (typeof read('packageInstanceIdentity') !== 'string' ||
        (read('packageInstanceIdentity') as string).length > 4_096)) throw new Error('Threat package-instance evidence identity is invalid.');
    evidence.push(item as unknown as ThreatEvidenceReference);
  }
  const lifecycleScripts: Array<{ name: string; command: string }> = [];
  for (const raw of rawScripts) {
    const script = correlationRecord(raw, 'Threat lifecycle script');
    if (Object.getOwnPropertyNames(script).some((key) => !['name', 'command'].includes(key))) throw new Error('Threat lifecycle script has unsupported properties.');
    const name = Object.getOwnPropertyDescriptor(script, 'name')?.value;
    const command = Object.getOwnPropertyDescriptor(script, 'command')?.value;
    if (typeof name !== 'string' || !['preinstall', 'install', 'postinstall'].includes(name) || typeof command !== 'string' || command.length > 1_048_576) {
      throw new Error('Threat lifecycle script shape is invalid.');
    }
    lifecycleScripts.push({ name, command });
  }
  return correlateThreatsUnchecked({ context, evidence, lifecycleScripts, ...(dependencyAnalysis === undefined ? {} : { dependencyAnalysis }),
    ...(identityContradiction === undefined ? {} : { identityContradiction }), ...(outputTextBudget === undefined ? {} : { outputTextBudget: outputTextBudget as number }) });
}
