import { createHash } from 'node:crypto';
import type { ThreatAnalysisContext, ThreatEvidenceCategory, ThreatEvidenceProvenance, ThreatEvidenceReference, ThreatAnalyzerFindings } from './threat.types.js';

export const MAX_THREAT_BASE_FINDINGS = 50_000;
export const MAX_THREAT_EVIDENCE_REFERENCES = 100_000;
export const MAX_THREAT_EVIDENCE_TEXT_LENGTH = 8_388_608;
export const MAX_THREAT_EVIDENCE_FIELD_LENGTH = 1_048_576;
export const MAX_THREAT_LIFECYCLE_SCRIPTS = 3;

const RULES = {
  lifecycle: new Set(['NPM-001', 'NPM-002']),
  javascript: new Set(['JS-001', 'JS-002']),
  obfuscation: new Set(['OBF-001', 'OBF-002', 'OBF-003', 'OBF-004', 'OBF-005', 'OBF-006', 'OBF-007', 'OBF-008']),
  dependency: new Set(['DEP-001', 'DEP-002', 'DEP-003', 'DEP-004', 'DEP-005', 'DEP-006', 'DEP-007', 'DEP-008']),
  integrity: new Set(['INT-001', 'INT-002', 'INT-003', 'INT-004', 'INT-005', 'INT-006']),
} satisfies Readonly<Record<ThreatEvidenceCategory, ReadonlySet<string>>>;

function ownValue(record: object, key: string, label: string, required = false): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined) {
    if (required) throw new Error(`${label} is missing ${key}.`);
    return undefined;
  }
  if (!Object.prototype.hasOwnProperty.call(descriptor, 'value')) throw new Error(`${label} ${key} must be an own data property.`);
  return descriptor.value;
}

function record(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(`${label} must be an ordinary data object.`);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw new Error(`${label} must be an ordinary data object.`);
  if (Object.getOwnPropertySymbols(value).length > 0 || Object.getOwnPropertyNames(value).length > 48) {
    throw new Error(`${label} contains unsupported properties.`);
  }
  for (const key of Object.getOwnPropertyNames(value)) ownValue(value, key, label);
  return value as Record<string, unknown>;
}

function stringValue(value: unknown, label: string, maximum = MAX_THREAT_EVIDENCE_FIELD_LENGTH): string {
  if (typeof value !== 'string' || value.length > maximum) throw new Error(`${label} must be a bounded string.`);
  return value;
}

function nonempty(value: unknown, label: string, maximum = MAX_THREAT_EVIDENCE_FIELD_LENGTH): string {
  const result = stringValue(value, label, maximum);
  if (result.length === 0) throw new Error(`${label} must not be empty.`);
  return result;
}

function denseFindings(value: unknown, label: string, maximum: number): readonly unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > maximum) {
    throw new Error(`${label} must be a standard bounded array.`);
  }
  if (Object.getOwnPropertySymbols(value).length > 0 || Object.getOwnPropertyNames(value).length !== value.length + 1) {
    throw new Error(`${label} must be dense and must not override iteration.`);
  }
  const items: unknown[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) throw new Error(`${label} entries must be data properties.`);
    items.push(descriptor.value);
  }
  return items;
}

function stableIdentity(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

function rootInstanceIdentity(context: ThreatAnalysisContext): string {
  return `root:${context.packageIdentity.name}@${context.packageIdentity.version ?? '?'}`;
}

function instanceIdentity(context: ThreatAnalysisContext, packageInstanceId: string | undefined): string | undefined {
  if (packageInstanceId === undefined) return undefined;
  if (packageInstanceId === 'root') return rootInstanceIdentity(context);
  const instance = context.packageInstances.find((item) => item.id === packageInstanceId);
  if (instance === undefined) throw new Error(`Unknown package instance reference ${packageInstanceId}.`);
  return `installed:${instance.installedPath}`;
}

function baseEvidence(
  category: ThreatEvidenceCategory,
  ruleId: string,
  sourceIdentity: string,
  identityMaterial: readonly unknown[],
  provenance: ThreatEvidenceProvenance,
  fields: Partial<ThreatEvidenceReference> = {},
): ThreatEvidenceReference {
  const originalIdentity = `${category}:${ruleId}:${stableIdentity(identityMaterial)}`;
  return { evidenceIdentity: originalIdentity, originalIdentity, evidenceKind: 'base-finding', ruleId,
    category, provenance, sourceIdentity, ...fields };
}

function normalizeFinding(
  category: ThreatEvidenceCategory,
  raw: unknown,
  context: ThreatAnalysisContext,
  jsInstanceByFile: ReadonlyMap<string, string | undefined>,
): ThreatEvidenceReference {
  const label = `Threat ${category} finding`;
  const finding = record(raw, label);
  const ruleId = nonempty(ownValue(finding, 'ruleId', label, true), `${label} ruleId`, 32);
  if (!RULES[category].has(ruleId)) throw new Error(`Unknown ${category} finding rule ID ${ruleId}.`);
  if (category === 'lifecycle') {
    const script = nonempty(ownValue(finding, 'lifecycleScript', label, true), `${label} lifecycleScript`, 16);
    if (script !== 'preinstall' && script !== 'install' && script !== 'postinstall') throw new Error('Threat lifecycle finding has an unsupported script name.');
    const command = stringValue(ownValue(finding, 'command', label, true), `${label} command`);
    const matchedText = stringValue(ownValue(finding, 'matchedText', label, true), `${label} matchedText`);
    return baseEvidence(category, ruleId, context.packageJson,
      [script, command, matchedText], 'inspected-package-json', {
        lifecycleScript: script,
        lifecycleCommand: command,
        packageInstanceIdentity: rootInstanceIdentity(context),
        packageInstanceRelationship: 'inspected',
        evidenceSummary: matchedText,
      });
  }
  if (category === 'javascript' || category === 'obfuscation') {
    const sourceIdentity = nonempty(ownValue(finding, 'filePath', label, true), `${label} filePath`);
    const nodeType = nonempty(ownValue(finding, 'nodeType', label, true), `${label} nodeType`, 64);
    const locationRecord = record(ownValue(finding, 'location', label, true), `${label} location`);
    const line = ownValue(locationRecord, 'line', `${label} location`, true);
    const column = ownValue(locationRecord, 'column', `${label} location`, true);
    if (!Number.isSafeInteger(line) || (line as number) < 1 || !Number.isSafeInteger(column) || (column as number) < 0) {
      throw new Error(`${label} location is invalid.`);
    }
    const matchedSource = stringValue(ownValue(finding, 'matchedSource', label, true), `${label} matchedSource`);
    const packageInstanceId = jsInstanceByFile.get(sourceIdentity);
    const packageInstanceIdentity = instanceIdentity(context, packageInstanceId);
    const evidenceText = category === 'obfuscation' ? stringValue(ownValue(finding, 'evidence', label, true), `${label} evidence`) : matchedSource;
    return baseEvidence(category, ruleId, sourceIdentity,
      [sourceIdentity, packageInstanceIdentity ?? '', nodeType, line, column, matchedSource, evidenceText], 'inspected-javascript', {
        location: { line: line as number, column: column as number },
        ...(packageInstanceIdentity === undefined ? {} : { packageInstanceIdentity, packageInstanceRelationship: 'caller-declared' as const }),
        evidenceSummary: evidenceText,
      });
  }
  if (category === 'dependency') {
    const dependencyName = nonempty(ownValue(finding, 'dependencyName', label, true), `${label} dependencyName`, 214);
    const dependencySpecifier = stringValue(ownValue(finding, 'specifier', label, true), `${label} specifier`, 4_096);
    const dependencyType = nonempty(ownValue(finding, 'dependencyType', label, true), `${label} dependencyType`, 32);
    if (!['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'].includes(dependencyType)) {
      throw new Error(`${label} dependencyType is invalid.`);
    }
    const sourceIdentity = nonempty(ownValue(finding, 'sourceIdentity', label, true), `${label} sourceIdentity`);
    const scope = nonempty(ownValue(finding, 'scope', label, true), `${label} scope`, 32);
    if (!['manifest', 'reachable-lockfile', 'unreachable-lockfile'].includes(scope)) throw new Error(`${label} scope is invalid.`);
    const installedPathRaw = ownValue(finding, 'installedPath', label);
    const installedPath = installedPathRaw === undefined ? undefined : nonempty(installedPathRaw, `${label} installedPath`);
    const resolvedRaw = ownValue(finding, 'resolved', label);
    const resolved = resolvedRaw === undefined ? undefined : stringValue(resolvedRaw, `${label} resolved`, 4_096);
    const relatedRaw = ownValue(finding, 'relatedReference', label);
    const relatedReference = relatedRaw === undefined ? undefined : nonempty(relatedRaw, `${label} relatedReference`, 214);
    const packageInstanceIdentity = scope === 'manifest' ? rootInstanceIdentity(context)
      : installedPath === undefined ? undefined : `installed:${installedPath}`;
    const provenance: ThreatEvidenceProvenance = scope === 'manifest' ? 'dependency-manifest'
      : scope === 'reachable-lockfile' ? 'reachable-lockfile' : 'unreachable-lockfile';
    const dependencyFields: Partial<ThreatEvidenceReference> = {
      dependencyName,
      dependencySpecifier,
      ...(dependencyType === undefined ? {} : { dependencyType: dependencyType as NonNullable<ThreatEvidenceReference['dependencyType']> }),
      ...(scope === undefined ? {} : { dependencyScope: scope as NonNullable<ThreatEvidenceReference['dependencyScope']> }),
      ...(installedPath === undefined ? {} : { installedPath }),
      ...(relatedReference === undefined ? {} : { relatedReference }),
      ...(packageInstanceIdentity === undefined ? {} : { packageInstanceIdentity, packageInstanceRelationship: 'inspected' as const }),
      evidenceSummary: resolved ?? dependencySpecifier,
    };
    return baseEvidence(category, ruleId, sourceIdentity,
      [sourceIdentity, dependencyName, dependencySpecifier, dependencyType, scope, installedPath ?? '', resolved ?? '', relatedReference ?? '', packageInstanceIdentity ?? ''], provenance, {
        ...dependencyFields,
      });
  }

  const artifactIdentity = nonempty(ownValue(finding, 'artifactIdentity', label, true), `${label} artifactIdentity`);
  const expectedMetadataIdentity = nonempty(ownValue(finding, 'expectedMetadataIdentity', label, true), `${label} expectedMetadataIdentity`);
  const verificationStatus = nonempty(ownValue(finding, 'verificationStatus', label, true), `${label} verificationStatus`, 32);
  const validStatuses = new Set(['match', 'mismatch', 'missing-metadata', 'invalid-metadata', 'unsupported-algorithm',
    'weak-algorithm', 'unsupported-syntax', 'conflicting-metadata', 'unverified']);
  if (!validStatuses.has(verificationStatus)) throw new Error(`${label} verification status is invalid.`);
  const artifactAssociation = context.artifact?.packageInstanceId;
  const packageInstanceIdentity = instanceIdentity(context, artifactAssociation);
  const integrityFields: Partial<ThreatEvidenceReference> = {
    ...(verificationStatus === undefined ? {} : { integrityStatus: verificationStatus as NonNullable<ThreatEvidenceReference['integrityStatus']> }),
    ...(packageInstanceIdentity === undefined ? {} : { packageInstanceIdentity, packageInstanceRelationship: 'caller-declared' as const }),
    evidenceSummary: expectedMetadataIdentity,
  };
  return baseEvidence(category, ruleId, artifactIdentity,
    [artifactIdentity, expectedMetadataIdentity, verificationStatus, packageInstanceIdentity ?? ''], 'integrity-verification', {
      ...integrityFields,
    });
}

/** Normalizes existing analyzer findings only; no detector logic is duplicated here. */
export function normalizeThreatEvidence(
  context: ThreatAnalysisContext,
  findings: ThreatAnalyzerFindings,
): readonly ThreatEvidenceReference[] {
  const findingBundle = record(findings, 'Threat analyzer findings');
  const allowed = ['lifecycleFindings', 'javascriptFindings', 'obfuscationFindings', 'dependencyFindings', 'integrityFindings', 'activeDependencyFindings', 'lifecycleScripts'];
  if (Object.getOwnPropertyNames(findingBundle).some((key) => !allowed.includes(key))) throw new Error('Threat analyzer findings contain unsupported properties.');
  for (const key of allowed) ownValue(findingBundle, key, 'Threat analyzer findings', true);
  const activeDependencies = denseFindings(ownValue(findingBundle, 'activeDependencyFindings', 'Threat analyzer findings', true), 'Threat active dependency findings', MAX_THREAT_BASE_FINDINGS);
  for (const item of activeDependencies) record(item, 'Threat active dependency finding');
  const scripts = denseFindings(ownValue(findingBundle, 'lifecycleScripts', 'Threat analyzer findings', true), 'Threat lifecycle scripts', MAX_THREAT_LIFECYCLE_SCRIPTS);
  const scriptNames = new Set<string>();
  for (const item of scripts) {
    const script = record(item, 'Threat lifecycle script');
    if (Object.getOwnPropertyNames(script).some((key) => key !== 'name' && key !== 'command')) throw new Error('Threat lifecycle script has unsupported properties.');
    const name = ownValue(script, 'name', 'Threat lifecycle script', true);
    const command = ownValue(script, 'command', 'Threat lifecycle script', true);
    if (typeof name !== 'string' || !['preinstall', 'install', 'postinstall'].includes(name) || typeof command !== 'string' || command.length > MAX_THREAT_EVIDENCE_FIELD_LENGTH) {
      throw new Error('Threat lifecycle script has an unsupported shape.');
    }
    if (scriptNames.has(name)) throw new Error('Threat lifecycle script names must be unique.');
    scriptNames.add(name);
  }
  const jsInstanceByFile = new Map<string, string | undefined>();
  for (const input of context.javascriptFiles) {
    jsInstanceByFile.set(input.path, input.packageInstanceId);
  }
  const categories: readonly ThreatEvidenceCategory[] = ['lifecycle', 'javascript', 'obfuscation', 'dependency', 'integrity'];
  const records: ThreatEvidenceReference[] = [];
  let totalText = 0;
  for (const category of categories) {
    const rawFindings = denseFindings(findings[`${category}Findings` as keyof ThreatAnalyzerFindings], `Threat ${category} findings`, MAX_THREAT_BASE_FINDINGS);
    if (records.length + rawFindings.length > MAX_THREAT_BASE_FINDINGS) throw new Error(`Threat base findings exceed ${MAX_THREAT_BASE_FINDINGS}.`);
    for (const rawFinding of rawFindings) {
      const evidence = normalizeFinding(category, rawFinding, context, jsInstanceByFile);
      totalText += evidence.sourceIdentity.length + evidence.evidenceIdentity.length + (evidence.evidenceSummary?.length ?? 0) +
        (evidence.dependencyName?.length ?? 0) + (evidence.dependencySpecifier?.length ?? 0) + (evidence.relatedReference?.length ?? 0);
      if (totalText > MAX_THREAT_EVIDENCE_TEXT_LENGTH) throw new Error(`Threat evidence text exceeds ${MAX_THREAT_EVIDENCE_TEXT_LENGTH} UTF-16 code units.`);
      records.push(evidence);
      if (records.length > MAX_THREAT_EVIDENCE_REFERENCES) throw new Error(`Threat evidence references exceed ${MAX_THREAT_EVIDENCE_REFERENCES}.`);
    }
  }
  const identities = new Set<string>();
  const unique: ThreatEvidenceReference[] = [];
  for (const evidence of records) {
    if (identities.has(evidence.evidenceIdentity)) continue;
    identities.add(evidence.evidenceIdentity);
    unique.push(evidence);
  }
  return unique.sort((left, right) => left.evidenceIdentity < right.evidenceIdentity ? -1 : left.evidenceIdentity > right.evidenceIdentity ? 1 : 0);
}
