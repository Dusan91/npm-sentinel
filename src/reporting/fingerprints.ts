import { createHash } from 'node:crypto';
import type { ThreatEvidenceReference, ThreatFinding } from '../threats/threat.types.js';
import { MAX_FINGERPRINT_CODE_UNITS } from './report-limits.js';
import { redactText } from './redaction.js';

function digest(prefix: string, material: readonly unknown[]): string {
  // Each identity string can expand up to six ASCII bytes during JSON escaping.
  let units = 0;
  for (const value of material) {
    if (typeof value === 'string') units += value.length;
    else if (Array.isArray(value)) for (const item of value) if (typeof item === 'string') units += item.length;
    if (units * 6 + material.length * 8 > MAX_FINGERPRINT_CODE_UNITS) throw new Error('Fingerprint identity exceeds its configured limit.');
  }
  const serialized = JSON.stringify(material);
  if (serialized.length > MAX_FINGERPRINT_CODE_UNITS) throw new Error('Fingerprint identity exceeds its configured limit.');
  return `${prefix}:${createHash('sha256').update(serialized, 'utf8').digest('hex')}`;
}
function safeRecord(value: unknown, allowed: readonly string[], label: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) throw new Error(`${label} must be an ordinary record.`);
  const result: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string' || !allowed.includes(key)) throw new Error(`${label} contains an unsupported property.`);
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined || !('value' in descriptor)) throw new Error(`${label} cannot contain accessors.`);
    result[key] = descriptor.value;
  }
  return result;
}
export function baseFindingFingerprint(item: ThreatEvidenceReference): string {
  const ref = safeRecord(item, ['evidenceIdentity','originalIdentity','evidenceKind','ruleId','category','provenance','sourceIdentity','lifecycleScript','lifecycleCommand','location','dependencyName','dependencySpecifier','relatedReference','dependencyType','dependencyScope','installedPath','integrityStatus','evidenceSummary','packageInstanceIdentity','packageInstanceRelationship'], 'Finding identity');
  for (const key of ['evidenceIdentity','originalIdentity','sourceIdentity','evidenceKind','category','provenance'] as const) if (typeof ref[key] !== 'string' || (ref[key] as string).length === 0 || (ref[key] as string).length > MAX_FINGERPRINT_CODE_UNITS) throw new Error(`Finding ${key} is invalid.`);
  if (!['base-finding','inspected-record','context-policy','declared-relationship'].includes(ref.evidenceKind as string) || !['lifecycle','javascript','obfuscation','dependency','integrity'].includes(ref.category as string)) throw new Error('Finding evidence type is invalid.');
  const location = ref.location === undefined ? undefined : safeRecord(ref.location, ['line','column'], 'Finding location');
  if (location !== undefined && (!Number.isSafeInteger(location.line) || !Number.isSafeInteger(location.column) || (location.line as number) < 1 || (location.column as number) < 0)) throw new Error('Finding location is invalid.');
  const strings = ['ruleId','packageInstanceIdentity','lifecycleScript','lifecycleCommand','dependencyName','dependencySpecifier','relatedReference','dependencyType','installedPath','dependencyScope','integrityStatus'];
  for (const key of strings) if (ref[key] !== undefined && (typeof ref[key] !== 'string' || (ref[key] as string).length > MAX_FINGERPRINT_CODE_UNITS)) throw new Error(`Finding identity ${key} is invalid.`);
  if (ref.ruleId !== undefined && !/^(NPM-00[12]|JS-00[12]|OBF-00[1-8]|DEP-00[1-8]|INT-00[1-6])$/.test(ref.ruleId as string)) throw new Error('Finding identity rule ID is unknown.');
  // Evidence prose and opaque original IDs are intentionally excluded: they can
  // contain command text, credentials, or machine-specific paths. Stable
  // structured identity fields provide the portable identity material.
  const safe = (value: unknown): string => redactText(typeof value === 'string' ? value : '');
  return digest('base-v1', [ref.evidenceIdentity, safe(ref.ruleId), safe(ref.category), safe(ref.packageInstanceIdentity), safe(ref.sourceIdentity),
    location?.line ?? null, location?.column ?? null, ref.lifecycleScript ?? '', safe(ref.dependencyName),
    safe(ref.dependencySpecifier), safe(ref.dependencyType), safe(ref.installedPath), safe(ref.dependencyScope), safe(ref.integrityStatus)]);
}
export function threatFingerprint(item: ThreatFinding, supportingFingerprints: readonly string[]): string {
  const threat = safeRecord(item, ['threatIdentity','ruleId','name','description','severity','packageIdentity','packageInstanceIdentity','dependencyScope','indicatorConfidence','packageAttributionConfidence','evidenceConfidence','confidenceExplanation','supportingEvidence','unverifiedRelationships','explanation'], 'Threat identity');
  if (typeof threat.ruleId !== 'string' || !/^SCT-00[1-8]$/.test(threat.ruleId) || typeof threat.packageIdentity !== 'string' || threat.packageIdentity.length > MAX_FINGERPRINT_CODE_UNITS) throw new Error('Threat identity is invalid.');
  if (threat.supportingEvidence !== undefined) {
    if (!Array.isArray(threat.supportingEvidence) || Object.getPrototypeOf(threat.supportingEvidence) !== Array.prototype || threat.supportingEvidence.length > 10_000 || Reflect.ownKeys(threat.supportingEvidence).length !== threat.supportingEvidence.length + 1) throw new Error('Threat evidence must be a bounded ordinary dense array.');
    for (let index = 0; index < threat.supportingEvidence.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(threat.supportingEvidence, String(index));
      if (descriptor === undefined || !('value' in descriptor) || descriptor.value === null || typeof descriptor.value !== 'object' || Array.isArray(descriptor.value) || Object.getPrototypeOf(descriptor.value) !== Object.prototype) throw new Error('Threat evidence references must be ordinary records.');
      safeRecord(descriptor.value, ['evidenceIdentity','originalIdentity','evidenceKind','ruleId','category','provenance','sourceIdentity','lifecycleScript','lifecycleCommand','location','dependencyName','dependencySpecifier','relatedReference','dependencyType','dependencyScope','installedPath','integrityStatus','evidenceSummary','packageInstanceIdentity','packageInstanceRelationship'], 'Threat evidence reference');
    }
  }
  if (!Array.isArray(supportingFingerprints) || Object.getPrototypeOf(supportingFingerprints) !== Array.prototype || supportingFingerprints.length > 10_000 ||
    Reflect.ownKeys(supportingFingerprints).length !== supportingFingerprints.length + 1 || Object.getOwnPropertySymbols(supportingFingerprints).length !== 0) throw new Error('Supporting fingerprints must be a bounded ordinary dense array.');
  const fingerprints: string[] = [];
  let materialUnits = (threat.ruleId as string).length + (threat.packageIdentity as string).length + 64;
  for (let index = 0; index < supportingFingerprints.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(supportingFingerprints, String(index));
    if (descriptor === undefined || !('value' in descriptor) || typeof descriptor.value !== 'string' || !/^base-v1:[a-f0-9]{64}$/.test(descriptor.value)) throw new Error('Supporting fingerprint array is invalid.');
    materialUnits += descriptor.value.length + 3;
    if (materialUnits > MAX_FINGERPRINT_CODE_UNITS) throw new Error('Threat fingerprint material exceeds its configured limit.');
    fingerprints.push(descriptor.value);
  }
  for (const key of ['packageInstanceIdentity','dependencyScope'] as const) if (threat[key] !== undefined && (typeof threat[key] !== 'string' || (threat[key] as string).length > MAX_FINGERPRINT_CODE_UNITS)) throw new Error(`Threat ${key} is invalid.`);
  return digest('threat-v1', [threat.ruleId, redactText(threat.packageIdentity), redactText(typeof threat.packageInstanceIdentity === 'string' ? threat.packageInstanceIdentity : ''), threat.dependencyScope ?? '', fingerprints.sort()]);
}
