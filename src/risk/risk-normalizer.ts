import type {
  RiskCategory,
  RiskFinding,
  RiskFindingOrigin,
  RiskRuleId,
  RiskSourceLocation,
} from './risk.types.js';
import {
  MAX_RISK_FINDINGS,
  MAX_RISK_INPUT_TEXT_LENGTH,
  RISK_WEIGHTS,
} from './risk.weights.js';
import type { Severity } from '../detection/detection.types.js';
import type { DependencyType } from '../dependencies/dependency.types.js';
import type { IntegrityConflictEvidence } from '../integrity/integrity.types.js';
import { MAX_INTEGRITY_IDENTITY_LENGTH, MAX_INTEGRITY_METADATA_SOURCES } from '../integrity/integrity-verifier.js';

const SEVERITIES = new Set(['low', 'medium', 'high', 'critical']);
const CATEGORIES = new Set([
  'network',
  'execution',
  'encoding',
  'permissions',
  'environment',
  'sensitive-files',
  'filesystem',
  'obfuscation',
  'dependency',
  'integrity',
]);
const LIFECYCLE_NAMES = new Set(['preinstall', 'install', 'postinstall']);
const DEPENDENCY_TYPES = new Set(['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']);
const INTEGRITY_STATUSES = new Set(['match', 'mismatch', 'missing-metadata', 'invalid-metadata',
  'unsupported-algorithm', 'weak-algorithm', 'unsupported-syntax', 'conflicting-metadata', 'unverified']);
const RULE_ORIGINS: Readonly<Record<string, RiskFindingOrigin>> = Object.freeze({
  'NPM-001': 'lifecycle',
  'NPM-002': 'lifecycle',
  'JS-001': 'javascript',
  'JS-002': 'javascript',
  'OBF-001': 'obfuscation',
  'OBF-002': 'obfuscation',
  'OBF-003': 'obfuscation',
  'OBF-004': 'obfuscation',
  'OBF-005': 'obfuscation',
  'OBF-006': 'obfuscation',
  'OBF-007': 'obfuscation',
  'OBF-008': 'obfuscation',
  'DEP-001': 'dependency',
  'DEP-002': 'dependency',
  'DEP-003': 'dependency',
  'DEP-004': 'dependency',
  'DEP-005': 'dependency',
  'DEP-006': 'dependency',
  'DEP-007': 'dependency',
  'DEP-008': 'dependency',
  'INT-001': 'integrity',
  'INT-002': 'integrity',
  'INT-003': 'integrity',
  'INT-004': 'integrity',
  'INT-005': 'integrity',
  'INT-006': 'integrity',
});

interface RiskInputBuckets {
  readonly lifecycleFindings: readonly unknown[];
  readonly javascriptFindings: readonly unknown[];
  readonly obfuscationFindings: readonly unknown[];
  readonly dependencyFindings: readonly unknown[];
  readonly integrityFindings: readonly unknown[];
  readonly lifecycleFilePath?: string;
}

const LOCATION_KEYS = ['line', 'column'] as const;

/**
 * Risk assessment accepts ordinary, non-Proxy data records and standard dense
 * arrays containing supported detector findings. Property descriptors are
 * checked before values are consumed, so accessor properties are rejected
 * without invoking their getters. Arbitrary JavaScript Proxy objects and
 * hostile same-process executable objects are outside this API's trust
 * boundary: descriptor and prototype inspection can itself trigger Proxy
 * traps and cannot safely neutralize them.
 */
function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function hasOnlyAllowedKeys(value: object, allowedKeys: readonly string[], label: string): void {
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new Error(`${label} must not contain symbol properties.`);
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (!allowedKeys.includes(key)) {
      throw new Error(`${label} contains unsupported property ${key}.`);
    }
  }
}

function readOwnDataProperty(value: object, key: string, label: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  if (descriptor === undefined) {
    throw new Error(`${label} is missing required own property ${key}.`);
  }
  if (!Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
    throw new Error(`${label} property ${key} must be a data property; accessors are not supported.`);
  }
  return descriptor.value;
}

function requireRecordShape(
  value: unknown,
  requiredKeys: readonly string[],
  optionalKeys: readonly string[],
  label: string,
): Record<string, unknown> {
  if (!isPlainRecord(value)) {
    throw new Error(`${label} must be an object represented by an ordinary plain data record.`);
  }
  hasOnlyAllowedKeys(value, [...requiredKeys, ...optionalKeys], label);
  for (const key of requiredKeys) {
    readOwnDataProperty(value, key, label);
  }
  for (const key of optionalKeys) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor !== undefined && !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
      throw new Error(`${label} property ${key} must be a data property; accessors are not supported.`);
    }
  }
  return value;
}

interface DenseArrayView {
  readonly values: readonly unknown[];
  readonly length: number;
}

function readDenseArrayLength(value: unknown, label: string): number {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) {
    throw new Error(`${label} must be a standard dense array.`);
  }
  const lengthDescriptor = Object.getOwnPropertyDescriptor(value, 'length');
  if (lengthDescriptor === undefined || !Object.prototype.hasOwnProperty.call(lengthDescriptor, 'value') ||
    !Number.isSafeInteger(lengthDescriptor.value) || lengthDescriptor.value < 0) {
    throw new Error(`${label} must have a valid own data length.`);
  }
  const length = lengthDescriptor.value;
  return length;
}

function readDenseArray(value: unknown, expectedLength: number, label: string): DenseArrayView {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) {
    throw new Error(`${label} must be a standard dense array.`);
  }
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new Error(`${label} must not override its iterator or contain symbol properties.`);
  }
  const ownNames = Object.getOwnPropertyNames(value);
  if (ownNames.length !== expectedLength + 1 || !ownNames.includes('length')) {
    throw new Error(`${label} must not contain sparse indices or unsupported properties.`);
  }

  const values: unknown[] = [];
  for (let index = 0; index < expectedLength; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined) {
      throw new Error(`${label} must not contain sparse indices.`);
    }
    if (!Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
      throw new Error(`${label} elements must be data properties; accessors are not supported.`);
    }
    values.push(descriptor.value);
  }
  return { values, length: expectedLength };
}

function requireString(value: unknown, fieldName: string): string {
  if (typeof value !== 'string') {
    throw new Error(`Risk finding ${fieldName} must be a string.`);
  }
  return value;
}

function isSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value);
}

function isRiskRuleId(value: string): value is RiskRuleId {
  return Object.prototype.hasOwnProperty.call(RISK_WEIGHTS, value);
}

function isSeverity(value: string): value is Severity {
  return SEVERITIES.has(value);
}

function isRiskCategory(value: string): value is RiskCategory {
  return CATEGORIES.has(value);
}

function isLifecycleName(value: string): value is NonNullable<RiskFinding['lifecycleScript']> {
  return LIFECYCLE_NAMES.has(value);
}

function isDependencyType(value: string): value is DependencyType {
  return DEPENDENCY_TYPES.has(value);
}

function requireLocation(value: unknown): RiskSourceLocation {
  const record = requireRecordShape(value, LOCATION_KEYS, [], 'Risk finding source location');
  const line = readOwnDataProperty(record, 'line', 'Risk finding source location');
  const column = readOwnDataProperty(record, 'column', 'Risk finding source location');
  if (!isSafeInteger(line) || !isSafeInteger(column) || line < 1 || column < 0) {
    throw new Error('Risk finding source location must contain a positive line and non-negative column.');
  }
  return { line, column };
}

function requireInputBuckets(value: unknown): RiskInputBuckets {
  const record = requireRecordShape(
    value,
    [],
    ['lifecycleFindings', 'javascriptFindings', 'obfuscationFindings', 'dependencyFindings', 'integrityFindings', 'lifecycleFilePath'],
    'Risk assessment input',
  );
  if (
    Object.getOwnPropertyDescriptor(record, 'lifecycleFindings') === undefined ||
    Object.getOwnPropertyDescriptor(record, 'javascriptFindings') === undefined ||
    Object.getOwnPropertyDescriptor(record, 'obfuscationFindings') === undefined
  ) {
    throw new Error('Risk assessment input must provide lifecycle, JavaScript, and obfuscation finding arrays.');
  }
  const lifecycleArray = readOwnDataProperty(record, 'lifecycleFindings', 'Risk assessment input');
  const javascriptArray = readOwnDataProperty(record, 'javascriptFindings', 'Risk assessment input');
  const obfuscationArray = readOwnDataProperty(record, 'obfuscationFindings', 'Risk assessment input');
  const dependencyDescriptor = Object.getOwnPropertyDescriptor(record, 'dependencyFindings');
  const integrityDescriptor = Object.getOwnPropertyDescriptor(record, 'integrityFindings');
  let dependencyArray: unknown = [];
  if (dependencyDescriptor !== undefined) {
    if (!Object.prototype.hasOwnProperty.call(dependencyDescriptor, 'value')) {
      throw new Error('Risk assessment input property dependencyFindings must be a data property.');
    }
    dependencyArray = dependencyDescriptor.value;
  }
  let integrityArray: unknown = [];
  if (integrityDescriptor !== undefined) {
    if (!Object.prototype.hasOwnProperty.call(integrityDescriptor, 'value')) {
      throw new Error('Risk assessment input property integrityFindings must be a data property.');
    }
    integrityArray = integrityDescriptor.value;
  }
  const lifecycleLength = readDenseArrayLength(lifecycleArray, 'Risk lifecycle findings');
  const javascriptLength = readDenseArrayLength(javascriptArray, 'Risk JavaScript findings');
  const obfuscationLength = readDenseArrayLength(obfuscationArray, 'Risk obfuscation findings');
  const dependencyLength = readDenseArrayLength(dependencyArray, 'Risk dependency findings');
  const integrityLength = readDenseArrayLength(integrityArray, 'Risk integrity findings');
  if (lifecycleLength + javascriptLength + obfuscationLength + dependencyLength + integrityLength > MAX_RISK_FINDINGS) {
    throw new Error(`Risk finding count exceeds the maximum of ${MAX_RISK_FINDINGS}.`);
  }
  const lifecycleView = readDenseArray(lifecycleArray, lifecycleLength, 'Risk lifecycle findings');
  const javascriptView = readDenseArray(javascriptArray, javascriptLength, 'Risk JavaScript findings');
  const obfuscationView = readDenseArray(obfuscationArray, obfuscationLength, 'Risk obfuscation findings');
  const dependencyView = readDenseArray(dependencyArray, dependencyLength, 'Risk dependency findings');
  const integrityView = readDenseArray(integrityArray, integrityLength, 'Risk integrity findings');

  const lifecycleFilePath = Object.getOwnPropertyDescriptor(record, 'lifecycleFilePath')?.value;
  if (lifecycleFilePath !== undefined && typeof lifecycleFilePath !== 'string') {
    throw new Error('Risk lifecycle file path must be a string when provided.');
  }
  if (typeof lifecycleFilePath === 'string' && lifecycleFilePath.trim().length === 0) {
    throw new Error('Risk lifecycle file path must not be empty or whitespace-only.');
  }
  return {
    lifecycleFindings: lifecycleView.values,
    javascriptFindings: javascriptView.values,
    obfuscationFindings: obfuscationView.values,
    dependencyFindings: dependencyView.values,
    integrityFindings: integrityView.values,
    ...(lifecycleFilePath === undefined ? {} : { lifecycleFilePath }),
  };
}

/**
 * Normalize detector reports from ordinary, non-Proxy records and standard
 * dense arrays. Accessor properties, inherited record fields, custom array
 * iterators, sparse arrays, and unsupported object shapes are rejected without
 * calling their methods or getters. Arbitrary Proxies and hostile same-process
 * executable objects are outside the supported trust boundary; JavaScript
 * property-descriptor/prototype operations cannot neutralize Proxy traps.
 */
export function normalizeRiskFindings(input: unknown): RiskFinding[] {
  const buckets = requireInputBuckets(input);
  const normalized: RiskFinding[] = [];
  let cumulativeTextLength = 0;

  const addText = (text: string): string => {
    if (text.length > MAX_RISK_INPUT_TEXT_LENGTH - cumulativeTextLength) {
      throw new Error(
        `Risk input text exceeds the maximum of ${MAX_RISK_INPUT_TEXT_LENGTH} UTF-16 code units.`,
      );
    }
    cumulativeTextLength += text.length;
    return text;
  };

  const append = (
    rawFinding: unknown,
    origin: RiskFindingOrigin,
    optionalFilePath?: string,
  ): void => {
    const requiredKeys = origin === 'lifecycle'
      ? ['ruleId', 'name', 'description', 'severity', 'category', 'lifecycleScript', 'command', 'matchedText']
      : origin === 'javascript'
        ? ['ruleId', 'name', 'description', 'severity', 'category', 'filePath', 'nodeType', 'location', 'matchedSource']
        : origin === 'obfuscation'
          ? ['ruleId', 'name', 'description', 'severity', 'category', 'filePath', 'nodeType', 'location', 'matchedSource', 'evidence']
          : origin === 'dependency'
            ? ['ruleId', 'name', 'description', 'severity', 'category', 'dependencyName', 'specifier', 'dependencyType', 'sourceIdentity']
            : ['ruleId', 'name', 'description', 'severity', 'category', 'artifactIdentity', 'expectedMetadataIdentity', 'verificationStatus'];
    const optionalKeys = origin === 'dependency' ? ['installedPath', 'resolved', 'relatedReference', 'scope']
      : origin === 'integrity' ? ['algorithm', 'expectedDigest', 'actualDigest', 'conflictEvidence'] : [];
    const rawRecord = requireRecordShape(rawFinding, requiredKeys, optionalKeys, `Risk ${origin} finding`);

    const ruleId = addText(requireString(readOwnDataProperty(rawRecord, 'ruleId', `Risk ${origin} finding`), 'ruleId'));
    if (!isRiskRuleId(ruleId)) {
      throw new Error(`Unknown risk rule ID: ${ruleId}.`);
    }
    const expectedOrigin = RULE_ORIGINS[ruleId];
    if (expectedOrigin !== origin) {
      throw new Error(`Risk rule ${ruleId} does not belong to the ${origin} finding origin.`);
    }

    const name = addText(requireString(readOwnDataProperty(rawRecord, 'name', `Risk ${origin} finding`), 'name'));
    const description = addText(requireString(readOwnDataProperty(rawRecord, 'description', `Risk ${origin} finding`), 'description'));
    const severity = addText(requireString(readOwnDataProperty(rawRecord, 'severity', `Risk ${origin} finding`), 'severity'));
    if (!isSeverity(severity)) {
      throw new Error(`Risk finding ${ruleId} has an invalid severity.`);
    }
    const category = addText(requireString(readOwnDataProperty(rawRecord, 'category', `Risk ${origin} finding`), 'category'));
    if (!isRiskCategory(category)) {
      throw new Error(`Risk finding ${ruleId} has an invalid category.`);
    }

    let filePath: string | undefined;
    let nodeType: string | undefined;
    let location: RiskSourceLocation | undefined;
    let lifecycleScript: RiskFinding['lifecycleScript'];
    let command: string | undefined;
    let matchedText: string | undefined;
    let evidence: string | undefined;
    let sourceIdentity: string | undefined;
    let dependencyName: string | undefined;
    let dependencySpecifier: string | undefined;
    let dependencyType: DependencyType | undefined;
    let installedPath: string | undefined;
    let resolved: string | undefined;
    let relatedReference: string | undefined;
    let dependencyScope: RiskFinding['dependencyScope'];
    let artifactIdentity: string | undefined;
    let expectedMetadataIdentity: string | undefined;
    let integrityStatus: RiskFinding['integrityStatus'];
    let integrityAlgorithm: string | undefined;
    let expectedDigest: string | undefined;
    let actualDigest: string | undefined;
    let conflictEvidence: readonly IntegrityConflictEvidence[] | undefined;

    if (origin === 'lifecycle') {
      if (optionalFilePath !== undefined) {
        filePath = addText(optionalFilePath);
      }
      const scriptName = addText(requireString(readOwnDataProperty(rawRecord, 'lifecycleScript', `Risk ${origin} finding`), 'lifecycleScript'));
      if (!isLifecycleName(scriptName)) {
        throw new Error(`Risk finding ${ruleId} has an invalid lifecycle script name.`);
      }
      lifecycleScript = scriptName;
      command = addText(requireString(readOwnDataProperty(rawRecord, 'command', `Risk ${origin} finding`), 'command'));
      matchedText = addText(requireString(readOwnDataProperty(rawRecord, 'matchedText', `Risk ${origin} finding`), 'matchedText'));
    } else if (origin === 'dependency') {
      sourceIdentity = addText(requireString(readOwnDataProperty(rawRecord, 'sourceIdentity', `Risk ${origin} finding`), 'sourceIdentity'));
      if (sourceIdentity.trim().length === 0) throw new Error('Risk dependency finding sourceIdentity must not be blank.');
      filePath = sourceIdentity;
      dependencyName = addText(requireString(readOwnDataProperty(rawRecord, 'dependencyName', `Risk ${origin} finding`), 'dependencyName'));
      dependencySpecifier = addText(requireString(readOwnDataProperty(rawRecord, 'specifier', `Risk ${origin} finding`), 'specifier'));
      const rawDependencyType = addText(requireString(readOwnDataProperty(rawRecord, 'dependencyType', `Risk ${origin} finding`), 'dependencyType'));
      if (!isDependencyType(rawDependencyType)) throw new Error('Risk dependency finding has an invalid dependency type.');
      dependencyType = rawDependencyType;
      for (const key of optionalKeys) {
        const descriptor = Object.getOwnPropertyDescriptor(rawRecord, key);
        if (descriptor !== undefined) {
          if (typeof descriptor.value !== 'string') throw new Error(`Risk dependency finding ${key} must be a string.`);
          const fieldValue = addText(descriptor.value);
          if (key === 'installedPath') installedPath = fieldValue;
          else if (key === 'resolved') resolved = fieldValue;
          else if (key === 'relatedReference') relatedReference = fieldValue;
          else {
            if (fieldValue !== 'manifest' && fieldValue !== 'reachable-lockfile' && fieldValue !== 'unreachable-lockfile') {
              throw new Error('Risk dependency finding scope is invalid.');
            }
            dependencyScope = fieldValue;
          }
        }
      }
    } else if (origin === 'integrity') {
      const conflictDescriptor = Object.getOwnPropertyDescriptor(rawRecord, 'conflictEvidence');
      if (ruleId === 'INT-005' && conflictDescriptor === undefined) {
        throw new Error('Risk INT-005 finding requires structured conflict evidence.');
      }
      if (ruleId !== 'INT-005' && conflictDescriptor !== undefined) {
        throw new Error('Structured conflict evidence is only valid on INT-005 findings.');
      }
      artifactIdentity = addText(requireString(readOwnDataProperty(rawRecord, 'artifactIdentity', `Risk ${origin} finding`), 'artifactIdentity'));
      expectedMetadataIdentity = addText(requireString(readOwnDataProperty(rawRecord, 'expectedMetadataIdentity', `Risk ${origin} finding`), 'expectedMetadataIdentity'));
      if (artifactIdentity.length === 0 || expectedMetadataIdentity.length === 0) {
        throw new Error('Risk integrity finding identities must not be empty.');
      }
      const rawStatus = addText(requireString(readOwnDataProperty(rawRecord, 'verificationStatus', `Risk ${origin} finding`), 'verificationStatus'));
      if (!INTEGRITY_STATUSES.has(rawStatus)) throw new Error('Risk integrity finding has an invalid verification status.');
      if (ruleId === 'INT-005' && rawStatus !== 'conflicting-metadata') {
        throw new Error('Risk INT-005 finding must identify a conflicting metadata status.');
      }
      integrityStatus = rawStatus as NonNullable<RiskFinding['integrityStatus']>;
      filePath = artifactIdentity;
      for (const key of optionalKeys) {
        const descriptor = Object.getOwnPropertyDescriptor(rawRecord, key);
        if (descriptor === undefined) continue;
        if (key === 'conflictEvidence') {
          const evidenceLength = readDenseArrayLength(descriptor.value, 'Risk integrity conflict evidence');
          if (evidenceLength > 3) throw new Error('Risk integrity conflict evidence exceeds the algorithm count limit.');
          const evidenceView = readDenseArray(descriptor.value, evidenceLength, 'Risk integrity conflict evidence');
          const normalizedEvidence: IntegrityConflictEvidence[] = [];
          const seenConflictAlgorithms = new Set<string>();
          for (const rawEvidence of evidenceView.values) {
            const evidenceRecord = requireRecordShape(rawEvidence, ['algorithm', 'sourceIdentities'], [], 'Risk integrity conflict entry');
            const rawAlgorithm = requireString(readOwnDataProperty(evidenceRecord, 'algorithm', 'Risk integrity conflict entry'), 'algorithm');
            if (rawAlgorithm !== 'sha256' && rawAlgorithm !== 'sha384' && rawAlgorithm !== 'sha512') {
              throw new Error('Risk integrity conflict algorithm is unsupported.');
            }
            if (seenConflictAlgorithms.has(rawAlgorithm)) throw new Error('Risk integrity conflict algorithms must be unique.');
            seenConflictAlgorithms.add(rawAlgorithm);
            const rawIdentities = readOwnDataProperty(evidenceRecord, 'sourceIdentities', 'Risk integrity conflict entry');
            const identityLength = readDenseArrayLength(rawIdentities, 'Risk integrity conflict source identities');
            if (identityLength < 2 || identityLength > MAX_INTEGRITY_METADATA_SOURCES) {
              throw new Error('Risk integrity conflict source identity count is outside its supported range.');
            }
            const identities = readDenseArray(rawIdentities, identityLength, 'Risk integrity conflict source identities').values.map((rawIdentity) => {
              if (typeof rawIdentity !== 'string' || rawIdentity.length === 0 || rawIdentity.length > MAX_INTEGRITY_IDENTITY_LENGTH) {
                throw new Error('Risk integrity conflict source identity is invalid.');
              }
              return addText(rawIdentity);
            }).sort();
            if (new Set(identities).size !== identities.length) throw new Error('Risk integrity conflict source identities must be unique.');
            normalizedEvidence.push({ algorithm: rawAlgorithm, sourceIdentities: identities });
          }
          if (ruleId === 'INT-005' && normalizedEvidence.length === 0) {
            throw new Error('Risk INT-005 finding requires at least one conflict evidence group.');
          }
          normalizedEvidence.sort((left, right) => left.algorithm < right.algorithm ? -1 : left.algorithm > right.algorithm ? 1 : 0);
          conflictEvidence = normalizedEvidence;
          continue;
        }
        if (typeof descriptor.value !== 'string') throw new Error(`Risk integrity finding ${key} must be a string.`);
        const fieldValue = addText(descriptor.value);
        if (key === 'algorithm') integrityAlgorithm = fieldValue;
        else if (key === 'expectedDigest') expectedDigest = fieldValue;
        else actualDigest = fieldValue;
      }
    } else {
      const suppliedFilePath = requireString(readOwnDataProperty(rawRecord, 'filePath', `Risk ${origin} finding`), 'filePath');
      if (suppliedFilePath.trim().length === 0) {
        throw new Error(`Risk ${origin} finding filePath must not be empty or whitespace-only.`);
      }
      filePath = addText(suppliedFilePath);
      nodeType = addText(requireString(readOwnDataProperty(rawRecord, 'nodeType', `Risk ${origin} finding`), 'nodeType'));
      location = requireLocation(readOwnDataProperty(rawRecord, 'location', `Risk ${origin} finding`));
      matchedText = addText(requireString(readOwnDataProperty(rawRecord, 'matchedSource', `Risk ${origin} finding`), 'matchedSource'));
      if (origin === 'obfuscation') {
        evidence = addText(requireString(readOwnDataProperty(rawRecord, 'evidence', `Risk ${origin} finding`), 'evidence'));
      }
    }

    const normalizedFinding: RiskFinding = {
      ruleId,
      name,
      description,
      severity,
      category,
      origin,
      ...(filePath === undefined ? {} : { filePath }),
      ...(nodeType === undefined ? {} : { nodeType }),
      ...(location === undefined ? {} : { location }),
      ...(lifecycleScript === undefined ? {} : { lifecycleScript }),
      ...(command === undefined ? {} : { command }),
      ...(matchedText === undefined ? {} : { matchedText }),
      ...(evidence === undefined ? {} : { evidence }),
      ...(sourceIdentity === undefined ? {} : { sourceIdentity }),
      ...(dependencyName === undefined ? {} : { dependencyName }),
      ...(dependencySpecifier === undefined ? {} : { dependencySpecifier }),
      ...(dependencyType === undefined ? {} : { dependencyType }),
      ...(installedPath === undefined ? {} : { installedPath }),
      ...(resolved === undefined ? {} : { resolved }),
      ...(relatedReference === undefined ? {} : { relatedReference }),
      ...(dependencyScope === undefined ? {} : { dependencyScope }),
      ...(artifactIdentity === undefined ? {} : { artifactIdentity }),
      ...(expectedMetadataIdentity === undefined ? {} : { expectedMetadataIdentity }),
      ...(integrityStatus === undefined ? {} : { integrityStatus }),
      ...(integrityAlgorithm === undefined ? {} : { integrityAlgorithm }),
      ...(expectedDigest === undefined ? {} : { expectedDigest }),
      ...(actualDigest === undefined ? {} : { actualDigest }),
      ...(conflictEvidence === undefined ? {} : { conflictEvidence }),
    };
    normalized.push(normalizedFinding);
  };

  for (const finding of buckets.lifecycleFindings) {
    append(finding, 'lifecycle', buckets.lifecycleFilePath);
  }
  for (const finding of buckets.javascriptFindings) {
    append(finding, 'javascript');
  }
  for (const finding of buckets.obfuscationFindings) {
    append(finding, 'obfuscation');
  }
  for (const finding of buckets.dependencyFindings) {
    append(finding, 'dependency');
  }
  for (const finding of buckets.integrityFindings) {
    append(finding, 'integrity');
  }

  return normalized;
}
