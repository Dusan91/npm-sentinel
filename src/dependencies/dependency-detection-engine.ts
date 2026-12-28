import { buildDependencyGraph } from './dependency-graph.js';
import {
  DEFAULT_REGISTRY_HOSTS,
  DEFAULT_TYPOSQUATTING_REFERENCE_NAMES,
  DEPENDENCY_DETECTION_RULES,
  dependencyTypeFromLockMetadata,
  MAX_REGISTRY_HOSTS,
  MAX_TYPOSQUATTING_COMPARISON_WORK,
  MAX_TYPOSQUATTING_REFERENCE_NAMES,
} from './dependency-detection.rules.js';
import type {
  DependencyAnalysisOptions,
  DependencyAnalysisResult,
  DependencyDeclaration,
  DependencyDetectionContext,
  DependencyDetectionRule,
  DependencyManifest,
  DependencySecurityFinding,
  DependencyType,
  ParsedLockfile,
} from './dependency.types.js';

// 300k bounds up to 20k declarations and a substantial lock graph before rules.
export const MAX_DEPENDENCY_RULE_INVOCATIONS = 300_000;
// Mirrors the existing obfuscation raw-finding order of magnitude.
export const MAX_DEPENDENCY_RAW_FINDINGS = 10_000;
export const MAX_DEPENDENCY_FINDING_TEXT_LENGTH = 8_388_608;

interface NormalizedOptions {
  readonly referenceNames: readonly string[];
  readonly registryHosts: ReadonlySet<string>;
}

function readStringList(
  value: unknown,
  fallback: readonly string[],
  label: string,
  maximum: number,
  validate: (entry: string) => string,
): readonly string[] {
  if (value === undefined) return fallback;
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype) {
    throw new Error(`${label} must be a standard array.`);
  }
  const lengthDescriptor = Object.getOwnPropertyDescriptor(value, 'length');
  if (lengthDescriptor === undefined || typeof lengthDescriptor.value !== 'number' ||
    lengthDescriptor.value > maximum) {
    throw new Error(`${label} exceeds the maximum of ${maximum} entries.`);
  }
  if (Object.getOwnPropertySymbols(value).length > 0 || Object.getOwnPropertyNames(value).length !== lengthDescriptor.value + 1) {
    throw new Error(`${label} must be dense and must not override iteration.`);
  }
  const result: string[] = [];
  const seen = new Set<string>();
  for (let index = 0; index < lengthDescriptor.value; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value') ||
      typeof descriptor.value !== 'string') {
      throw new Error(`${label} elements must be own string data properties.`);
    }
    const normalized = validate(descriptor.value);
    if (!seen.has(normalized)) {
      result.push(normalized);
      seen.add(normalized);
    }
  }
  return result;
}

function parseRegistryHost(host: string): string {
  if (host.length === 0 || host.length > 253 || host.trim() !== host || /[\/@?#]/.test(host)) {
    throw new Error(`Invalid dependency registry hostname: ${host}.`);
  }
  try {
    const parsed = new URL(`https://${host}`);
    if (parsed.hostname.length === 0 || parsed.pathname !== '/' || parsed.username.length > 0 || parsed.password.length > 0) {
      throw new Error('invalid hostname fields');
    }
    return parsed.hostname.toLowerCase();
  } catch (error) {
    throw new Error(`Invalid dependency registry hostname: ${host}.`, { cause: error });
  }
}

function normalizeOptions(options: DependencyAnalysisOptions): NormalizedOptions {
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw new Error('Dependency analysis options must be an ordinary object.');
  }
  const prototype = Object.getPrototypeOf(options);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new Error('Dependency analysis options must be an ordinary object.');
  }
  for (const key of Object.getOwnPropertyNames(options)) {
    if (key !== 'registryHosts' && key !== 'typosquattingReferenceNames') {
      throw new Error(`Unsupported dependency analysis option: ${key}.`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(options, key);
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
      throw new Error(`Dependency analysis option ${key} must be a data property.`);
    }
  }
  if (Object.getOwnPropertySymbols(options).length > 0) {
    throw new Error('Dependency analysis options must not contain symbol properties.');
  }
  const referenceValue: unknown = Object.getOwnPropertyDescriptor(options, 'typosquattingReferenceNames')?.value;
  const hostValue: unknown = Object.getOwnPropertyDescriptor(options, 'registryHosts')?.value;
  const referenceNames = readStringList(
    referenceValue,
    DEFAULT_TYPOSQUATTING_REFERENCE_NAMES,
    'Typosquatting reference list',
    MAX_TYPOSQUATTING_REFERENCE_NAMES,
    (name) => {
      if (name.length === 0 || name.length > 214 || !/^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i.test(name)) {
        throw new Error(`Invalid typosquatting reference package name: ${name}.`);
      }
      return name.toLowerCase();
    },
  );
  const registryNames = readStringList(hostValue, DEFAULT_REGISTRY_HOSTS, 'Registry host allowlist', MAX_REGISTRY_HOSTS, parseRegistryHost);
  return { referenceNames, registryHosts: new Set(registryNames) };
}

function createTypoWorkBudget(): () => void {
  let work = 0;
  return () => {
    if (work >= MAX_TYPOSQUATTING_COMPARISON_WORK) {
      throw new Error(`Typosquatting comparison work exceeds the maximum of ${MAX_TYPOSQUATTING_COMPARISON_WORK}.`);
    }
    work += 1;
  };
}

function findingTextLength(finding: DependencySecurityFinding): number {
  return finding.ruleId.length + finding.name.length + finding.description.length +
    finding.severity.length + finding.category.length + finding.dependencyName.length +
    finding.specifier.length + finding.dependencyType.length + finding.sourceIdentity.length +
    (finding.installedPath?.length ?? 0) + (finding.resolved?.length ?? 0) +
    (finding.relatedReference?.length ?? 0);
}

function runRules(
  rules: readonly DependencyDetectionRule[],
  context: DependencyDetectionContext,
  state: { invocations: number; rawFindings: number; findingTextLength: number },
): DependencySecurityFinding[] {
  const matches: DependencySecurityFinding[] = [];
  for (const rule of rules) {
    if (state.invocations >= MAX_DEPENDENCY_RULE_INVOCATIONS) {
      throw new Error(`Dependency rule invocations exceed the maximum of ${MAX_DEPENDENCY_RULE_INVOCATIONS}.`);
    }
    state.invocations += 1;
    const match = rule.match(context);
    if (match === null) continue;
    if (state.rawFindings >= MAX_DEPENDENCY_RAW_FINDINGS) {
      throw new Error(`Dependency raw findings exceed the maximum of ${MAX_DEPENDENCY_RAW_FINDINGS}.`);
    }
    const matchLength = findingTextLength(match);
    if (matchLength > MAX_DEPENDENCY_FINDING_TEXT_LENGTH - state.findingTextLength) {
      throw new Error(`Dependency finding text exceeds the maximum of ${MAX_DEPENDENCY_FINDING_TEXT_LENGTH} UTF-16 code units.`);
    }
    state.rawFindings += 1;
    state.findingTextLength += matchLength;
    matches.push(match);
  }
  return matches;
}

function declarationContext(
  declaration: DependencyDeclaration,
  options: NormalizedOptions,
  consumeTypoWork: () => void,
): DependencyDetectionContext {
  return {
    declaration,
    dependencyName: declaration.name,
    specifier: declaration.specifier,
    dependencyType: declaration.type,
    sourceIdentity: declaration.sourceIdentity,
    referenceNames: options.referenceNames,
    registryHosts: options.registryHosts,
    consumeTypoWork,
  };
}

function lockPackageContext(
  record: ParsedLockfile['packages'][number],
  sourceIdentity: string,
  options: NormalizedOptions,
  consumeTypoWork: () => void,
): DependencyDetectionContext {
  const dependencyType: DependencyType = dependencyTypeFromLockMetadata(record);
  return {
    packageRecord: record,
    dependencyName: record.name ?? '<unknown>',
    specifier: record.resolved ?? record.version ?? '',
    dependencyType,
    sourceIdentity,
    referenceNames: options.referenceNames,
    registryHosts: options.registryHosts,
    consumeTypoWork,
  };
}

/** Run dependency rules over normalized declarations and optional lock records. */
export function analyzeDependencies(
  manifest: DependencyManifest,
  lockfile?: ParsedLockfile,
  suppliedOptions: DependencyAnalysisOptions = {},
): DependencyAnalysisResult {
  const options = normalizeOptions(suppliedOptions);
  const graph = lockfile === undefined ? undefined : buildDependencyGraph(manifest.declarations, lockfile);
  const state = { invocations: 0, rawFindings: 0, findingTextLength: 0 };
  const consumeTypoWork = createTypoWorkBudget();
  const findings: DependencySecurityFinding[] = [];
  const declarationRules = DEPENDENCY_DETECTION_RULES.slice(0, 6);
  const lockRules = DEPENDENCY_DETECTION_RULES.slice(5);
  const directLockIdentities = new Set(
    graph?.edges.filter((edge) => edge.from.startsWith('root:') && edge.to !== null).map((edge) => edge.to) ?? [],
  );

  for (const declaration of manifest.declarations) {
    findings.push(...runRules(declarationRules, declarationContext(declaration, options, consumeTypoWork), state));
  }
  if (lockfile !== undefined) {
    for (const record of lockfile.packages) {
      const identity = `lock:${record.installedPath}`;
      const packageRules = directLockIdentities.has(identity)
        ? DEPENDENCY_DETECTION_RULES.slice(6)
        : lockRules;
      findings.push(...runRules(
        packageRules,
        lockPackageContext(record, lockfile.sourceIdentity, options, consumeTypoWork),
        state,
      ));
    }
  }
  return {
    manifest,
    ...(lockfile === undefined ? {} : { lockfile }),
    ...(graph === undefined ? {} : { graph }),
    findings,
    declarationCount: manifest.declarations.length,
    countsByType: manifest.counts,
  };
}
