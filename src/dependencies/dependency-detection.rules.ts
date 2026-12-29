import { classifyDependencySpecifier, effectiveDependencyClassification } from './dependency-specifier.js';
import type { DependencyDetectionContext, DependencyDetectionRule, DependencyRuleId, DependencyType } from './dependency.types.js';

/** Small offline examples only; this is not a vulnerability or package reputation database. */
export const DEFAULT_TYPOSQUATTING_REFERENCE_NAMES: readonly string[] = Object.freeze([
  'axios', 'chalk', 'debug', 'express', 'lodash', 'react', 'request', 'semver', 'typescript', 'webpack', 'yargs', 'zod',
]);
/** Legitimate private and alternate registries must be explicitly configured by callers. */
export const DEFAULT_REGISTRY_HOSTS: readonly string[] = Object.freeze(['registry.npmjs.org']);
// Config lists are small; banded edit distance limits each name comparison.
export const MAX_TYPOSQUATTING_REFERENCE_NAMES = 512;
export const MAX_REGISTRY_HOSTS = 64;
export const MAX_TYPOSQUATTING_COMPARISON_WORK = 10_000_000;

const METADATA: Readonly<Record<DependencyRuleId, Omit<DependencyDetectionRule, 'match'>>> = Object.freeze({
  'DEP-001': { id: 'DEP-001', name: 'Unrestricted dependency version range', description: 'Dependency uses an unrestricted version range.', severity: 'low', weight: 5 },
  'DEP-002': { id: 'DEP-002', name: 'Mutable dependency registry tag', description: 'Dependency uses a mutable registry tag.', severity: 'low', weight: 5 },
  'DEP-003': { id: 'DEP-003', name: 'Git dependency source', description: 'Dependency is declared from a Git source.', severity: 'medium', weight: 10 },
  'DEP-004': { id: 'DEP-004', name: 'Remote archive dependency source', description: 'Dependency is declared from a remote archive.', severity: 'medium', weight: 15 },
  'DEP-005': { id: 'DEP-005', name: 'Local dependency source', description: 'Dependency is declared from a local file or directory source.', severity: 'low', weight: 5 },
  'DEP-006': { id: 'DEP-006', name: 'Potential dependency name typosquatting', description: 'Dependency name is similar to an offline reference package name; similarity is not evidence of malicious intent.', severity: 'medium', weight: 20 },
  'DEP-007': { id: 'DEP-007', name: 'Resolved registry archive missing integrity metadata', description: 'Resolved registry archive has no integrity metadata where integrity is expected.', severity: 'low', weight: 5 },
  'DEP-008': { id: 'DEP-008', name: 'Unexpected dependency registry host', description: 'Resolved dependency archive uses a registry host outside the configured allowlist.', severity: 'medium', weight: 20 },
});

function finding(
  context: DependencyDetectionContext,
  ruleId: DependencyRuleId,
  relatedReference?: string,
) {
  const rule = METADATA[ruleId];
  return {
    ruleId: rule.id,
    name: rule.name,
    description: rule.description,
    severity: rule.severity,
    category: 'dependency' as const,
    dependencyName: context.dependencyName,
    specifier: context.specifier,
    dependencyType: context.dependencyType,
    sourceIdentity: context.sourceIdentity,
    ...(context.packageRecord === undefined ? {} : { installedPath: context.packageRecord.installedPath }),
    ...(context.packageRecord?.resolved === undefined ? {} : { resolved: context.packageRecord.resolved }),
    ...(relatedReference === undefined ? {} : { relatedReference }),
    scope: context.scope,
  };
}

function nameParts(name: string): { readonly scope: string; readonly name: string } {
  if (!name.startsWith('@')) return { scope: '', name };
  const slash = name.indexOf('/');
  if (slash < 0) return { scope: name, name: '' };
  return { scope: name.slice(0, slash), name: name.slice(slash + 1) };
}

function boundedDistance(left: string, right: string, maximum: number, consume: () => void): number {
  if (Math.abs(left.length - right.length) > maximum) return maximum + 1;
  let previous = Array.from({ length: right.length + 1 }, (_, index) => index);
  let current = new Array<number>(right.length + 1);
  for (let row = 1; row <= left.length; row += 1) {
    current[0] = row;
    let rowMinimum = row;
    const start = Math.max(1, row - maximum);
    const end = Math.min(right.length, row + maximum);
    for (let column = start; column <= end; column += 1) {
      consume();
      const substitution = (previous[column - 1] ?? maximum + 1) +
        (left.charCodeAt(row - 1) === right.charCodeAt(column - 1) ? 0 : 1);
      const deletion = (previous[column] ?? maximum + 1) + 1;
      const insertion = (current[column - 1] ?? maximum + 1) + 1;
      const distance = Math.min(substitution, deletion, insertion);
      current[column] = distance;
      rowMinimum = Math.min(rowMinimum, distance);
    }
    if (rowMinimum > maximum) return maximum + 1;
    const swap = previous;
    previous = current;
    current = swap;
    current.fill(maximum + 1);
  }
  return previous[right.length] ?? maximum + 1;
}

function potentialTypo(context: DependencyDetectionContext): string | undefined {
  const candidateName = context.declaration?.classification.aliasTarget ?? context.dependencyName;
  if (candidateName.length > 214) return undefined;
  const candidate = nameParts(candidateName.toLowerCase());
  if (candidate.name.length < 4) return undefined;
  const threshold = candidate.name.length >= 12 ? 2 : 1;
  for (const referenceName of context.referenceNames) {
    context.consumeTypoWork();
    const reference = nameParts(referenceName.toLowerCase());
    if (candidate.scope !== reference.scope || candidate.name === reference.name || reference.name.length < 4) continue;
    if (boundedDistance(candidate.name, reference.name, threshold, context.consumeTypoWork) <= threshold) {
      return referenceName;
    }
  }
  return undefined;
}

function archiveUrl(context: DependencyDetectionContext): URL | undefined {
  if (context.packageRecord?.resolved === undefined) return undefined;
  const classified = classifyDependencySpecifier(context.packageRecord.resolved);
  if (classified.kind !== 'remote-archive') return undefined;
  try {
    const url = new URL(context.packageRecord.resolved);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return undefined;
    return url;
  } catch {
    return undefined;
  }
}

const RULES: readonly DependencyDetectionRule[] = [
  {
    ...METADATA['DEP-001'],
    match: (context) => effectiveDependencyClassification(context.declaration?.classification ??
      { kind: 'unknown', original: context.specifier }).kind === 'unrestricted-range'
      ? finding(context, 'DEP-001') : null,
  },
  {
    ...METADATA['DEP-002'],
    match: (context) => effectiveDependencyClassification(context.declaration?.classification ??
      { kind: 'unknown', original: context.specifier }).kind === 'registry-tag'
      ? finding(context, 'DEP-002') : null,
  },
  {
    ...METADATA['DEP-003'],
    match: (context) => effectiveDependencyClassification(context.declaration?.classification ??
      { kind: 'unknown', original: context.specifier }).kind === 'git-source'
      ? finding(context, 'DEP-003') : null,
  },
  {
    ...METADATA['DEP-004'],
    match: (context) => effectiveDependencyClassification(context.declaration?.classification ??
      { kind: 'unknown', original: context.specifier }).kind === 'remote-archive'
      ? finding(context, 'DEP-004') : null,
  },
  {
    ...METADATA['DEP-005'],
    match: (context) => effectiveDependencyClassification(context.declaration?.classification ??
      { kind: 'unknown', original: context.specifier }).kind === 'local-source'
      ? finding(context, 'DEP-005') : null,
  },
  {
    ...METADATA['DEP-006'],
    match: (context) => {
      const reference = potentialTypo(context);
      return reference === undefined ? null : finding(context, 'DEP-006', reference);
    },
  },
  {
    ...METADATA['DEP-007'],
    match: (context) => {
      const url = archiveUrl(context);
      const record = context.packageRecord;
      return url !== undefined && context.registryHosts.has(url.hostname.toLowerCase()) &&
        record !== undefined && record.integrity === undefined && !record.link
        ? finding(context, 'DEP-007') : null;
    },
  },
  {
    ...METADATA['DEP-008'],
    match: (context) => {
      const url = archiveUrl(context);
      return url !== undefined && !context.registryHosts.has(url.hostname.toLowerCase())
        ? finding(context, 'DEP-008') : null;
    },
  },
];

export const DEPENDENCY_DETECTION_RULES: readonly DependencyDetectionRule[] = Object.freeze(
  RULES.map((rule) => Object.freeze(rule)),
);

export function dependencyTypeFromLockMetadata(
  record: { readonly dev: boolean; readonly optional: boolean; readonly devOptional: boolean },
): DependencyType {
  if (record.optional || record.devOptional) return 'optionalDependencies';
  if (record.dev) return 'devDependencies';
  return 'dependencies';
}
