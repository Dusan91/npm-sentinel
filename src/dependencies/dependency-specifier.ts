import type { DependencySpecifierClassification } from './dependency.types.js';

const EXACT_VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SIMPLE_RANGE = /^(?:(?:\^|~)\s*|(?:>=?|<=?|=)\s*)\d+(?:\.(?:\d+|[xX*])){0,2}(?:-[0-9A-Za-z.-]+)?$/;
const TAG = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

function parseAliasTarget(aliasBody: string): { target: string; specifier: string } | undefined {
  let separator = -1;
  if (aliasBody.startsWith('@')) {
    const slash = aliasBody.indexOf('/');
    if (slash < 2) return undefined;
    separator = aliasBody.indexOf('@', slash + 1);
  } else {
    separator = aliasBody.indexOf('@');
  }
  const target = separator < 0 ? aliasBody : aliasBody.slice(0, separator);
  const specifier = separator < 0 ? '' : aliasBody.slice(separator + 1);
  if (!/^(?:@[A-Za-z0-9._~-]+\/)?[A-Za-z0-9._~-]+$/.test(target)) return undefined;
  return { target, specifier };
}

function classifyNonAlias(specifier: string): DependencySpecifierClassification['kind'] {
  const normalized = specifier.trim();
  if (/^workspace:/i.test(normalized)) return 'workspace-reference';
  if (/^(?:file|link):/i.test(normalized) || /^(?:\.\.?\/|\/)/.test(normalized)) {
    return 'local-source';
  }
  if (/^(?:git\+|git:|ssh:|github:|gitlab:|bitbucket:|git@[^:\s]+:)/i.test(normalized) ||
    /^https?:\/\/[^\s]+\.git(?:[#?].*)?$/i.test(normalized)) return 'git-source';

  if (/^https?:/i.test(normalized)) {
    try {
      const url = new URL(normalized);
      if (/\.(?:tgz|tar\.gz|tar|zip)$/i.test(url.pathname)) return 'remote-archive';
      return 'unknown';
    } catch {
      return 'unknown';
    }
  }

  if (/^(?:\*|[xX])$/.test(normalized) || /^>=\s*0(?:\.0){0,2}$/.test(normalized)) {
    return 'unrestricted-range';
  }
  if (EXACT_VERSION.test(normalized)) return 'exact-version';
  if (SIMPLE_RANGE.test(normalized) || /^\d+\.x(?:\.x)?$/i.test(normalized) ||
    /^\d+\.\d+\.x$/i.test(normalized) ||
    /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\s+-\s+\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(normalized)) {
    return 'version-range';
  }
  if (TAG.test(normalized) && !/^[vV]?\d/.test(normalized)) return 'registry-tag';
  return 'unknown';
}

/** Conservative npm-like classification. This is not a semver resolver. */
export function classifyDependencySpecifier(specifier: string): DependencySpecifierClassification {
  if (typeof specifier !== 'string') {
    throw new Error('Dependency specifier must be a string.');
  }
  const normalized = specifier.trim();
  if (/^npm:/i.test(normalized)) {
    const alias = parseAliasTarget(normalized.slice(4));
    if (alias === undefined) return { kind: 'unknown', original: specifier };
    return {
      kind: 'npm-alias',
      original: specifier,
      aliasTarget: alias.target,
      ...(alias.specifier.length === 0 ? {} : { aliasSpecifier: alias.specifier }),
    };
  }
  return { kind: classifyNonAlias(normalized), original: specifier };
}

export function effectiveDependencyClassification(
  classification: DependencySpecifierClassification,
): DependencySpecifierClassification {
  if (classification.kind !== 'npm-alias') return classification;
  if (classification.aliasSpecifier === undefined || classification.aliasSpecifier.length === 0) {
    return { kind: 'registry-tag', original: classification.original };
  }
  const nested = classifyNonAlias(classification.aliasSpecifier);
  return { kind: nested, original: classification.original };
}
