import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCli } from '../src/cli.js';
import { buildDependencyGraph, MAX_DEPENDENCY_GRAPH_EDGES, MAX_DEPENDENCY_GRAPH_NODES, MAX_DEPENDENCY_GRAPH_WORK } from '../src/dependencies/dependency-graph.js';
import { analyzeDependencies, MAX_DEPENDENCY_FINDING_TEXT_LENGTH, MAX_DEPENDENCY_RAW_FINDINGS, MAX_DEPENDENCY_RULE_INVOCATIONS } from '../src/dependencies/dependency-detection-engine.js';
import { DEPENDENCY_DETECTION_RULES, MAX_REGISTRY_HOSTS, MAX_TYPOSQUATTING_COMPARISON_WORK, MAX_TYPOSQUATTING_REFERENCE_NAMES } from '../src/dependencies/dependency-detection.rules.js';
import { normalizeDependencyManifest, parseDependencyManifestText, MAX_DEPENDENCY_DECLARATIONS, MAX_DEPENDENCY_NAME_LENGTH, MAX_DEPENDENCY_SOURCE_IDENTITY_LENGTH, MAX_DEPENDENCY_SPECIFIER_LENGTH } from '../src/dependencies/dependency-normalizer.js';
import { MAX_DEPENDENCY_LOCKFILE_BYTES, MAX_DEPENDENCY_MANIFEST_BYTES, readBoundedDependencyFile } from '../src/dependencies/dependency-reader.js';
import { classifyDependencySpecifier } from '../src/dependencies/dependency-specifier.js';
import { MAX_LOCKFILE_DEPENDENCY_DECLARATIONS, MAX_LOCKFILE_PACKAGES, parsePackageLockText } from '../src/dependencies/lockfile-parser.js';
import { assessRisk } from '../src/risk/risk-scoring-engine.js';
import { RISK_WEIGHTS } from '../src/risk/risk.weights.js';
import type { DependencyDeclaration, DependencyManifest, ParsedLockfile } from '../src/dependencies/dependency.types.js';

const fixture = (name: string): string => join(process.cwd(), 'fixtures', 'dependency-security', name);
const originalExitCode = process.exitCode;
afterEach(() => {
  process.exitCode = originalExitCode;
  vi.restoreAllMocks();
});

function tempDirectory(run: (directory: string) => Promise<void> | void): () => Promise<void> {
  return async () => {
    const directory = mkdtempSync(join(tmpdir(), 'npm-sentinel-deps-'));
    try { await run(directory); } finally { rmSync(directory, { recursive: true, force: true }); }
  };
}

function readFixtureManifest(name = 'package.json') {
  return normalizeDependencyManifest(JSON.parse(readFileSync(fixture(name), 'utf8')) as unknown, fixture(name));
}

function readFixtureLock(name = 'package-lock-v3.json') {
  return parsePackageLockText(readFileSync(fixture(name), 'utf8'), fixture(name));
}

async function captureCli(args: readonly string[]): Promise<{ readonly stdout: string; readonly stderr: string; readonly exitCode: number | undefined }> {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const logSpy = vi.spyOn(console, 'log').mockImplementation((...values: unknown[]) => stdout.push(values.map(String).join(' ')));
  const errorSpy = vi.spyOn(console, 'error').mockImplementation((...values: unknown[]) => stderr.push(values.map(String).join(' ')));
  process.exitCode = undefined;
  try {
    await runCli(args);
    return { stdout: stdout.join('\n'), stderr: stderr.join('\n'), exitCode: process.exitCode };
  } finally {
    logSpy.mockRestore();
    errorSpy.mockRestore();
  }
}

describe('dependency manifest normalization', () => {
  it('preserves all four sections, overlapping declarations and scoped names', () => {
    const manifest = readFixtureManifest();
    expect(manifest.counts).toEqual({
      dependencies: 10, devDependencies: 1, peerDependencies: 1, optionalDependencies: 1,
    });
    expect(manifest.declarations.filter((entry) => entry.name === 'react')).toEqual([
      expect.objectContaining({ type: 'dependencies', specifier: '18.2.0' }),
      expect.objectContaining({ type: 'devDependencies', specifier: '^18.3.0' }),
    ]);
    expect(manifest.declarations.some((entry) => entry.name === '@example/widget')).toBe(true);
  });

  it('keeps prototype-sensitive names as data without prototype pollution', () => {
    const manifest = readFixtureManifest();
    const names = new Set(manifest.declarations.map((entry) => entry.name));
    expect(names.has('__proto__')).toBe(true);
    expect(names.has('constructor')).toBe(true);
    expect(names.has('prototype')).toBe(true);
    expect(Reflect.get({}, 'polluted')).toBeUndefined();
  });

  it('rejects malformed sections, non-string specifiers and invalid names', () => {
    expect(() => normalizeDependencyManifest({ dependencies: [] }, 'package.json')).toThrow('must be an object');
    expect(() => normalizeDependencyManifest({ dependencies: { alpha: 1 } }, 'package.json')).toThrow('must be a string');
    expect(() => normalizeDependencyManifest({ dependencies: { '../escape': '1.0.0' } }, 'package.json')).toThrow('Invalid dependency package name');
  });

  it('rejects declarations beyond the configured limit', () => {
    const exactDeclarations: Record<string, string> = {};
    for (let index = 0; index < MAX_DEPENDENCY_DECLARATIONS; index += 1) exactDeclarations[`exact-${index}`] = '1.0.0';
    expect(normalizeDependencyManifest({ dependencies: exactDeclarations }, 'package.json').declarations)
      .toHaveLength(MAX_DEPENDENCY_DECLARATIONS);
    const declarations: Record<string, string> = {};
    for (let index = 0; index <= MAX_DEPENDENCY_DECLARATIONS; index += 1) declarations[`package-${index}`] = '1.0.0';
    expect(() => normalizeDependencyManifest({ dependencies: declarations }, 'package.json'))
      .toThrow(`Dependency declarations exceed the maximum of ${MAX_DEPENDENCY_DECLARATIONS}`);
  });

  it('enforces package name and specifier length limits', () => {
    expect(normalizeDependencyManifest({
      dependencies: { ['a'.repeat(MAX_DEPENDENCY_NAME_LENGTH)]: 'x'.repeat(MAX_DEPENDENCY_SPECIFIER_LENGTH) },
    }, 'package.json').declarations).toHaveLength(1);
    expect(() => normalizeDependencyManifest({ dependencies: { ['a'.repeat(MAX_DEPENDENCY_NAME_LENGTH + 1)]: '1.0.0' } }, 'package.json'))
      .toThrow('Invalid dependency package name');
    expect(() => normalizeDependencyManifest({ dependencies: { alpha: 'x'.repeat(MAX_DEPENDENCY_SPECIFIER_LENGTH + 1) } }, 'package.json'))
      .toThrow('invalid length');
  });

  it('accepts the exact source identity limit and rejects one extra code unit', () => {
    expect(normalizeDependencyManifest({}, 'x'.repeat(MAX_DEPENDENCY_SOURCE_IDENTITY_LENGTH)).declarations).toHaveLength(0);
    expect(() => normalizeDependencyManifest({}, 'x'.repeat(MAX_DEPENDENCY_SOURCE_IDENTITY_LENGTH + 1)))
      .toThrow('source identity must be nonblank');
  });

  it('does not mutate manifest input objects', () => {
    const input = { dependencies: { react: '^18.0.0' }, optionalDependencies: { maybe: 'latest' } };
    const before = JSON.stringify(input);
    normalizeDependencyManifest(input, 'package.json');
    expect(JSON.stringify(input)).toBe(before);
  });
});

describe('bounded dependency file reader', () => {
  it('exports explicit manifest and lockfile byte ceilings', () => {
    expect(MAX_DEPENDENCY_MANIFEST_BYTES).toBe(1_048_576);
    expect(MAX_DEPENDENCY_LOCKFILE_BYTES).toBe(16_777_216);
  });

  it('accepts exact byte limits and rejects limit plus one', tempDirectory(async (directory) => {
    for (const [name, limit] of [
      ['manifest.json', MAX_DEPENDENCY_MANIFEST_BYTES],
      ['lock.json', MAX_DEPENDENCY_LOCKFILE_BYTES],
    ] as const) {
      const path = join(directory, name);
      writeFileSync(path, Buffer.alloc(limit, 32));
      await expect(readBoundedDependencyFile(path, limit, name)).resolves.toHaveLength(limit);
      writeFileSync(path, Buffer.alloc(limit + 1, 32));
      await expect(readBoundedDependencyFile(path, limit, name)).rejects.toThrow('size limit');
    }
  }));

  it('rejects directories and final-component symbolic links', tempDirectory(async (directory) => {
    const target = join(directory, 'target.json');
    const link = join(directory, 'link.json');
    writeFileSync(target, '{}');
    symlinkSync(target, link);
    await expect(readBoundedDependencyFile(directory, 10, 'fixture')).rejects.toThrow('not a regular file');
    await expect(readBoundedDependencyFile(link, 10, 'fixture')).rejects.toThrow('symbolic link');
  }));

  it('rejects malformed manifest and lockfile JSON', () => {
    expect(() => parsePackageLockText('{', 'lock')).toThrow('Invalid dependency lockfile JSON');
    expect(() => JSON.parse('{')).toThrow(SyntaxError);
  });
});

describe('dependency specifier classification', () => {
  it.each([
    ['1.2.3', 'exact-version'], ['^1.2.3', 'version-range'], ['1.x', 'version-range'],
    ['*', 'unrestricted-range'], ['>=0.0.0', 'unrestricted-range'], ['next', 'registry-tag'],
    ['git+https://github.com/a/b.git', 'git-source'], ['github:a/b', 'git-source'],
    ['git@github.com:owner/repo.git', 'git-source'], ['https://github.com/owner/repo.git', 'git-source'],
    ['https://cdn.example.test/a.tgz', 'remote-archive'], ['file:../local', 'local-source'],
    ['./local', 'local-source'], ['workspace:^', 'workspace-reference'], ['npm:other@^1.0.0', 'npm-alias'],
    ['???', 'unknown'],
  ] as const)('classifies %s as %s', (specifier, kind) => {
    expect(classifyDependencySpecifier(specifier)).toMatchObject({ kind, original: specifier });
  });

  it('preserves scoped npm alias target and version text', () => {
    expect(classifyDependencySpecifier('npm:@scope/real-name@~2.0.0')).toEqual({
      kind: 'npm-alias', original: 'npm:@scope/real-name@~2.0.0',
      aliasTarget: '@scope/real-name', aliasSpecifier: '~2.0.0',
    });
  });
});

describe('package-lock parsing', () => {
  it('supports package-lock versions 2 and 3 through the packages representation', () => {
    const v2 = readFixtureLock('package-lock-v2.json');
    const v3 = readFixtureLock();
    expect(v2.lockfileVersion).toBe(2);
    expect(v2.root.installedPath).toBe('');
    expect(v2.packages).toHaveLength(1);
    expect(v2.packages[0]).toMatchObject({ installedPath: 'node_modules/example', dev: true });
    expect(v2.packages[0]?.peerDependencies?.get('host')).toBe('^1.0.0');
    expect(v3.lockfileVersion).toBe(3);
    expect(v3.packages.length).toBe(9);
  });

  it('does not double-count version 2 legacy dependency records', () => {
    expect(readFixtureLock('package-lock-v2.json').packages).toHaveLength(1);
  });

  it('rejects unsupported lockfile versions and malformed package records', () => {
    expect(() => parsePackageLockText('{"lockfileVersion":1,"packages":{"":{}}}', 'lock'))
      .toThrow('only versions 2 and 3');
    expect(() => parsePackageLockText('{"lockfileVersion":3,"packages":{"node_modules/x":{}}}', 'lock'))
      .toThrow('root entry');
    expect(() => parsePackageLockText('{"lockfileVersion":3,"packages":{"":{"name":"root"},"node_modules/x":{"version":2}}}', 'lock'))
      .toThrow('must be a string data property');
  });

  it('keeps lock package identities and dependency maps safe for reserved names', () => {
    const lock = parsePackageLockText(JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': {},
        'node_modules/__proto__': { version: '1.0.0', dependencies: { constructor: '1.0.0' } },
      },
    }), 'lock');
    expect(lock.packages[0]?.name).toBe('__proto__');
    expect(lock.packages[0]?.dependencies.get('constructor')).toBe('1.0.0');
  });

  it('accepts the exact lock package count and rejects one extra record', () => {
    const entries = (count: number): Record<string, unknown> => {
      const packages: Record<string, unknown> = { '': {} };
      for (let index = 0; index < count; index += 1) packages[`node_modules/p${index}`] = {};
      return packages;
    };
    const exact = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: entries(MAX_LOCKFILE_PACKAGES) }), 'lock');
    expect(exact.packages).toHaveLength(MAX_LOCKFILE_PACKAGES);
    expect(() => parsePackageLockText(JSON.stringify({
      lockfileVersion: 3, packages: entries(MAX_LOCKFILE_PACKAGES + 1),
    }), 'lock')).toThrow('packages count');
  });

  it('accepts the exact lock dependency declaration budget and rejects one extra', () => {
    const perPackage: Record<string, string> = {};
    for (let index = 0; index < 20_000; index += 1) perPackage[`d${index}`] = '1.0.0';
    const build = (includeExtra: boolean): string => {
      const packages: Record<string, unknown> = { '': {} };
      for (let index = 0; index < 10; index += 1) {
        packages[`node_modules/p${index}`] = { dependencies: perPackage };
      }
      if (includeExtra) packages['node_modules/extra'] = { dependencies: { extra: '1.0.0' } };
      return JSON.stringify({ lockfileVersion: 3, packages });
    };
    expect(parsePackageLockText(build(false), 'lock').packages).toHaveLength(10);
    expect(() => parsePackageLockText(build(true), 'lock')).toThrow(
      `Lockfile dependency declarations exceed the maximum of ${MAX_LOCKFILE_DEPENDENCY_DECLARATIONS}`,
    );
  });

  it('enforces the per-package declaration ceiling independently of the aggregate ceiling', () => {
    const declarations: Record<string, string> = {};
    for (let index = 0; index < 20_000; index += 1) declarations[`dep-${index}`] = '1.0.0';
    const lockText = (count: number): string => {
      const entries = Object.fromEntries(Object.entries(declarations).slice(0, count));
      return JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/x': { dependencies: entries } } });
    };
    expect(parsePackageLockText(lockText(20_000), 'lock').packages).toHaveLength(1);
    const tooMany = { ...declarations, extra: '1.0.0' };
    expect(() => parsePackageLockText(JSON.stringify({ lockfileVersion: 3,
      packages: { '': {}, 'node_modules/x': { dependencies: tooMany } } }), 'lock')).toThrow('too many declarations');
  });

  it('bounds exported manifest and lockfile text parsers at exact UTF-8 byte limits', () => {
    const manifestExact = `${' '.repeat(MAX_DEPENDENCY_MANIFEST_BYTES - 2)}{}`;
    expect(Buffer.byteLength(manifestExact, 'utf8')).toBe(MAX_DEPENDENCY_MANIFEST_BYTES);
    expect(parseDependencyManifestText(manifestExact, 'manifest').declarations).toHaveLength(0);
    expect(() => parseDependencyManifestText(`${manifestExact} `, 'manifest')).toThrow('size limit');
    const lockPrefix = '{"lockfileVersion":3,"packages":{"":{}}}';
    const lockExact = `${lockPrefix}${' '.repeat(MAX_DEPENDENCY_LOCKFILE_BYTES - Buffer.byteLength(lockPrefix, 'utf8'))}`;
    expect(parsePackageLockText(lockExact, 'lock').packages).toHaveLength(0);
    expect(() => parsePackageLockText(`${lockExact} `, 'lock')).toThrow('size limit');
  });
});

describe('dependency graph construction', () => {
  it('resolves direct, nested, shared, multiple-version and cyclic dependencies iteratively', () => {
    const manifest = readFixtureManifest('graph-package.json');
    const lock = readFixtureLock('graph-package-lock.json');
    const graph = buildDependencyGraph(manifest.declarations, lock);
    expect(graph.directDependencyCount).toBe(3);
    expect(graph.unresolvedCount).toBe(1);
    expect(graph.edges.find((edge) => edge.dependencyName === 'shared' && edge.from.includes('app'))).toMatchObject({
      to: 'lock:node_modules/app/node_modules/shared', unresolved: false,
    });
    expect(graph.edges.find((edge) => edge.dependencyName === 'shared' && edge.from.startsWith('root:'))).toMatchObject({
      to: 'lock:node_modules/shared', unresolved: false,
    });
    expect(graph.nodes.filter((node) => node.name === 'shared')).toHaveLength(2);
    expect(graph.transitiveDependencyCount).toBe(2);
    expect(graph.edges.some((edge) => edge.from === 'lock:node_modules/cycle-b' && edge.to === 'lock:node_modules/app')).toBe(true);
  });

  it('marks absent and unsupported references unresolved without fabricating edges', () => {
    const manifest = normalizeDependencyManifest({ dependencies: { missing: '1.0.0', odd: 'not a supported range!' } }, 'manifest');
    const lock = parsePackageLockText('{"lockfileVersion":3,"packages":{"":{}}}', 'lock');
    const graph = buildDependencyGraph(manifest.declarations, lock);
    expect(graph.edges).toEqual([
      expect.objectContaining({ dependencyName: 'missing', unresolved: true, reason: 'missing-lock-entry' }),
      expect.objectContaining({ dependencyName: 'odd', unresolved: true, reason: 'unsupported-specifier' }),
    ]);
  });

  it('resolves npm aliases by installation identity and rejects mismatched exact versions', () => {
    const manifest = normalizeDependencyManifest({ dependencies: {
      alias: 'npm:real-package@1.0.0', mismatched: '2.0.0',
    } }, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {},
      'node_modules/alias': { name: 'real-package', version: '1.0.0', resolved: 'https://registry.npmjs.org/real-package/-/real-package-1.0.0.tgz' },
      'node_modules/mismatched': { version: '1.0.0', resolved: 'https://registry.npmjs.org/mismatched/-/mismatched-1.0.0.tgz' },
    } }), 'lock');
    const graph = buildDependencyGraph(manifest.declarations, lock);
    expect(graph.edges).toEqual([
      expect.objectContaining({ dependencyName: 'alias', to: 'lock:node_modules/alias', unresolved: false }),
      expect.objectContaining({ dependencyName: 'mismatched', to: null, unresolved: true, reason: 'version-mismatch' }),
    ]);
  });

  it('keeps incompatible source candidates unresolved and does not fall back past a nearer conflict', () => {
    const manifest = normalizeDependencyManifest({ dependencies: {
      local: 'file:../local', app: '1.0.0',
    } }, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {},
      'node_modules/local': { version: '1.0.0', resolved: 'https://registry.npmjs.org/local/-/local-1.0.0.tgz' },
      'node_modules/app': { version: '1.0.0', resolved: 'https://registry.npmjs.org/app/-/app-1.0.0.tgz',
        dependencies: { shared: '1.0.0' } },
      'node_modules/shared': { version: '1.0.0', resolved: 'https://registry.npmjs.org/shared/-/shared-1.0.0.tgz' },
      'node_modules/app/node_modules/shared': { version: '1.0.0', resolved: 'git+https://github.com/example/shared.git' },
    } }), 'lock');
    const graph = buildDependencyGraph(manifest.declarations, lock);
    expect(graph.edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ dependencyName: 'local', to: null, candidateInstalledPath: 'node_modules/local',
        sourceCompatibility: 'unsupported', reason: 'unsupported-source' }),
      expect.objectContaining({ dependencyName: 'shared', to: null,
        candidateInstalledPath: 'node_modules/app/node_modules/shared', sourceCompatibility: 'incompatible',
        reason: 'incompatible-source' }),
    ]));
    expect(graph.edges.some((edge) => edge.dependencyName === 'shared' && edge.to === 'lock:node_modules/shared')).toBe(false);
    expect(graph.reachableInstalledPaths).toEqual(new Set(['node_modules/app']));
  });

  it('makes missing source metadata, workspace links, and exact version mismatches explicit', () => {
    const manifest = normalizeDependencyManifest({ dependencies: {
      noSource: '^1.0.0', linked: 'workspace:*', exact: '2.0.0',
    } }, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {},
      'node_modules/noSource': { version: '1.2.0' },
      'node_modules/linked': { version: '1.0.0', link: true, resolved: 'file:../linked' },
      'node_modules/exact': { version: '1.0.0', resolved: 'https://registry.npmjs.org/exact/-/exact-1.0.0.tgz' },
    } }), 'lock');
    expect(buildDependencyGraph(manifest.declarations, lock).edges).toEqual(expect.arrayContaining([
      expect.objectContaining({ dependencyName: 'noSource', to: null, reason: 'missing-source-metadata',
        sourceCompatibility: 'unverified', versionCompatibility: 'unchecked' }),
      expect.objectContaining({ dependencyName: 'linked', to: null, candidateInstalledPath: 'node_modules/linked',
        reason: 'unsupported-link', sourceCompatibility: 'unsupported' }),
      expect.objectContaining({ dependencyName: 'exact', to: null, reason: 'version-mismatch',
        sourceCompatibility: 'compatible', versionCompatibility: 'mismatched' }),
    ]));
  });

  it('confirms alias target identity and exact version only with registry archive metadata', () => {
    const manifest = normalizeDependencyManifest({ dependencies: { alias: 'npm:real-package@1.0.0' } }, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {},
      'node_modules/alias': { name: 'real-package', version: '1.0.0',
        resolved: 'https://registry.npmjs.org/real-package/-/real-package-1.0.0.tgz' },
    } }), 'lock');
    expect(buildDependencyGraph(manifest.declarations, lock).edges[0]).toMatchObject({
      to: 'lock:node_modules/alias', sourceCompatibility: 'compatible', versionCompatibility: 'matched', unresolved: false,
    });
  });

  it('enforces graph node, edge and work limits before returning a graph', () => {
    expect(MAX_DEPENDENCY_GRAPH_NODES).toBe(100_000);
    expect(MAX_DEPENDENCY_GRAPH_EDGES).toBe(100_000);
    expect(MAX_DEPENDENCY_GRAPH_WORK).toBe(1_000_000);
    const tooManyNodes = {
      sourceIdentity: 'lock', lockfileVersion: 3 as const, root: readFixtureLock().root,
      packages: Array.from({ length: MAX_DEPENDENCY_GRAPH_NODES }, (_, index) => ({
        installedPath: `node_modules/p${index}`, name: `p${index}`, dependencies: new Map(),
        optionalDependencies: new Map(), dev: false, optional: false, devOptional: false,
        link: false, inBundle: false, hasInstallScript: false,
      })),
    } satisfies ParsedLockfile;
    const exactNodeLock: ParsedLockfile = {
      ...tooManyNodes,
      packages: tooManyNodes.packages.slice(0, MAX_DEPENDENCY_GRAPH_NODES - 1),
    };
    expect(buildDependencyGraph([], exactNodeLock).nodes).toHaveLength(MAX_DEPENDENCY_GRAPH_NODES);
    expect(() => buildDependencyGraph([], tooManyNodes)).toThrow('graph nodes exceed');
  });

  it('accepts the exact graph edge limit and rejects one additional edge', () => {
    const count = 20_000;
    const declarationObject: Record<string, string> = {};
    for (let index = 0; index < count; index += 1) declarationObject[`direct-${index}`] = '1.0.0';
    const manifest = normalizeDependencyManifest({ dependencies: declarationObject }, 'manifest');
    const packages = Array.from({ length: count }, (_, index) => ({
      installedPath: `node_modules/direct-${index}`, name: `direct-${index}`, version: '1.0.0',
      resolved: `https://registry.npmjs.org/direct-${index}/-/direct-${index}-1.0.0.tgz`,
      dependencies: new Map(Array.from({ length: 4 }, (unused, childIndex) => [`missing-${childIndex}`, '1.0.0'] as const)),
      optionalDependencies: new Map<string, string>(), dev: false, optional: false, devOptional: false,
      link: false, inBundle: false, hasInstallScript: false,
    }));
    const lock: ParsedLockfile = {
      sourceIdentity: 'lock', lockfileVersion: 3,
      root: { installedPath: '', dependencies: new Map(), optionalDependencies: new Map(), dev: false,
        optional: false, devOptional: false, link: false, inBundle: false, hasInstallScript: false },
      packages,
    };
    expect(buildDependencyGraph(manifest.declarations, lock).edges).toHaveLength(MAX_DEPENDENCY_GRAPH_EDGES);
    const oversizedLock: ParsedLockfile = {
      ...lock,
      packages: packages.map((record) => ({
        ...record,
        dependencies: new Map([...record.dependencies, ['missing-extra', '1.0.0'] as const]),
      })),
    };
    expect(() => buildDependencyGraph(manifest.declarations, oversizedLock)).toThrow('graph edges exceed');
  });

  it('rejects deeply nested traversal when the work budget is exceeded without recursion', () => {
    const depth = 220;
    const packageRecords: ParsedLockfile['packages'][number][] = [];
    let installedPath = 'node_modules/p0';
    for (let index = 0; index < depth; index += 1) {
      packageRecords.push({
        installedPath, name: `p${index}`, version: '1.0.0', resolved: `https://registry.npmjs.org/p${index}/-/p${index}-1.0.0.tgz`,
        dependencies: new Map([[`p${index + 1}`, '1.0.0']]),
        optionalDependencies: new Map(), dev: false, optional: false, devOptional: false,
        link: false, inBundle: false, hasInstallScript: false,
      });
      installedPath += `/node_modules/p${index + 1}`;
    }
    packageRecords.push({
      installedPath, name: `p${depth}`, version: '1.0.0', resolved: `https://registry.npmjs.org/p${depth}/-/p${depth}-1.0.0.tgz`,
      dependencies: new Map(Array.from({ length: 5_000 }, (_, index) => [`absent-${index}`, '1.0.0'] as const)),
      optionalDependencies: new Map(), dev: false, optional: false, devOptional: false,
      link: false, inBundle: false, hasInstallScript: false,
    });
    const manifest = normalizeDependencyManifest({ dependencies: { p0: '1.0.0' } }, 'manifest');
    const lock: ParsedLockfile = {
      sourceIdentity: 'lock', lockfileVersion: 3,
      root: { installedPath: '', dependencies: new Map(), optionalDependencies: new Map(), dev: false,
        optional: false, devOptional: false, link: false, inBundle: false, hasInstallScript: false },
      packages: packageRecords,
    };
    expect(() => buildDependencyGraph(manifest.declarations, lock)).toThrow('traversal work exceeds');
  });

  it('accepts the exact graph work budget and rejects one additional work unit', () => {
    const depth = 180;
    const missingCount = 5_000;
    const packages: ParsedLockfile['packages'][number][] = [];
    let installedPath = 'node_modules/p0';
    for (let index = 0; index < depth; index += 1) {
      packages.push({ installedPath, name: `p${index}`, version: '1.0.0',
        resolved: `https://registry.npmjs.org/p${index}/-/p${index}-1.0.0.tgz`,
        dependencies: new Map([[`p${index + 1}`, '1.0.0']]), optionalDependencies: new Map(),
        dev: false, optional: false, devOptional: false, link: false, inBundle: false, hasInstallScript: false });
      installedPath += `/node_modules/p${index + 1}`;
    }
    packages.push({ installedPath, name: `p${depth}`, version: '1.0.0',
      resolved: `https://registry.npmjs.org/p${depth}/-/p${depth}-1.0.0.tgz`,
      dependencies: new Map(Array.from({ length: missingCount }, (_, index) => [`absent-${index}`, '^1.0.0'] as const)),
      optionalDependencies: new Map(), dev: false, optional: false, devOptional: false,
      link: false, inBundle: false, hasInstallScript: false });
    const lock: ParsedLockfile = { sourceIdentity: 'lock', lockfileVersion: 3,
      root: { installedPath: '', dependencies: new Map(), optionalDependencies: new Map(), dev: false,
        optional: false, devOptional: false, link: false, inBundle: false, hasInstallScript: false }, packages };
    const base = normalizeDependencyManifest({ dependencies: { p0: '1.0.0' } }, 'manifest').declarations;
    const baseline = buildDependencyGraph(base, lock).traversalWork;
    expect((MAX_DEPENDENCY_GRAPH_WORK - baseline) % 2).toBe(0);
    const fillerCount = (MAX_DEPENDENCY_GRAPH_WORK - baseline) / 2;
    const filler = Array.from({ length: fillerCount }, (_, index): DependencyDeclaration => ({
      name: `unsupported-${index}`, specifier: '???', type: 'dependencies', sourceIdentity: 'manifest',
      classification: { kind: 'unknown', original: '???' },
    }));
    expect(buildDependencyGraph([...base, ...filler], lock).traversalWork).toBe(MAX_DEPENDENCY_GRAPH_WORK);
    expect(() => buildDependencyGraph([...base, ...filler, { ...filler[0]!, name: 'one-more' }], lock))
      .toThrow('traversal work exceeds');
  }, 20_000);
});

describe('dependency detection rules', () => {
  it('accepts exact registry and reference list limits and rejects one extra entry', () => {
    const manifest = normalizeDependencyManifest({}, 'manifest');
    expect(() => analyzeDependencies(manifest, undefined, {
      registryHosts: Array.from({ length: MAX_REGISTRY_HOSTS }, (_, index) => `registry-${index}.example`),
      typosquattingReferenceNames: Array.from({ length: MAX_TYPOSQUATTING_REFERENCE_NAMES }, (_, index) => `ref-${index}`),
    })).not.toThrow();
    expect(() => analyzeDependencies(manifest, undefined, {
      registryHosts: Array.from({ length: MAX_REGISTRY_HOSTS + 1 }, (_, index) => `registry-${index}.example`),
    })).toThrow('maximum of 64');
    expect(() => analyzeDependencies(manifest, undefined, {
      typosquattingReferenceNames: Array.from({ length: MAX_TYPOSQUATTING_REFERENCE_NAMES + 1 }, (_, index) => `ref-${index}`),
    })).toThrow('maximum of 512');
  });

  it('separates manifest, reachable, and unreachable findings and excludes unreachable findings from active scoring', () => {
    const manifest = normalizeDependencyManifest({ dependencies: { active: '1.0.0', missing: '1.0.0' } }, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': { dependencies: { active: '1.0.0', missing: '1.0.0' } },
      'node_modules/active': { version: '1.0.0', resolved: 'https://registry.npmjs.org.evil.test/active.tgz',
        dependencies: { shared: '1.0.0' } },
      'node_modules/shared': { version: '1.0.0', resolved: 'https://registry.npmjs.org/shared/-/shared-1.0.0.tgz' },
      'node_modules/stale': { version: '9.0.0', resolved: 'https://evil.example.test/stale.tgz' },
    } }), 'lock');
    const result = analyzeDependencies(manifest, lock);
    expect(result.activeFindings.every((finding) => finding.scope !== 'unreachable-lockfile')).toBe(true);
    expect(result.unreachableFindings).toEqual(expect.arrayContaining([
      expect.objectContaining({ dependencyName: 'stale', scope: 'unreachable-lockfile', installedPath: 'node_modules/stale' }),
    ]));
    expect(result.graph?.reachableInstalledPaths).toEqual(new Set(['node_modules/active', 'node_modules/shared']));
    expect(result.graph?.edges.some((edge) => edge.dependencyName === 'missing' && edge.unresolved)).toBe(true);
    const primary = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [],
      dependencyFindings: result.activeFindings });
    expect(primary.rawWeightedScore).toBe(25);
    const reordered = analyzeDependencies(normalizeDependencyManifest({ dependencies: { missing: '1.0.0', active: '1.0.0' } }, 'manifest'), lock);
    expect(reordered.activeFindings).toEqual(result.activeFindings);
    expect(reordered.unreachableFindings).toEqual(result.unreachableFindings);
  });

  it('compares root declarations by section and leaves ranges unchecked', () => {
    const manifest = normalizeDependencyManifest({ name: 'root', version: '1.0.0', dependencies: {
      exact: '1.0.0', changed: '2.0.0', range: '^1.0.0', missing: '1.0.0',
    }, devDependencies: { dev: '1.0.0', section: '1.0.0' } }, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: { '': {
      name: 'root', version: '1.0.0',
      devDependencies: { dev: '1.0.0' },
      dependencies: { exact: '1.0.0', changed: '3.0.0', range: '^1.0.0', extra: '1.0.0', section: '1.0.0' },
    } } }), 'lock');
    const result = analyzeDependencies(manifest, lock);
    expect(result.rootIdentity?.status).toBe('matched');
    expect(result.consistency).toEqual(expect.arrayContaining([
      expect.objectContaining({ declarationName: 'exact', status: 'matched' }),
      expect.objectContaining({ declarationName: 'changed', status: 'mismatched' }),
      expect.objectContaining({ declarationName: 'range', status: 'unchecked' }),
      expect.objectContaining({ declarationName: 'missing', status: 'missing' }),
      expect.objectContaining({ declarationName: 'extra', status: 'extra' }),
      expect.objectContaining({ declarationName: 'section', dependencyType: 'devDependencies', status: 'missing' }),
      expect.objectContaining({ declarationName: 'section', dependencyType: 'dependencies', status: 'extra' }),
    ]));
    const absentRootMetadata = parsePackageLockText('{"lockfileVersion":3,"packages":{"":{"dependencies":{"exact":"1.0.0"}}}}', 'lock');
    expect(analyzeDependencies(manifest, absentRootMetadata).rootIdentity?.status).toBe('unchecked');
    const mismatchedRoot = parsePackageLockText('{"lockfileVersion":3,"packages":{"":{"name":"root","version":"2.0.0"}}}', 'lock');
    expect(analyzeDependencies(manifest, mismatchedRoot).rootIdentity?.status).toBe('mismatched');
  });

  it('registers the eight specified rules and risk weights', () => {
    expect(DEPENDENCY_DETECTION_RULES.map((rule) => [rule.id, rule.severity, rule.weight])).toEqual([
      ['DEP-001', 'low', 5], ['DEP-002', 'low', 5], ['DEP-003', 'medium', 10],
      ['DEP-004', 'medium', 15], ['DEP-005', 'low', 5], ['DEP-006', 'medium', 20],
      ['DEP-007', 'low', 5], ['DEP-008', 'medium', 20],
    ]);
    expect(RISK_WEIGHTS['DEP-006']).toBe(20);
  });

  it('detects all eight rules on harmless synthetic declarations and lock records', () => {
    const manifest = normalizeDependencyManifest({ dependencies: {
      wildcard: '*', taggy: 'next', gitty: 'git+https://github.com/example/repo.git',
      archived: 'https://cdn.example.test/archived.tgz', local: 'file:../local', reac: '^1.0.0',
    } }, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {},
      'node_modules/locked': { version: '1.0.0', resolved: 'https://registry.npmjs.org.evil.test/pkg.tgz' },
      'node_modules/integrity-missing': { version: '1.0.0', resolved: 'https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz' },
    } }), 'lock');
    const result = analyzeDependencies(manifest, lock);
    expect(new Set(result.findings.map((finding) => finding.ruleId))).toEqual(new Set([
      'DEP-001', 'DEP-002', 'DEP-003', 'DEP-004', 'DEP-005', 'DEP-006', 'DEP-007', 'DEP-008',
    ]));
    expect(result.findings.find((finding) => finding.ruleId === 'DEP-006')?.relatedReference).toBe('react');
  });

  it('does not flag exact reference names and compares scoped names only within the same scope', () => {
    const manifest = normalizeDependencyManifest({ dependencies: {
      react: '^18.0.0', '@other/reac': '1.0.0', '@example/reac': '1.0.0',
    } }, 'manifest');
    const result = analyzeDependencies(manifest, undefined, { typosquattingReferenceNames: ['react', '@example/react'] });
    expect(result.findings.filter((finding) => finding.ruleId === 'DEP-006').map((finding) => finding.dependencyName))
      .toEqual(['@example/reac']);
  });

  it('parses registry hostnames exactly, including userinfo and suffix lookalikes', () => {
    const manifest = normalizeDependencyManifest({}, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {},
      'node_modules/userinfo': { resolved: 'https://attacker@registry.npmjs.org/pkg.tgz', integrity: 'sha512-x' },
      'node_modules/suffix': { resolved: 'https://registry.npmjs.org.attacker.test/pkg.tgz', integrity: 'sha512-x' },
      'node_modules/alternate': { resolved: 'https://packages.example.test/pkg.tgz', integrity: 'sha512-x' },
    } }), 'lock');
    const result = analyzeDependencies(manifest, lock, { registryHosts: ['registry.npmjs.org', 'packages.example.test'] });
    expect(result.findings.filter((finding) => finding.ruleId === 'DEP-008').map((finding) => finding.dependencyName))
      .toEqual(['suffix']);
  });

  it('limits missing-integrity findings to resolved archives and excludes links and Git sources', () => {
    const manifest = normalizeDependencyManifest({}, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {},
      'node_modules/archive': { resolved: 'https://registry.npmjs.org/archive.tgz' },
      'node_modules/link': { resolved: '../link', link: true },
      'node_modules/git': { resolved: 'git+https://github.com/example/x.git' },
      'node_modules/integrity': { resolved: 'https://registry.npmjs.org/a.tgz', integrity: 'sha512-x' },
    } }), 'lock');
    const result = analyzeDependencies(manifest, lock);
    expect(result.findings.filter((finding) => finding.ruleId === 'DEP-007').map((finding) => finding.dependencyName))
      .toEqual(['archive']);
  });

  it('enforces rule invocation and typosquatting comparison work limits', () => {
    expect(MAX_DEPENDENCY_RULE_INVOCATIONS).toBe(300_000);
    expect(MAX_TYPOSQUATTING_COMPARISON_WORK).toBe(10_000_000);
    const many: Record<string, string> = {};
    for (let index = 0; index < MAX_DEPENDENCY_DECLARATIONS; index += 1) many[`package-${index}`] = '1.0.0';
    const manifest = normalizeDependencyManifest({ dependencies: many }, 'manifest');
    expect(() => analyzeDependencies(manifest, undefined, {
      typosquattingReferenceNames: Array.from({ length: 512 }, (_, index) => `x${index.toString(36).padStart(3, '0')}`),
    })).toThrow('Typosquatting comparison work exceeds');
  });

  it('accepts the exact typosquatting comparison work budget and rejects one additional unit', () => {
    const references = Array.from({ length: 512 }, (_, index) => `reference-${String(index).padStart(3, '0')}`);
    references[116] = 'react';
    const makeManifest = (count: number): DependencyManifest => {
      const declarations: DependencyDeclaration[] = Array.from({ length: count - 1 }, (_, index) => ({
        name: `pkg-${String(index).padStart(5, '0')}`, specifier: '1.0.0', type: 'dependencies',
        sourceIdentity: 'manifest', classification: { kind: 'exact-version', original: '1.0.0' },
      }));
      declarations.push({ name: 'reac', specifier: '1.0.0', type: 'dependencies', sourceIdentity: 'manifest',
        classification: { kind: 'exact-version', original: '1.0.0' } });
      return { sourceIdentity: 'manifest', declarations,
        counts: { dependencies: count, devDependencies: 0, peerDependencies: 0, optionalDependencies: 0 } };
    };
    expect(analyzeDependencies(makeManifest(19_532), undefined, { typosquattingReferenceNames: references }).findings)
      .toHaveLength(1);
    expect(() => analyzeDependencies(makeManifest(19_533), undefined, { typosquattingReferenceNames: references }))
      .toThrow('Typosquatting comparison work exceeds');
  });

  it('permits exactly the dependency rule invocation limit and rejects the next callback', () => {
    const declarations: Record<string, string> = {};
    for (let index = 0; index < MAX_DEPENDENCY_DECLARATIONS; index += 1) declarations[`direct-${index}`] = '1.0.0';
    const manifest = normalizeDependencyManifest({ dependencies: declarations }, 'manifest');
    const makeLock = (count: number): ParsedLockfile => ({
      sourceIdentity: 'lock', lockfileVersion: 3,
      root: { installedPath: '', dependencies: new Map(), optionalDependencies: new Map(), dev: false,
        optional: false, devOptional: false, link: false, inBundle: false, hasInstallScript: false },
      packages: Array.from({ length: count }, (_, index) => ({
        installedPath: `node_modules/locked-${index}`, name: `locked-${index}`,
        dependencies: new Map(), optionalDependencies: new Map(), dev: false, optional: false,
        devOptional: false, link: false, inBundle: false, hasInstallScript: false,
      })),
    });
    expect(analyzeDependencies(manifest, makeLock(60_000)).findings).toHaveLength(0);
    expect(() => analyzeDependencies(manifest, makeLock(60_001))).toThrow('rule invocations exceed');
  });

  it('enforces raw finding and cumulative finding text limits without partial results', () => {
    expect(MAX_DEPENDENCY_RAW_FINDINGS).toBe(10_000);
    expect(MAX_DEPENDENCY_FINDING_TEXT_LENGTH).toBe(8_388_608);
    const makeLock = (count: number): ParsedLockfile => ({
      sourceIdentity: 'lock', lockfileVersion: 3, root: {
        installedPath: '', dependencies: new Map(), optionalDependencies: new Map(),
        dev: false, optional: false, devOptional: false, link: false, inBundle: false, hasInstallScript: false,
      },
      packages: Array.from({ length: count * 2 }, (_, index) => ({
        installedPath: `node_modules/p${index}`, name: `p${index}`, version: '1.0.0',
        resolved: index % 2 === 0
          ? `https://registry.npmjs.org/p${index}/-/p${index}.tgz`
          : `https://evil.test/p${index}.tgz`,
        ...(index % 2 === 0 ? {} : { integrity: 'sha512-synthetic' }),
        dependencies: new Map(), optionalDependencies: new Map(),
        dev: false, optional: false, devOptional: false, link: false, inBundle: false, hasInstallScript: false,
      })),
    });
    const empty = normalizeDependencyManifest({}, 'manifest');
    const exact = analyzeDependencies(empty, makeLock(5_000));
    expect(exact.findings).toHaveLength(MAX_DEPENDENCY_RAW_FINDINGS);
    expect(() => analyzeDependencies(empty, makeLock(5_001))).toThrow('raw findings exceed');

    const count = 2_050;
    const baseDeclaration: DependencyDeclaration = {
      name: 'package-name', specifier: '*', type: 'dependencies', sourceIdentity: 'x',
      classification: { kind: 'unrestricted-range', original: '*' },
    };
    const rule = DEPENDENCY_DETECTION_RULES[0];
    if (rule === undefined) throw new Error('DEP-001 rule is missing.');
    const declarations = Array.from({ length: count }, (_, index): DependencyDeclaration => ({
      ...baseDeclaration,
      name: `package-name-${index}`,
      sourceIdentity: 's',
    }));
    const baseTotal = declarations.reduce((total, declaration) => total + rule.id.length + rule.name.length +
      rule.description.length + rule.severity.length + 'dependency'.length + declaration.name.length +
      declaration.specifier.length + declaration.type.length + 'manifest'.length, 0);
    const perPath = Math.floor((MAX_DEPENDENCY_FINDING_TEXT_LENGTH - baseTotal) / count);
    const remainder = MAX_DEPENDENCY_FINDING_TEXT_LENGTH - baseTotal - perPath * count;
    const sizedDeclarations = declarations.map((declaration, index): DependencyDeclaration => ({
      ...declaration,
      sourceIdentity: 's'.repeat(perPath + (index < remainder ? 1 : 0)),
    }));
    const textManifest: DependencyManifest = {
      sourceIdentity: 'synthetic', declarations: sizedDeclarations,
      counts: { dependencies: count, devDependencies: 0, peerDependencies: 0, optionalDependencies: 0 },
    };
    const exactText = analyzeDependencies(textManifest, undefined, { typosquattingReferenceNames: [] });
    expect(exactText.findings).toHaveLength(count);
    const overTextManifest: DependencyManifest = {
      ...textManifest,
      declarations: sizedDeclarations.map((declaration, index) => index === sizedDeclarations.length - 1
        ? { ...declaration, sourceIdentity: `${declaration.sourceIdentity}x` }
        : declaration),
    };
    expect(() => analyzeDependencies(overTextManifest, undefined, { typosquattingReferenceNames: [] }))
      .toThrow('Dependency finding text exceeds');
  });
});

describe('dependency risk integration', () => {
  it('adds dependency findings to scores without changing existing weights or classifications', () => {
    const manifest = normalizeDependencyManifest({ dependencies: { any: '*' } }, 'manifest');
    const findings = analyzeDependencies(manifest).findings;
    const assessment = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [], dependencyFindings: findings });
    expect(assessment.rawWeightedScore).toBe(5);
    expect(assessment.ruleBreakdown).toEqual([
      { ruleId: 'DEP-001', findingCount: 1, weightPerFinding: 5, rawWeightedScore: 5 },
    ]);
  });

  it('keeps different installed instances distinct during risk deduplication', () => {
    const manifest = normalizeDependencyManifest({}, 'manifest');
    const lock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {},
      'node_modules/shared': { resolved: 'https://evil.test/shared.tgz' },
      'node_modules/app/node_modules/shared': { resolved: 'https://evil.test/shared.tgz' },
    } }), 'lock');
    const findings = analyzeDependencies(manifest, lock).findings;
    const assessment = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [], dependencyFindings: findings });
    expect(assessment.originalFindingCount).toBe(2);
    expect(assessment.uniqueFindingCount).toBe(2);
  });

  it('deduplicates exact dependency findings and remains independent of input order', () => {
    const dependency = {
      ruleId: 'DEP-005' as const,
      name: 'Local dependency source',
      description: 'Dependency is declared from a local file or directory source.',
      severity: 'low' as const,
      category: 'dependency' as const,
      dependencyName: 'local',
      specifier: 'file:../local',
      dependencyType: 'dependencies' as const,
      sourceIdentity: 'package.json', scope: 'manifest' as const,
    };
    const other = { ...dependency, ruleId: 'DEP-001' as const, name: 'Unrestricted range', specifier: '*' };
    const common = { lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [] };
    const first = assessRisk({ ...common, dependencyFindings: [dependency, dependency, other] });
    const reordered = assessRisk({ ...common, dependencyFindings: [other, dependency, dependency] });
    expect(first).toEqual(reordered);
    expect(first).toMatchObject({
      originalFindingCount: 3,
      uniqueFindingCount: 2,
      rawWeightedScore: 15,
      deduplicationAdjustment: -5,
      finalScore: 10,
    });
  });
});

describe('dependency CLI mode', () => {
  it('reports declarations and unavailable graph statistics without a lockfile', async () => {
    const result = await captureCli(['--deps', fixture('package.json')]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('NPM SENTINEL v1.2.0');
    expect(result.stdout).toContain('Analysis mode: Dependencies');
    expect(result.stdout).toContain('Dependency declarations: 13');
    expect(result.stdout).toContain('Graph statistics: unavailable (no lockfile provided)');
    expect(result.stdout).toContain('RISK ASSESSMENT');
    expect(result.stdout).toContain('Malware verdict: Unknown');
  });

  it('reports resolved graph statistics when an explicit lockfile is supplied', async () => {
    const result = await captureCli(['--deps', fixture('graph-package.json'), '--lockfile', fixture('graph-package-lock.json')]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('Graph nodes: 5');
    expect(result.stdout).toContain('Unresolved dependency references: 1');
    expect(result.stdout).toContain('DEPENDENCY SECURITY FINDINGS');
    expect(result.stdout).toContain('Malware verdict: Unknown');
  });

  it('preserves lockfile records and resolved/unresolved edge observations in canonical reports', async () => {
    const manifestPath = fixture('graph-package.json'); const lockPath = fixture('graph-package-lock.json');
    const reportDirectory = mkdtempSync('/private/tmp/npm-sentinel-graph-report-'); const outputPath = join(reportDirectory, 'report.json');
    try {
      const result = await captureCli(['--deps', manifestPath, '--lockfile', lockPath, '--format', 'json', '--output', outputPath]);
      expect(result.exitCode).toBe(0); expect(result.stdout).toBe('');
      const report = JSON.parse(readFileSync(outputPath, 'utf8')) as { dependencyGraph: { nodeCount: number; edgeCount: number; records: unknown[]; edges: Array<{ unresolved: boolean; sourceCompatibility: string }> } };
      expect(report.dependencyGraph.records).toHaveLength(report.dependencyGraph.nodeCount);
      expect(report.dependencyGraph.edges).toHaveLength(report.dependencyGraph.edgeCount);
      expect(report.dependencyGraph.edges.some((edge) => edge.unresolved)).toBe(true);
      expect(report.dependencyGraph.edges.every((edge) => ['compatible','incompatible','unverified','unsupported'].includes(edge.sourceCompatibility))).toBe(true);
    } finally { rmSync(reportDirectory, { recursive: true, force: true }); }
  });

  it('separates incompatible and stale lock findings from the primary risk score', tempDirectory(async (directory) => {
    const manifestPath = join(directory, 'package.json');
    const lockPath = join(directory, 'package-lock.json');
    writeFileSync(manifestPath, JSON.stringify({ dependencies: { foo: 'file:../local' } }));
    writeFileSync(lockPath, JSON.stringify({ lockfileVersion: 3, packages: {
      '': { dependencies: { foo: 'file:../local' } },
      'node_modules/foo': { version: '1.0.0', resolved: 'https://evil.example.test/foo.tgz' },
      'node_modules/stale': { version: '9.9.9', resolved: 'https://evil.example.test/stale.tgz' },
    } }));
    const result = await captureCli(['--deps', manifestPath, '--lockfile', lockPath]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('ACTIVE DEPENDENCY SECURITY FINDINGS');
    expect(result.stdout).toContain('UNREACHABLE LOCKFILE SECURITY FINDINGS');
    expect(result.stdout).toContain('unreachable-lockfile');
    expect(result.stdout).toContain('Primary risk score scope: manifest findings and confirmed reachable lockfile findings.');
    expect(result.stdout).toContain('Risk score: 5/100');
    expect(result.stdout).toContain('Analysis completeness: partial');
  }));

  it.each([
    [['--deps'], 2],
    [['--deps', 'manifest.json', '--bad'], 2],
    [['--deps', 'manifest.json', '--lockfile'], 2],
    [['--deps', 'manifest.json', '--lockfile', 'lock.json', 'extra'], 2],
  ] as const)('rejects invalid dependency arguments %j with exit %i', async (args, exitCode) => {
    const result = await captureCli(args);
    expect(result.exitCode).toBe(exitCode);
    expect(result.stdout).toBe('');
  });

  it('does not print a partial report after malformed lockfile input', tempDirectory(async (directory) => {
    const manifestPath = join(directory, 'package.json');
    const lockPath = join(directory, 'package-lock.json');
    writeFileSync(manifestPath, '{"dependencies":{"safe":"1.0.0"}}');
    writeFileSync(lockPath, '{');
    const result = await captureCli(['--deps', manifestPath, '--lockfile', lockPath]);
    expect(result.exitCode).toBe(1);
    expect(result.stdout).toBe('');
    expect(result.stderr).toContain('Invalid dependency lockfile JSON');
  }));

  it('sanitizes untrusted dependency text and does not execute lifecycle commands', tempDirectory(async (directory) => {
    const manifestPath = join(directory, 'package.json');
    const markerPath = join(directory, 'marker');
    writeFileSync(manifestPath, JSON.stringify({ dependencies: { harmless: `file:${markerPath}\u001b[31m` } }));
    const result = await captureCli(['--deps', manifestPath]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).not.toContain('\u001b');
    expect(result.stdout).toContain('\ufffd[31m');
    expect(existsSync(markerPath)).toBe(false);
    expect(result.stdout).toContain('Malware verdict: Unknown');
  }));
});
