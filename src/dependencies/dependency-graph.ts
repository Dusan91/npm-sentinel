import type { DependencyDeclaration, DependencyGraph, DependencyGraphEdge, DependencyGraphNode, ParsedLockfile } from './dependency.types.js';
import { classifyDependencySpecifier, effectiveDependencyClassification } from './dependency-specifier.js';

// Node/edge ceilings cap retained graph objects; work also caps resolution probes.
export const MAX_DEPENDENCY_GRAPH_NODES = 100_000;
export const MAX_DEPENDENCY_GRAPH_EDGES = 100_000;
export const MAX_DEPENDENCY_GRAPH_WORK = 1_000_000;

function packageNamePath(name: string): string {
  return name;
}

function resolveFromLocation(
  parentPath: string,
  name: string,
  packages: ReadonlyMap<string, ParsedLockfile['packages'][number]>,
  consume: () => void,
):
  | { readonly record: ParsedLockfile['packages'][number]; readonly path: string }
  | undefined {
  let directory = parentPath;
  let searchEnd = parentPath.length;
  let rootChecked = parentPath.length === 0;
  while (true) {
    consume();
    const candidate = directory.length === 0
      ? `node_modules/${packageNamePath(name)}`
      : `${directory}/node_modules/${packageNamePath(name)}`;
    const record = packages.get(candidate);
    if (record !== undefined) return { record, path: candidate };

    if (directory.length === 0 && rootChecked) break;
    const marker = parentPath.lastIndexOf('/node_modules/', searchEnd);
    if (marker >= 0) {
      directory = parentPath.slice(0, marker);
      searchEnd = marker - 1;
    } else {
      directory = '';
      rootChecked = true;
    }
  }
  return undefined;
}

function createNode(record: ParsedLockfile['packages'][number], sourceIdentity: string): DependencyGraphNode {
  const name = record.name;
  if (name === undefined) throw new Error(`Lockfile package ${record.installedPath} has no package name.`);
  return {
    identity: `lock:${record.installedPath}`,
    name,
    ...(record.version === undefined ? {} : { version: record.version }),
    installedPath: record.installedPath,
    ...(record.resolved === undefined ? {} : { resolved: record.resolved }),
    ...(record.integrity === undefined ? {} : { integrity: record.integrity }),
    isDirect: false,
    isRoot: false,
    link: record.link,
    sourceIdentity,
  };
}

/**
 * Construct a graph only from manifest declarations and package-lock records.
 * Resolution checks the nearest matching installation path and never accesses
 * node_modules. It does not implement full npm workspace/link or peer placement
 * semantics: link targets are not traversed, and peer declarations are retained
 * by the parser but omitted from transitive edges to avoid speculative edges.
 */
export function buildDependencyGraph(
  declarations: readonly DependencyDeclaration[],
  lockfile: ParsedLockfile,
): DependencyGraph {
  if (lockfile.packages.length + 1 > MAX_DEPENDENCY_GRAPH_NODES) {
    throw new Error(`Dependency graph nodes exceed the maximum of ${MAX_DEPENDENCY_GRAPH_NODES}.`);
  }
  const packageByPath = new Map<string, ParsedLockfile['packages'][number]>();
  const nodes: DependencyGraphNode[] = [{
    identity: `root:${lockfile.sourceIdentity}`,
    name: lockfile.root.name ?? '<root>',
    ...(lockfile.root.version === undefined ? {} : { version: lockfile.root.version }),
    installedPath: '',
    isDirect: true,
    isRoot: true,
    link: false,
    sourceIdentity: lockfile.sourceIdentity,
  }];
  for (const record of lockfile.packages) {
    if (packageByPath.has(record.installedPath)) {
      throw new Error(`Duplicate lockfile package installation identity: ${record.installedPath}.`);
    }
    packageByPath.set(record.installedPath, record);
    nodes.push(createNode(record, lockfile.sourceIdentity));
  }

  const edges: DependencyGraphEdge[] = [];
  const reachable = new Set<string>();
  const directNodes = new Set<string>();
  let traversalWork = 0;
  const consume = (): void => {
    if (traversalWork >= MAX_DEPENDENCY_GRAPH_WORK) {
      throw new Error(`Dependency graph traversal work exceeds the maximum of ${MAX_DEPENDENCY_GRAPH_WORK}.`);
    }
    traversalWork += 1;
  };
  const addEdge = (edge: DependencyGraphEdge): void => {
    consume();
    if (edges.length >= MAX_DEPENDENCY_GRAPH_EDGES) {
      throw new Error(`Dependency graph edges exceed the maximum of ${MAX_DEPENDENCY_GRAPH_EDGES}.`);
    }
    edges.push(edge);
  };
  const rootIdentity = `root:${lockfile.sourceIdentity}`;

  const resolveDeclaration = (
    fromIdentity: string,
    fromPath: string,
    name: string,
    specifier: string,
    type: DependencyDeclaration['type'] | undefined,
    isDirect: boolean,
  ): string | undefined => {
    consume();
    const classification = classifyDependencySpecifier(specifier);
    const effectiveClassification = effectiveDependencyClassification(classification);
    const registrySpecifier = ['exact-version', 'version-range', 'unrestricted-range', 'registry-tag']
      .includes(effectiveClassification.kind);
    if (classification.kind === 'unknown') {
      addEdge({ from: fromIdentity, to: null, dependencyName: name,
        ...(type === undefined ? {} : { dependencyType: type }),
        ...(specifier.length === 0 ? {} : { declaredSpecifier: specifier }),
        unresolved: true, sourceCompatibility: 'unsupported', versionCompatibility: 'not-applicable', reason: 'unsupported-specifier' });
      return undefined;
    }
    if (!registrySpecifier) {
      const candidate = resolveFromLocation(fromPath, name, packageByPath, consume);
      const unsupportedReason = classification.kind === 'workspace-reference'
        ? candidate?.record.link === true ? 'unsupported-link' : 'unsupported-workspace'
        : candidate?.record.link === true ? 'unsupported-link' : 'unsupported-source';
      addEdge({ from: fromIdentity, to: null, dependencyName: name,
        ...(type === undefined ? {} : { dependencyType: type }), declaredSpecifier: specifier,
        unresolved: true, ...(candidate === undefined ? {} : { candidateInstalledPath: candidate.path }),
        sourceCompatibility: 'unsupported', versionCompatibility: 'not-applicable', reason: unsupportedReason });
      return undefined;
    }
    const resolved = resolveFromLocation(fromPath, name, packageByPath, consume);
    if (resolved === undefined) {
      addEdge({ from: fromIdentity, to: null, dependencyName: name,
        ...(type === undefined ? {} : { dependencyType: type }),
        ...(specifier.length === 0 ? {} : { declaredSpecifier: specifier }),
        unresolved: true, sourceCompatibility: 'unverified', versionCompatibility: 'unchecked', reason: 'missing-lock-entry' });
      return undefined;
    }
    const expectedPackageName = classification.kind === 'npm-alias' ? classification.aliasTarget : name;
    const installedVersion = resolved.record.version;
    const exactSpecifier = classification.kind === 'npm-alias'
      ? classification.aliasSpecifier
      : specifier.trim();
    if (resolved.record.link) {
      addEdge({ from: fromIdentity, to: null, dependencyName: name,
        ...(type === undefined ? {} : { dependencyType: type }), declaredSpecifier: specifier,
        unresolved: true, candidateInstalledPath: resolved.path, sourceCompatibility: 'unsupported',
        versionCompatibility: 'unchecked', reason: 'unsupported-link' });
      return undefined;
    }
    if (resolved.record.resolved === undefined) {
      addEdge({ from: fromIdentity, to: null, dependencyName: name,
        ...(type === undefined ? {} : { dependencyType: type }), declaredSpecifier: specifier,
        unresolved: true, candidateInstalledPath: resolved.path, sourceCompatibility: 'unverified',
        versionCompatibility: 'unchecked', reason: 'missing-source-metadata' });
      return undefined;
    }
    let registryArchive = false;
    if (classifyDependencySpecifier(resolved.record.resolved).kind === 'remote-archive') {
      try {
        const url = new URL(resolved.record.resolved);
        registryArchive = (url.protocol === 'https:' || url.protocol === 'http:') && url.hostname.length > 0;
      } catch { registryArchive = false; }
    }
    if (!registryArchive || (expectedPackageName !== undefined && resolved.record.name !== expectedPackageName)) {
      addEdge({ from: fromIdentity, to: null, dependencyName: name,
        ...(type === undefined ? {} : { dependencyType: type }), declaredSpecifier: specifier,
        unresolved: true, candidateInstalledPath: resolved.path, sourceCompatibility: 'incompatible',
        versionCompatibility: 'unchecked', reason: 'incompatible-source' });
      return undefined;
    }
    const exact = effectiveClassification.kind === 'exact-version';
    if (exact && installedVersion !== exactSpecifier) {
      addEdge({ from: fromIdentity, to: null, dependencyName: name,
        ...(type === undefined ? {} : { dependencyType: type }), declaredSpecifier: specifier,
        unresolved: true, candidateInstalledPath: resolved.path, sourceCompatibility: 'compatible',
        versionCompatibility: 'mismatched', reason: 'version-mismatch' });
      return undefined;
    }
    const targetIdentity = `lock:${resolved.path}`;
    addEdge({ from: fromIdentity, to: targetIdentity, dependencyName: name,
      ...(type === undefined ? {} : { dependencyType: type }),
      ...(specifier.length === 0 ? {} : { declaredSpecifier: specifier }),
      unresolved: false, candidateInstalledPath: resolved.path, sourceCompatibility: 'compatible',
      versionCompatibility: exact ? 'matched' : 'unchecked' });
    if (isDirect) directNodes.add(targetIdentity);
    return targetIdentity;
  };

  for (const declaration of declarations) {
    const target = resolveDeclaration(rootIdentity, '', declaration.name, declaration.specifier, declaration.type, true);
    if (target !== undefined) reachable.add(target);
  }

  const queue: string[] = [...reachable];
  const visited = new Set<string>();
  let index = 0;
  while (index < queue.length) {
    consume();
    const identity = queue[index];
    index += 1;
    if (identity === undefined || visited.has(identity)) continue;
    visited.add(identity);
    const installedPath = identity.slice('lock:'.length);
    const record = packageByPath.get(installedPath);
    if (record === undefined || record.link) continue;
    const dependencies: readonly [ReadonlyMap<string, string>, DependencyDeclaration['type']][] = [
      [record.dependencies, 'dependencies'],
      [record.optionalDependencies, 'optionalDependencies'],
    ];
    for (const [dependencyMap, type] of dependencies) {
      for (const [name, specifier] of dependencyMap) {
        consume();
        const target = resolveDeclaration(identity, installedPath, name, specifier, type, false);
        if (target !== undefined && !visited.has(target)) queue.push(target);
      }
    }
  }

  const reachableTransitive = new Set([...visited].filter((identity) => !directNodes.has(identity)));
  return {
    nodes,
    edges,
    directDependencyCount: declarations.length,
    transitiveDependencyCount: reachableTransitive.size,
    unresolvedCount: edges.reduce((count, edge) => count + (edge.unresolved ? 1 : 0), 0),
    traversalWork,
    reachableInstalledPaths: new Set([...visited].map((identity) => identity.slice('lock:'.length))),
  };
}
