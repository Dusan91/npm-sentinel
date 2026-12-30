import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { scanLifecycleScripts } from '../src/scanners/lifecycle-scanner.js';
import { detectSuspiciousCommands } from '../src/detection/detection-engine.js';
import { detectJavaScriptIndicators } from '../src/detection/javascript-detection-engine.js';
import { detectObfuscationIndicators } from '../src/detection/obfuscation-detection-engine.js';
import { parseDependencyManifestText } from '../src/dependencies/dependency-normalizer.js';
import { analyzeDependencies } from '../src/dependencies/dependency-detection-engine.js';
import { parsePackageLockText } from '../src/dependencies/lockfile-parser.js';
import { analyzeThreats } from '../src/threats/threat-detection-engine.js';
import { correlateThreats, MAX_THREAT_OUTPUT_TEXT } from '../src/threats/threat-correlator.js';
import { normalizeThreatEvidence } from '../src/threats/evidence-normalizer.js';
import { MAX_THREAT_CUMULATIVE_INPUT_BYTES, MAX_THREAT_CONTEXT_FILE_BYTES, validateThreatContext } from '../src/threats/analysis-context.js';
import { analyzeThreatContextFile } from '../src/threats/threat-context-analyzer.js';
import { runCli } from '../src/cli.js';
import type { ThreatAnalysisContext, ThreatAnalyzerFindings } from '../src/threats/threat.types.js';

const directories: string[] = [];
afterEach(() => { vi.restoreAllMocks(); process.exitCode = 0; for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true }); });

function context(overrides: Partial<ThreatAnalysisContext> = {}): ThreatAnalysisContext {
  return { packageIdentity: { name: 'root-app', version: '1.0.0' }, packageJson: 'package.json', javascriptFiles: [],
    lifecycleAssociations: [], packageInstances: [], trustedPackageIdentities: [], expectedRegistryPolicies: [], ...overrides };
}
function emptyFindings(overrides: Partial<ThreatAnalyzerFindings> = {}): ThreatAnalyzerFindings {
  return { lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [], dependencyFindings: [], integrityFindings: [],
    activeDependencyFindings: [], lifecycleScripts: [], ...overrides };
}
function dependencyFinding(ruleId: string, name = 'dep', scope = 'manifest', specifier = 'git+https://example.invalid/repo.git') {
  return { ruleId, name: 'synthetic', description: 'inert test evidence', severity: 'medium', category: 'dependency',
    dependencyName: name, specifier, dependencyType: 'dependencies', sourceIdentity: 'package.json', scope };
}

describe('threat context validation', () => {
  test('rejects unsupported keys, accessors, duplicate identities and path escapes', () => {
    expect(() => validateThreatContext({ ...context(), unexpected: true })).toThrow(/unsupported property/);
    const accessor = { packageIdentity: { name: 'root-app' }, packageJson: 'package.json' };
    Object.defineProperty(accessor, 'javascriptFiles', { enumerable: true, get: () => [] });
    expect(() => validateThreatContext(accessor)).toThrow(/own data property/);
    expect(() => validateThreatContext({ packageIdentity: { name: 'root-app' }, packageJson: '../package.json' })).toThrow(/relative path/);
    expect(() => validateThreatContext({ packageIdentity: { name: 'root-app' }, packageJson: 'package.json',
      javascriptFiles: [{ path: 'same.js' }, { path: 'same.js' }] })).toThrow(/unique/);
    expect(() => validateThreatContext({ packageIdentity: { name: 'root-app' }, packageJson: Array(64).fill('a').join('/') })).not.toThrow();
    expect(() => validateThreatContext({ packageIdentity: { name: 'root-app' }, packageJson: Array(65).fill('a').join('/') })).toThrow(/relative path/);
  });

  test('rejects finding accessors and custom iterator arrays without invoking them', () => {
    let getterCalls = 0;
    const hostileFinding = {};
    Object.defineProperty(hostileFinding, 'ruleId', { enumerable: true, get: () => { getterCalls += 1; return 'NPM-001'; } });
    expect(() => analyzeThreats(context(), emptyFindings({ lifecycleFindings: [hostileFinding] }))).toThrow(/data property/);
    const findings = emptyFindings();
    Object.defineProperty(findings.lifecycleFindings, Symbol.iterator, { value: () => { getterCalls += 1; return [][Symbol.iterator](); } });
    expect(() => analyzeThreats(context(), findings)).toThrow(/must be dense and must not override iteration/);
    expect(getterCalls).toBe(0);
  });

  test('rejects conflicting lifecycle mappings and ambiguous trusted names', () => {
    expect(() => validateThreatContext(context({
      packageInstances: [{ id: 'a', packageName: 'a', installedPath: 'node_modules/a' }, { id: 'b', packageName: 'b', installedPath: 'node_modules/b' }],
      javascriptFiles: [{ path: 'entry.js', packageInstanceId: 'a' }],
      lifecycleAssociations: [{ scriptName: 'install', filePath: 'entry.js', packageInstanceId: 'b' }],
    }))).toThrow(/contradicts|root package scripts/);
    expect(() => validateThreatContext(context({ trustedPackageIdentities: [
      { packageName: 'trusted', version: '1.0.0' }, { packageName: 'trusted', version: '2.0.0' },
    ] }))).toThrow(/ambiguous/);
  });

  test('accepts the exact registry-host boundary and rejects host-count plus one', () => {
    const hosts = Array.from({ length: 64 }, (_, index) => `host${String(index).padStart(2, '0')}.invalid`);
    expect(() => validateThreatContext(context({ expectedRegistryPolicies: [{ kind: 'package', selector: 'dep', registryHosts: hosts }] }))).not.toThrow();
    expect(() => validateThreatContext(context({ expectedRegistryPolicies: [{ kind: 'package', selector: 'dep', registryHosts: [...hosts, 'extra.invalid'] }] })))
      .toThrow(/Expected registry hosts/);
  });
});

describe('public correlator validation', () => {
  test('rejects caller-owned methods, accessors, custom iterators, sparse and oversized collections without invoking them', () => {
    let calls = 0;
    const scripts: unknown[] = [];
    Object.defineProperty(scripts, 'some', { value: () => { calls += 1; return true; } });
    expect(() => correlateThreats({ context: context(), evidence: [], lifecycleScripts: scripts })).toThrow(/bounded dense standard array/);
    const access = {};
    Object.defineProperty(access, 'context', { get: () => { calls += 1; return context(); } });
    expect(() => correlateThreats(access)).toThrow(/accessors/);
    const iter = [] as unknown[];
    Object.defineProperty(iter, Symbol.iterator, { value: () => { calls += 1; return [][Symbol.iterator](); } });
    expect(() => correlateThreats({ context: context(), evidence: [], lifecycleScripts: iter })).toThrow(/bounded dense standard array/);
    expect(() => correlateThreats({ context: context(), evidence: new Array(50_001), lifecycleScripts: [] })).toThrow(/bounded dense standard array/);
    expect(calls).toBe(0);
  });

  test('accepts the exact direct evidence count and text boundaries and rejects plus one', () => {
    const item = { evidenceIdentity: 'js:one', originalIdentity: 'js:one', evidenceKind: 'base-finding', ruleId: 'JS-001', category: 'javascript',
      provenance: 'inspected-javascript', sourceIdentity: 'entry.js', evidenceSummary: 'x', location: { line: 1, column: 0 } };
    expect(() => correlateThreats({ context: context(), evidence: Array(50_000).fill(item), lifecycleScripts: [] })).not.toThrow();
    const textItem = (summary: string, index: number) => ({ ...item, evidenceIdentity: `js:${index}`, originalIdentity: `js:${index}`, evidenceSummary: summary });
    expect(() => correlateThreats({ context: context(), evidence: Array(8).fill(textItem('x'.repeat(1_048_512), 1)), lifecycleScripts: [] })).not.toThrow();
    const over = Array(8).fill(textItem('x'.repeat(1_048_512), 1));
    over.push(textItem('x', 2));
    expect(() => correlateThreats({ context: context(), evidence: over, lifecycleScripts: [] })).toThrow(/evidence text exceeds/);
  });

  test('enforces the exact threat-count boundary before constructing the next finding', () => {
    const items = (count: number) => Array.from({ length: count }, (_, index) => ({
      evidenceIdentity: `lifecycle:${index}`, originalIdentity: `lifecycle:${index}`, evidenceKind: 'base-finding', ruleId: 'NPM-001',
      category: 'lifecycle', provenance: 'inspected-package-json', sourceIdentity: 'package.json', lifecycleScript: 'install',
      lifecycleCommand: 'curl https://example.invalid/inert', evidenceSummary: 'curl',
    }));
    const result = correlateThreats({ context: context(), evidence: items(10_000), lifecycleScripts: [{ name: 'install', command: 'curl https://example.invalid/inert' }] });
    expect(result).toHaveLength(10_000);
    expect(() => correlateThreats({ context: context(), evidence: items(10_001), lifecycleScripts: [{ name: 'install', command: 'curl https://example.invalid/inert' }] }))
      .toThrow(/Threat findings exceed/);
  });

  test('rejects unknown and derived rules and incorrect evidence categories', () => {
    const fake = { evidenceIdentity: 'x', originalIdentity: 'x', evidenceKind: 'base-finding', ruleId: 'SCT-001', category: 'dependency',
      provenance: 'test', sourceIdentity: 'package.json' };
    expect(() => correlateThreats({ context: context(), evidence: [fake], lifecycleScripts: [] })).toThrow(/unknown rule/);
    const wrongCategory = { ...fake, ruleId: 'NPM-001', category: 'dependency' };
    expect(() => correlateThreats({ context: context(), evidence: [wrongCategory], lifecycleScripts: [] })).toThrow(/unknown rule/);
    expect(correlateThreats({ context: context(), evidence: [], lifecycleScripts: [] })).toEqual([]);
  });
});

describe('threat correlation rules', () => {
  test('charges combined threat output text at its exact boundary before returning findings', () => {
    const scripts = scanLifecycleScripts({ scripts: { install: 'curl https://example.invalid/inert' } });
    const findings = emptyFindings({ lifecycleFindings: detectSuspiciousCommands(scripts), lifecycleScripts: scripts });
    const evidence = normalizeThreatEvidence(context(), findings);
    const input = (outputTextBudget: number) => ({ context: context(), evidence, lifecycleScripts: scripts, outputTextBudget });
    let lower = 0; let upper = MAX_THREAT_OUTPUT_TEXT;
    while (lower < upper) {
      const middle = Math.floor((lower + upper) / 2);
      try { expect(correlateThreats(input(middle))).toHaveLength(1); upper = middle; }
      catch (error) { if (!(error instanceof Error) || !/output text/.test(error.message)) throw error; lower = middle + 1; }
    }
    expect(correlateThreats(input(lower))).toHaveLength(1);
    expect(() => correlateThreats(input(lower - 1))).toThrow(/output text/i);
    expect(lower).toBeLessThanOrEqual(MAX_THREAT_OUTPUT_TEXT);
  });

  test('correlates an exact lifecycle script with a declared JavaScript file and reports the mapping as unverified', () => {
    const scripts = scanLifecycleScripts({ scripts: { postinstall: 'node setup.js' } });
    const javascriptFindings = detectJavaScriptIndicators('eval("inert")', 'setup.js', 'script');
    const result = analyzeThreats(context({ javascriptFiles: [{ path: 'setup.js' }],
      lifecycleAssociations: [{ scriptName: 'postinstall', filePath: 'setup.js' }] }),
      emptyFindings({ javascriptFindings, lifecycleScripts: scripts }));
    const threat = result.threats.find((item) => item.ruleId === 'SCT-004');
    expect(threat).toBeDefined();
    expect(threat?.unverifiedRelationships).toContain('The script-to-file association is caller-declared and unverified.');
    expect(threat?.supportingEvidence.some((item) => item.evidenceKind === 'declared-relationship')).toBe(true);
    expect(threat?.indicatorConfidence).toBe('moderate');
    expect(threat?.packageAttributionConfidence).toBe('limited');
  });

  test('SCT-003 is tied to an exact lifecycle script and does not claim observed network activity', () => {
    const scripts = scanLifecycleScripts({ scripts: { install: 'curl https://example.invalid/file' } });
    const lifecycleFindings = detectSuspiciousCommands(scripts);
    const result = analyzeThreats(context(), emptyFindings({ lifecycleFindings, lifecycleScripts: scripts }));
    expect(result.threats.map((item) => item.ruleId)).toContain('SCT-003');
    expect(result.threats.find((item) => item.ruleId === 'SCT-003')?.explanation).toMatch(/no network activity was observed/);
    const inconsistent = analyzeThreats(context(), emptyFindings({ lifecycleFindings, lifecycleScripts: [{ name: 'install', command: 'node inert.js' }] }));
    expect(inconsistent.threats.some((item) => item.ruleId === 'SCT-003')).toBe(false);
  });

  test('SCT-005 reuses OBF-008 and unrelated JavaScript locations do not correlate', () => {
    const source = 'eval(atob("aW5lcnQ="))';
    const findings = detectObfuscationIndicators(source, 'encoded.js', 'script');
    const result = analyzeThreats(context({ javascriptFiles: [{ path: 'encoded.js' }] }), emptyFindings({ obfuscationFindings: findings }));
    expect(result.threats.map((item) => item.ruleId)).toContain('SCT-005');
    const unrelated = analyzeThreats(context({ javascriptFiles: [{ path: 'a.js' }, { path: 'b.js' }],
      lifecycleAssociations: [{ scriptName: 'install', filePath: 'b.js' }] }), emptyFindings({
      javascriptFindings: detectJavaScriptIndicators('eval("a")', 'a.js', 'script'),
      lifecycleScripts: [{ name: 'install', command: 'node b.js' }],
    }));
    expect(unrelated.threats.some((item) => item.ruleId === 'SCT-004')).toBe(false);
  });

  test('SCT-006 requires an actual integrity mismatch; invalid metadata is not a digest violation', () => {
    const invalid = { ruleId: 'INT-002', name: 'invalid', description: 'invalid', severity: 'medium', category: 'integrity',
      artifactIdentity: '/tmp/artifact', expectedMetadataIdentity: 'explicit', verificationStatus: 'invalid-metadata' };
    const mismatch = { ...invalid, ruleId: 'INT-001', verificationStatus: 'mismatch' };
    expect(analyzeThreats(context(), emptyFindings({ integrityFindings: [invalid] })).threats.some((item) => item.ruleId === 'SCT-006')).toBe(false);
    expect(analyzeThreats(context(), emptyFindings({ integrityFindings: [mismatch] })).threats.some((item) => item.ruleId === 'SCT-006')).toBe(true);
  });

  test('dependency provenance keeps unreachable scope and threats never change base risk score', () => {
    const items = [dependencyFinding('DEP-003', 'dep', 'unreachable-lockfile'), dependencyFinding('DEP-004', 'dep', 'unreachable-lockfile')];
    const result = analyzeThreats(context(), emptyFindings({ dependencyFindings: items, activeDependencyFindings: [], lifecycleScripts: [] }));
    const threat = result.threats.find((item) => item.ruleId === 'SCT-007');
    expect(threat?.dependencyScope).toBe('unreachable-lockfile');
    expect(result.riskAssessment.finalScore).toBe(0);
    expect(threat?.supportingEvidence).toHaveLength(2);
  });

  test('SCT-008 requires three distinct base evidence categories on one package instance', () => {
    const scripts = scanLifecycleScripts({ scripts: { install: 'curl https://example.invalid/x' } });
    const contextValue = context({ javascriptFiles: [{ path: 'setup.js', packageInstanceId: 'root' }] });
    const result = analyzeThreats(contextValue, emptyFindings({ lifecycleFindings: detectSuspiciousCommands(scripts),
      lifecycleScripts: scripts, javascriptFindings: detectJavaScriptIndicators('eval("x")', 'setup.js', 'script'),
      dependencyFindings: [dependencyFinding('DEP-003')], activeDependencyFindings: [dependencyFinding('DEP-003')] }));
    const correlated = result.threats.find((item) => item.ruleId === 'SCT-008');
    expect(correlated?.supportingEvidence.map((item) => item.category)).toEqual(expect.arrayContaining(['lifecycle', 'javascript', 'dependency']));
    expect(correlated?.evidenceConfidence).toBe('limited');
  });

  test('distinct installed package instances do not combine unrelated category evidence', () => {
    const contextValue = context({ packageInstances: [
      { id: 'a', packageName: 'pkg-a', installedPath: 'node_modules/pkg-a' },
      { id: 'b', packageName: 'pkg-b', installedPath: 'node_modules/pkg-b' },
    ], javascriptFiles: [{ path: 'b.js', packageInstanceId: 'b' }], artifact: { path: 'artifact.bin', packageInstanceId: 'a' } });
    const integrity = { ruleId: 'INT-001', name: 'mismatch', description: 'synthetic mismatch', severity: 'critical', category: 'integrity',
      artifactIdentity: 'artifact.bin', expectedMetadataIdentity: 'source-a', verificationStatus: 'mismatch' };
    const dependency = { ...dependencyFinding('DEP-003', 'pkg-a', 'reachable-lockfile'), installedPath: 'node_modules/pkg-a' };
    const result = analyzeThreats(contextValue, emptyFindings({ javascriptFindings: detectJavaScriptIndicators('eval("b")', 'b.js', 'script'),
      dependencyFindings: [dependency], activeDependencyFindings: [dependency], integrityFindings: [integrity] }));
    expect(result.threats.some((item) => item.ruleId === 'SCT-008')).toBe(false);
    expect(result.threats.find((item) => item.ruleId === 'SCT-006')?.packageInstanceIdentity).toBe('installed:node_modules/pkg-a');
  });

  test('explicit registry mismatch is required for SCT-001; an expected private registry is a caller claim', () => {
    const manifest = parseDependencyManifestText(JSON.stringify({ dependencies: { privatePkg: 'git+https://git.invalid/private.git' } }), 'package.json');
    const dependencies = analyzeDependencies(manifest);
    const result = analyzeThreats(context({ expectedRegistryPolicies: [{ kind: 'package', selector: 'privatePkg', registryHosts: ['registry.example.invalid'] }] }),
      emptyFindings({ dependencyFindings: dependencies.findings, activeDependencyFindings: dependencies.activeFindings }), dependencies);
    const threat = result.threats.find((item) => item.ruleId === 'SCT-001');
    expect(threat).toBeDefined();
    expect(threat?.evidenceConfidence).toBe('limited');
    expect(threat?.unverifiedRelationships[0]).toMatch(/caller-provided claims/);
  });

  test('explicit private registry policy detects an npmjs lock source without fabricating a DEP finding', () => {
    const manifest = parseDependencyManifestText(JSON.stringify({ name: 'root-app', dependencies: { alpha: '^1.0.0' } }), 'package.json');
    const lockfile = parsePackageLockText(JSON.stringify({ name: 'root-app', lockfileVersion: 3, packages: {
      '': { name: 'root-app' }, 'node_modules/alpha': { name: 'alpha', version: '1.2.0', resolved: 'https://registry.npmjs.org/alpha/-/alpha-1.2.0.tgz' },
    } }), 'package-lock.json');
    const dependencyAnalysis = analyzeDependencies(manifest, lockfile);
    expect(dependencyAnalysis.findings.some((item) => item.ruleId === 'DEP-008')).toBe(false);
    const findings = emptyFindings({ dependencyFindings: dependencyAnalysis.findings, activeDependencyFindings: dependencyAnalysis.activeFindings });
    const result = analyzeThreats(context({ expectedRegistryPolicies: [{ kind: 'package', selector: 'alpha', registryHosts: ['packages.private.invalid'] }] }), findings, dependencyAnalysis);
    const baseline = analyzeThreats(context(), findings, dependencyAnalysis);
    expect(result.threats.some((item) => item.ruleId === 'SCT-001')).toBe(true);
    expect(result.riskAssessment.finalScore).toBe(baseline.riskAssessment.finalScore);
  });

  test('package-specific registry policy takes precedence over a scope policy and host ordering is canonical', () => {
    const manifest = parseDependencyManifestText(JSON.stringify({ name: 'root-app', dependencies: { '@acme/tool': '1.0.0' } }), 'package.json');
    const lockfile = parsePackageLockText(JSON.stringify({ name: 'root-app', lockfileVersion: 3, packages: {
      '': { name: 'root-app' }, 'node_modules/@acme/tool': { name: '@acme/tool', version: '1.0.0', resolved: 'https://registry.npmjs.org/tool.tgz' },
    } }), 'package-lock.json');
    const dependencyAnalysis = analyzeDependencies(manifest, lockfile);
    const findings = emptyFindings({ dependencyFindings: dependencyAnalysis.findings, activeDependencyFindings: dependencyAnalysis.activeFindings });
    const policies = [
      { kind: 'scope' as const, selector: '@acme', registryHosts: ['private.invalid'] },
      { kind: 'package' as const, selector: '@acme/tool', registryHosts: ['registry.npmjs.org', 'mirror.invalid'] },
    ];
    const first = analyzeThreats(context({ expectedRegistryPolicies: policies }), findings, dependencyAnalysis);
    const reversedHosts = policies.map((item) => ({ ...item, registryHosts: [...item.registryHosts].reverse() }));
    const second = analyzeThreats(context({ expectedRegistryPolicies: reversedHosts }), findings, dependencyAnalysis);
    expect(first.threats.some((item) => item.ruleId === 'SCT-001')).toBe(false);
    expect(first.threats.map((item) => item.threatIdentity)).toEqual(second.threats.map((item) => item.threatIdentity));
  });

  test('registry policy compares parsed hostnames exactly and reports unreachable source scope', () => {
    const manifest = parseDependencyManifestText(JSON.stringify({ name: 'root-app', dependencies: { alpha: '^1.0.0' } }), 'package.json');
    const lockfile = parsePackageLockText(JSON.stringify({ name: 'root-app', lockfileVersion: 3, packages: {
      '': { name: 'root-app' }, 'node_modules/alpha': { name: 'alpha', version: '1.2.0', resolved: 'https://registry.npmjs.org.attacker.invalid/alpha.tgz' },
      'node_modules/stale': { name: 'stale', version: '1.0.0', resolved: 'https://registry.npmjs.org@attacker.invalid/stale.tgz' },
    } }), 'package-lock.json');
    const dependencyAnalysis = analyzeDependencies(manifest, lockfile);
    const result = analyzeThreats(context({ expectedRegistryPolicies: [
      { kind: 'package', selector: 'alpha', registryHosts: ['registry.npmjs.org'] },
      { kind: 'package', selector: 'stale', registryHosts: ['registry.npmjs.org'] },
    ] }), emptyFindings({ dependencyFindings: dependencyAnalysis.findings, activeDependencyFindings: dependencyAnalysis.activeFindings }), dependencyAnalysis);
    const policyThreats = result.threats.filter((item) => item.ruleId === 'SCT-001');
    expect(policyThreats).toHaveLength(2);
    expect(policyThreats.some((item) => item.dependencyScope === 'unreachable-lockfile')).toBe(true);
  });

  test('source observations distinguish compatible, incompatible, missing, malformed, unsupported and unchecked states', () => {
    const names = ['good', 'bad', 'missing', 'malformed', 'unsupported', 'unchecked'];
    const dependencies = Object.fromEntries(names.map((name) => [name, '1.0.0']));
    const manifest = parseDependencyManifestText(JSON.stringify({ name: 'root-app', dependencies }), 'package.json');
    const packages: Record<string, unknown> = { '': { name: 'root-app' } };
    packages['node_modules/good'] = { name: 'good', version: '1.0.0', resolved: 'https://registry.example.invalid/good.tgz' };
    packages['node_modules/bad'] = { name: 'bad', version: '1.0.0', resolved: 'https://registry.other.invalid/bad.tgz' };
    packages['node_modules/missing'] = { name: 'missing', version: '1.0.0' };
    packages['node_modules/malformed'] = { name: 'malformed', version: '1.0.0', resolved: 'https://%zz.invalid/file' };
    packages['node_modules/unsupported'] = { name: 'unsupported', version: '1.0.0', resolved: 'ftp://registry.example.invalid/file' };
    packages['node_modules/unchecked'] = { name: 'unchecked', version: '1.0.0', resolved: 'https://elsewhere.invalid/file' };
    const dependencyAnalysis = analyzeDependencies(manifest, parsePackageLockText(JSON.stringify({ name: 'root-app', lockfileVersion: 3, packages }), 'package-lock.json'));
    const policies = names.filter((name) => name !== 'unchecked').map((selector) => ({ kind: 'package' as const, selector,
      registryHosts: ['registry.example.invalid'] }));
    const result = analyzeThreats(context({ expectedRegistryPolicies: policies }), emptyFindings({
      dependencyFindings: dependencyAnalysis.findings, activeDependencyFindings: dependencyAnalysis.activeFindings,
    }), dependencyAnalysis);
    const statusByName = new Map(result.dependencySourceObservations.filter((item) => item.installedPath !== undefined)
      .map((item) => [item.packageName, item.status]));
    expect(statusByName.get('good')).toBe('compatible');
    expect(statusByName.get('bad')).toBe('incompatible');
    expect(statusByName.get('missing')).toBe('missing');
    expect(statusByName.get('malformed')).toBe('malformed');
    expect(statusByName.get('unsupported')).toBe('unsupported');
    expect(statusByName.get('unchecked')).toBe('no-policy');
  });

  test('SCT-007 does not merge provenance indicators across installed records', () => {
    const one = { ...dependencyFinding('DEP-003', 'shared', 'reachable-lockfile'), installedPath: 'node_modules/a/node_modules/shared' };
    const two = { ...dependencyFinding('DEP-004', 'shared', 'reachable-lockfile'), installedPath: 'node_modules/b/node_modules/shared' };
    const result = analyzeThreats(context(), emptyFindings({ dependencyFindings: [one, two], activeDependencyFindings: [] }));
    expect(result.threats.some((item) => item.ruleId === 'SCT-007')).toBe(false);
  });

  test('unreachable dependency evidence cannot satisfy SCT-008 active instance correlation', () => {
    const instanceContext = context({ packageInstances: [{ id: 'dep', packageName: 'dep', installedPath: 'node_modules/dep' }],
      javascriptFiles: [{ path: 'dep.js', packageInstanceId: 'dep' }] });
    const unreachable = { ...dependencyFinding('DEP-003', 'dep', 'unreachable-lockfile'), installedPath: 'node_modules/dep' };
    const scripts = scanLifecycleScripts({ scripts: { install: 'curl https://example.invalid/x' } });
    const result = analyzeThreats(instanceContext, emptyFindings({ lifecycleFindings: detectSuspiciousCommands(scripts), lifecycleScripts: scripts,
      javascriptFindings: detectJavaScriptIndicators('eval("x")', 'dep.js', 'script'), dependencyFindings: [unreachable], activeDependencyFindings: [] }));
    expect(result.threats.some((item) => item.ruleId === 'SCT-008')).toBe(false);
  });

  test('identity consistency reports caller and manifest contradictions without dropping standalone findings', () => {
    const manifest = parseDependencyManifestText(JSON.stringify({ name: 'observed-name', version: '2.0.0' }), 'package.json');
    const dependencyAnalysis = analyzeDependencies(manifest);
    const scripts = scanLifecycleScripts({ scripts: { install: 'curl https://example.invalid/x' } });
    const result = analyzeThreats(context({ packageIdentity: { name: 'claimed-name', version: '1.0.0' } }),
      emptyFindings({ lifecycleFindings: detectSuspiciousCommands(scripts), lifecycleScripts: scripts }), dependencyAnalysis);
    expect(result.identityConsistency.status).toBe('partial');
    expect(result.identityConsistency.reasons.join(' ')).toMatch(/contradicts/);
    expect(result.threats.some((item) => item.ruleId === 'SCT-003')).toBe(true);
    const noName = analyzeDependencies(parseDependencyManifestText(JSON.stringify({ version: '1.0.0' }), 'package.json'));
    const unavailable = analyzeThreats(context(), emptyFindings(), noName);
    expect(unavailable.identityConsistency.status).toBe('partial');
    expect(unavailable.identityConsistency.reasons.join(' ')).toMatch(/unavailable/);
  });

  test('caller-declared artifact ownership stays unverified for an actual digest mismatch', () => {
    const contextValue = context({ packageInstances: [{ id: 'dep', packageName: 'dep', version: '1.0.0', installedPath: 'node_modules/dep' }],
      artifact: { path: 'artifact.bin', packageInstanceId: 'dep' } });
    const mismatch = { ruleId: 'INT-001', name: 'mismatch', description: 'synthetic mismatch', severity: 'critical', category: 'integrity',
      artifactIdentity: 'artifact.bin', expectedMetadataIdentity: 'lock:node_modules/dep', verificationStatus: 'mismatch' };
    const result = analyzeThreats(contextValue, emptyFindings({ integrityFindings: [mismatch] }));
    const threat = result.threats.find((item) => item.ruleId === 'SCT-006');
    expect(threat?.evidenceConfidence).toBe('moderate');
    expect(threat?.unverifiedRelationships.join(' ')).toMatch(/not independently verified/);
    expect(threat?.indicatorConfidence).toBe('moderate');
    expect(threat?.packageAttributionConfidence).toBe('limited');
  });

  test('evidence identities retain distinct JavaScript paths and package instances', () => {
    const instanceContext = context({ packageInstances: [
      { id: 'a', packageName: 'same', version: '1.0.0', installedPath: 'node_modules/a/node_modules/same' },
      { id: 'b', packageName: 'same', version: '2.0.0', installedPath: 'node_modules/b/node_modules/same' },
    ], javascriptFiles: [{ path: 'one.js', packageInstanceId: 'a' }, { path: 'two.js', packageInstanceId: 'b' }] });
    const findings = [
      ...detectJavaScriptIndicators('eval("inert")', 'one.js', 'script'),
      ...detectJavaScriptIndicators('eval("inert")', 'two.js', 'script'),
    ];
    const result = analyzeThreats(instanceContext, emptyFindings({ javascriptFindings: findings }));
    expect(result.baseFindings.filter((item) => item.category === 'javascript')).toHaveLength(2);
    expect(new Set(result.baseFindings.filter((item) => item.category === 'javascript').map((item) => item.evidenceIdentity)).size).toBe(2);
  });

  test('SCT-002 requires DEP-006 similarity evidence and a distinct trusted reference', () => {
    const typo = { ...dependencyFinding('DEP-006', 'examp1e-core'), relatedReference: 'example-core' };
    const trusted = context({ trustedPackageIdentities: [{ packageName: 'example-core', version: '2.0.0' }] });
    const result = analyzeThreats(trusted, emptyFindings({ dependencyFindings: [typo], activeDependencyFindings: [typo] }));
    expect(result.threats.map((item) => item.ruleId)).toContain('SCT-002');
    expect(result.threats.find((item) => item.ruleId === 'SCT-002')?.evidenceConfidence).toBe('limited');
    const noSimilarity = analyzeThreats(trusted, emptyFindings());
    expect(noSimilarity.threats.some((item) => item.ruleId === 'SCT-002')).toBe(false);
  });

  test('duplicate evidence is deduplicated and output ordering is deterministic', () => {
    const scripts = scanLifecycleScripts({ scripts: { install: 'wget https://example.invalid/x' } });
    const lifecycleFindings = detectSuspiciousCommands(scripts);
    const input = emptyFindings({ lifecycleFindings: [...lifecycleFindings, ...lifecycleFindings], lifecycleScripts: scripts });
    const a = analyzeThreats(context(), input);
    const b = analyzeThreats(context(), input);
    const unique = analyzeThreats(context(), emptyFindings({ lifecycleFindings, lifecycleScripts: scripts }));
    expect(a.threats.map((item) => item.threatIdentity)).toEqual(b.threats.map((item) => item.threatIdentity));
    expect(a.threats.filter((item) => item.ruleId === 'SCT-003')).toHaveLength(1);
    expect(a.riskAssessment.finalScore).toBe(unique.riskAssessment.finalScore);
  });

  test('does not mutate the validated context or existing analyzer findings', () => {
    const scripts = scanLifecycleScripts({ scripts: { install: 'curl https://example.invalid/x' } });
    const contextValue = context();
    const findings = emptyFindings({ lifecycleFindings: detectSuspiciousCommands(scripts), lifecycleScripts: scripts });
    const contextSnapshot = structuredClone(contextValue);
    const findingsSnapshot = structuredClone(findings);
    analyzeThreats(contextValue, findings);
    expect(contextValue).toEqual(contextSnapshot);
    expect(findings).toEqual(findingsSnapshot);
  });
});

describe('context CLI orchestration', () => {
  test('accepts the exact context byte limit and exact 35 referenced-file maximum', async () => {
    const temp = mkdtempSync(join('/private/tmp', 'npm-sentinel-threat-boundary-'));
    directories.push(temp);
    writeFileSync(join(temp, 'package.json'), JSON.stringify({ name: 'root-app', scripts: {} }));
    const baseText = JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: 'package.json' });
    const exactText = baseText + ' '.repeat(MAX_THREAT_CONTEXT_FILE_BYTES - Buffer.byteLength(baseText));
    writeFileSync(join(temp, 'exact-context.json'), exactText);
    expect((await analyzeThreatContextFile(join(temp, 'exact-context.json'))).result.threatCount).toBe(0);
    writeFileSync(join(temp, 'over-context.json'), `${exactText} `);
    await expect(analyzeThreatContextFile(join(temp, 'over-context.json'))).rejects.toThrow(/262144-byte size limit/);

    writeFileSync(join(temp, 'package-lock.json'), JSON.stringify({ name: 'root-app', lockfileVersion: 3, packages: { '': { name: 'root-app' } } }));
    writeFileSync(join(temp, 'artifact.bin'), Buffer.alloc(0));
    const javascriptFiles = Array.from({ length: 32 }, (_, index) => {
      const path = `js-${index}.js`;
      writeFileSync(join(temp, path), '');
      return { path };
    });
    writeFileSync(join(temp, 'max-references.json'), JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: 'package.json',
      packageLock: 'package-lock.json', javascriptFiles, artifact: { path: 'artifact.bin' } }));
    await expect(analyzeThreatContextFile(join(temp, 'max-references.json'))).resolves.toBeDefined();
    expect(() => validateThreatContext({ packageIdentity: { name: 'root-app' }, packageJson: 'package.json',
      javascriptFiles: [...javascriptFiles, { path: 'over.js' }] })).toThrow(/at most 32/);
  });

  test('analyzes explicitly listed local files and rejects path traversal before reporting', async () => {
    const directory = '/private/tmp';
    const temp = mkdtempSync(join(directory, 'npm-sentinel-threat-'));
    directories.push(temp);
    writeFileSync(join(temp, 'package.json'), JSON.stringify({ name: 'root-app', scripts: {}, dependencies: {} }));
    writeFileSync(join(temp, 'context.json'), JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: 'package.json' }));
    const run = await analyzeThreatContextFile(join(temp, 'context.json'));
    expect(run.result.threatCount).toBe(0);
    expect(run.result.riskAssessment.finalScore).toBe(0);
    writeFileSync(join(temp, 'bad.json'), JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: '../outside.json' }));
    await expect(analyzeThreatContextFile(join(temp, 'bad.json'))).rejects.toThrow(/relative path/);
    symlinkSync(join(temp, 'package.json'), join(temp, 'package-link.json'));
    writeFileSync(join(temp, 'symlink-context.json'), JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: 'package-link.json' }));
    await expect(analyzeThreatContextFile(join(temp, 'symlink-context.json'))).rejects.toThrow(/symbolic link/);
  });

  test('selects a lockfile integrity record by exact installed path and preserves package instance identity', async () => {
    const temp = mkdtempSync(join('/private/tmp', 'npm-sentinel-threat-lock-'));
    directories.push(temp);
    const bytes = Buffer.from([0, 8, 255]);
    const sri = `sha256-${(await import('node:crypto')).createHash('sha256').update(bytes).digest('base64')}`;
    writeFileSync(join(temp, 'package.json'), JSON.stringify({ name: 'root-app', version: '1.0.0', scripts: {} }));
    writeFileSync(join(temp, 'package-lock.json'), JSON.stringify({ name: 'root-app', version: '1.0.0', lockfileVersion: 3,
      packages: { '': { name: 'root-app', version: '1.0.0' }, 'node_modules/demo': { name: 'demo', version: '2.0.0', integrity: sri } } }));
    writeFileSync(join(temp, 'artifact.bin'), bytes);
    const contextPath = join(temp, 'context.json');
    writeFileSync(contextPath, JSON.stringify({ packageIdentity: { name: 'root-app', version: '1.0.0' }, packageJson: 'package.json', packageLock: 'package-lock.json',
      packageInstances: [{ id: 'demo', packageName: 'demo', version: '2.0.0', installedPath: 'node_modules/demo' }],
      artifact: { path: 'artifact.bin', lockfilePackagePath: 'node_modules/demo', packageInstanceId: 'demo' } }));
    const run = await analyzeThreatContextFile(contextPath);
    expect(run.result.baseFindingSummary.integrity).toBe(0);
    expect(run.result.threats.some((item) => item.ruleId === 'SCT-006')).toBe(false);
    const missingContext = join(temp, 'missing-record.json');
    writeFileSync(missingContext, JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: 'package.json', packageLock: 'package-lock.json',
      artifact: { path: 'artifact.bin', lockfilePackagePath: 'node_modules/other' } }));
    await expect(analyzeThreatContextFile(missingContext)).rejects.toThrow(/missing or ambiguous/);
    const mismatchedContext = join(temp, 'mismatched-instance.json');
    writeFileSync(mismatchedContext, JSON.stringify({ packageIdentity: { name: 'root-app', version: '1.0.0' }, packageJson: 'package.json', packageLock: 'package-lock.json',
      packageInstances: [{ id: 'demo', packageName: 'other-demo', version: '2.0.0', installedPath: 'node_modules/demo' }] }));
    await expect(analyzeThreatContextFile(mismatchedContext)).rejects.toThrow(/contradicts lockfile record/);
  });

  test('reports an integrity mismatch only after analysis completes and keeps the score separate', async () => {
    const temp = mkdtempSync(join('/private/tmp', 'npm-sentinel-threat-cli-'));
    directories.push(temp);
    writeFileSync(join(temp, 'package.json'), JSON.stringify({ name: 'root-app', scripts: {} }));
    writeFileSync(join(temp, 'artifact.bin'), Buffer.from([0, 1, 255, 2]));
    writeFileSync(join(temp, 'context.json'), JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: 'package.json',
      artifact: { path: 'artifact.bin', expectedIntegrity: `sha256-${Buffer.alloc(32, 7).toString('base64')}` } }));
    const stdout: string[] = [];
    const stderr: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...values: unknown[]) => stdout.push(values.map(String).join(' ')));
    vi.spyOn(console, 'error').mockImplementation((...values: unknown[]) => stderr.push(values.map(String).join(' ')));
    await runCli(['--threats', '--context', join(temp, 'context.json')]);
    const report = stdout.join('\n');
    expect(process.exitCode).toBe(0);
    expect(report).toContain('SCT-006');
    expect(report).toContain('Risk score: 70/100');
    expect(report).toContain('Threat assessment: separate from the numeric Risk Score.');
    expect(report).toContain('Malware verdict: Unknown');
    expect(stderr).toEqual([]);
  });

  test('prints no partial success report on missing explicitly listed input', async () => {
    const temp = mkdtempSync(join('/private/tmp', 'npm-sentinel-threat-fail-'));
    directories.push(temp);
    writeFileSync(join(temp, 'context.json'), JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: 'missing.json' }));
    const stdout: string[] = [];
    const stderr: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...values: unknown[]) => stdout.push(values.map(String).join(' ')));
    vi.spyOn(console, 'error').mockImplementation((...values: unknown[]) => stderr.push(values.map(String).join(' ')));
    await runCli(['--threats', '--context', join(temp, 'context.json')]);
    expect(process.exitCode).toBe(1);
    expect(stdout).toEqual([]);
    expect(stderr.length).toBe(1);
  });

  test('strict argument errors use exit 2 and untrusted terminal controls are sanitized', async () => {
    const stdout: string[] = [];
    const stderr: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...values: unknown[]) => stdout.push(values.map(String).join(' ')));
    vi.spyOn(console, 'error').mockImplementation((...values: unknown[]) => stderr.push(values.map(String).join(' ')));
    await runCli(['--threats', '--context']);
    expect(process.exitCode).toBe(2);
    expect(stdout).toEqual([]);
    stderr.length = 0;
    await runCli(['--threats', '--context', `/private/tmp/missing\u001b[31m.json`]);
    expect(process.exitCode).toBe(1);
    expect(stderr.join('')).not.toContain('\u001b');
    expect(stderr.join('')).toContain('�');
  });

  test('controlled CLI fixtures preserve separate threat and base risk assessments', async () => {
    const temp = mkdtempSync(join('/private/tmp', 'npm-sentinel-threat-matrix-'));
    directories.push(temp);
    const stdout: string[] = [];
    const stderr: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...values: unknown[]) => stdout.push(values.map(String).join(' ')));
    vi.spyOn(console, 'error').mockImplementation((...values: unknown[]) => stderr.push(values.map(String).join(' ')));
    const writeContext = (name: string, value: unknown): string => {
      const file = join(temp, `${name}.json`);
      writeFileSync(file, JSON.stringify(value));
      return file;
    };
    writeFileSync(join(temp, 'pkg.json'), JSON.stringify({ name: 'root-app', scripts: { install: 'curl https://example.invalid/x' }, dependencies: { privatePkg: 'git+https://git.invalid/repo.git' } }));
    writeFileSync(join(temp, 'entry.js'), 'eval(atob("aW5lcnQ="))');
    writeFileSync(join(temp, 'artifact.bin'), Buffer.from([3, 4, 5]));
    const hash = (await import('node:crypto')).createHash('sha256').update(Buffer.from([3, 4, 5])).digest('base64');
    const richContext = writeContext('rich', { packageIdentity: { name: 'root-app' }, packageJson: 'pkg.json',
      javascriptFiles: [{ path: 'entry.js' }], lifecycleAssociations: [{ scriptName: 'install', filePath: 'entry.js' }],
      artifact: { path: 'artifact.bin', expectedIntegrity: `sha256-${Buffer.alloc(32, 9).toString('base64')}` },
      expectedRegistryPolicies: [{ kind: 'package', selector: 'privatePkg', registryHosts: ['registry.example.invalid'] }] });
    stdout.length = 0;
    await runCli(['--threats', '--context', richContext]);
    expect(process.exitCode).toBe(0);
    const richReport = stdout.join('\n');
    expect(richReport).toContain('SCT-001');
    expect(richReport).toContain('SCT-003');
    expect(richReport).toContain('SCT-004');
    expect(richReport).toContain('SCT-005');
    expect(richReport).toContain('SCT-006');
    expect(richReport).toContain('Threat assessment: separate from the numeric Risk Score.');
    expect(richReport).not.toContain(hash);

    writeFileSync(join(temp, 'separate-package.json'), JSON.stringify({ name: 'root-app', scripts: {}, dependencies: { depA: 'git+https://git.invalid/a.git' } }));
    writeFileSync(join(temp, 'separate.js'), 'eval("inert")');
    const separate = writeContext('separate', { packageIdentity: { name: 'root-app' }, packageJson: 'separate-package.json',
      packageInstances: [{ id: 'dep-a', packageName: 'depA', installedPath: 'node_modules/depA' }],
      javascriptFiles: [{ path: 'separate.js', packageInstanceId: 'dep-a' }] });
    stdout.length = 0;
    await runCli(['--threats', '--context', separate]);
    expect(process.exitCode).toBe(0);
    expect(stdout.join('\n')).not.toContain('SCT-008');

    const invalid = writeContext('invalid', { packageIdentity: { name: 'root-app' }, packageJson: 'pkg.json', unsupported: true });
    stdout.length = 0;
    stderr.length = 0;
    await runCli(['--threats', '--context', invalid]);
    expect(process.exitCode).toBe(1);
    expect(stdout).toEqual([]);
    expect(stderr.length).toBe(1);

    stdout.length = 0;
    await runCli(['--threats', '--context', join(temp, 'missing-context.json')]);
    expect(process.exitCode).toBe(1);
    expect(stdout).toEqual([]);

    const oversized = join(temp, 'oversized.json');
    const exact = join(temp, 'exact.json');
    const contextPrefix = JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: 'pkg.json' });
    writeFileSync(exact, contextPrefix + ' '.repeat(262_144 - Buffer.byteLength(contextPrefix)));
    await expect(analyzeThreatContextFile(exact)).resolves.toMatchObject({ result: { packageIdentity: 'root-app@?' } });
    writeFileSync(oversized, ' '.repeat(262_145));
    stdout.length = 0;
    await runCli(['--threats', '--context', oversized]);
    expect(process.exitCode).toBe(1);
    expect(stdout).toEqual([]);
  });

  test('cumulative input budget accepts the exact byte limit and rejects limit plus one', async () => {
    const temp = mkdtempSync(join('/private/tmp', 'npm-sentinel-threat-budget-'));
    directories.push(temp);
    const packageText = JSON.stringify({ name: 'root-app', scripts: {} });
    writeFileSync(join(temp, 'package.json'), packageText);
    const javascriptFiles = Array.from({ length: 4 }, (_, index) => ({ path: `source-${index}.js` }));
    const contextObject = { packageIdentity: { name: 'root-app' }, packageJson: 'package.json', packageLock: 'package-lock.json', javascriptFiles };
    const exactContextText = JSON.stringify(contextObject);
    const jsPerFile = 1_048_576;
    const lockBytes = MAX_THREAT_CUMULATIVE_INPUT_BYTES - Buffer.byteLength(exactContextText) - Buffer.byteLength(packageText) - 4 * jsPerFile;
    const lockPrefix = JSON.stringify({ name: 'root-app', version: '1.0.0', lockfileVersion: 3,
      packages: { '': { name: 'root-app', version: '1.0.0' } } });
    expect(lockBytes).toBeGreaterThan(Buffer.byteLength(lockPrefix));
    expect(lockBytes).toBeLessThanOrEqual(16_777_216);
    writeFileSync(join(temp, 'package-lock.json'), lockPrefix + ' '.repeat(lockBytes - Buffer.byteLength(lockPrefix)));
    for (const input of javascriptFiles) writeFileSync(join(temp, input.path), `//${'x'.repeat(jsPerFile - 2)}`);
    writeFileSync(join(temp, 'exact-budget.json'), exactContextText);
    await expect(analyzeThreatContextFile(join(temp, 'exact-budget.json'))).resolves.toMatchObject({ result: { threatCount: 0 } });
    writeFileSync(join(temp, 'over-budget.json'), `${exactContextText} `);
    await expect(analyzeThreatContextFile(join(temp, 'over-budget.json'))).rejects.toThrow(/cumulative input exceeds/);
  });
});
