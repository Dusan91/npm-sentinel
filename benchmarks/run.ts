import { performance } from 'node:perf_hooks';
import os from 'node:os';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { parseDependencyManifestText } from '../src/dependencies/dependency-normalizer.js';
import { parsePackageLockText } from '../src/dependencies/lockfile-parser.js';
import { parseJavaScript } from '../src/scanners/javascript-parser.js';
import { detectObfuscationIndicators } from '../src/detection/obfuscation-detection-engine.js';
import { detectSuspiciousCommands } from '../src/detection/detection-engine.js';
import { scanLifecycleScripts } from '../src/scanners/lifecycle-scanner.js';
import { assessRisk } from '../src/risk/risk-scoring-engine.js';
import { analyzeDependencies } from '../src/dependencies/dependency-detection-engine.js';
import { hashArtifact } from '../src/integrity/integrity-hasher.js';
import { analyzeThreats } from '../src/threats/threat-detection-engine.js';
import { renderJsonReport } from '../src/reporting/json-reporter.js';
import { compareReports } from '../src/reporting/report-comparison.js';
import { REPORT_RULE_SET_ID } from '../src/reporting/rule-registry.js';
import { parseIntegrityMetadata } from '../src/integrity/integrity-metadata-parser.js';
import { buildModeCanonicalReport } from '../src/reporting/mode-report-builder.js';

const rounds = Number(process.env.NPM_SENTINEL_BENCH_ROUNDS ?? 3);
if (!Number.isInteger(rounds) || rounds < 1 || rounds > 20) throw new Error('NPM_SENTINEL_BENCH_ROUNDS must be between 1 and 20.');
async function measure(name: string, datasetSize: number, work: () => unknown | Promise<unknown>): Promise<void> {
  const start = performance.now(); let result: unknown;
  for (let i = 0; i < rounds; i += 1) result = await work();
  const durationMs = Number((performance.now() - start).toFixed(3));
  const findings = Array.isArray(result) ? result.length : undefined;
  console.log(JSON.stringify({ workload: name, datasetSize, rounds, durationMs, findings, rssBytes: process.memoryUsage().rss }));
}
const manifestValue = { name: 'synthetic-benchmark', version: '1.0.0', dependencies: Object.fromEntries(Array.from({length: 400}, (_, i) => [`sample-${i}`, `^${1 + i % 4}.0.0`])) };
const manifestText = JSON.stringify(manifestValue);
const manifest = parseDependencyManifestText(manifestText, 'benchmark/package.json');
const lock = { name: manifestValue.name, lockfileVersion: 3, packages: { '': manifestValue, ...Object.fromEntries(Object.entries(manifestValue.dependencies).map(([name, version]) => [`node_modules/${name}`, { name, version: version.slice(1), resolved: `https://registry.npmjs.org/${name}/-/${name}.tgz`, integrity: 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==' }])) } };
const parsedLock = parsePackageLockText(JSON.stringify(lock), 'benchmark/package-lock.json');
const jsText = Array.from({length: 1000}, (_, i) => `const value${i} = "segment" + "${i}";`).join('\n');
const scripts = scanLifecycleScripts({ scripts: { preinstall: 'curl https://example.invalid/inert', install: 'wget https://example.invalid/inert' } });
const lifecycle = detectSuspiciousCommands(scripts);
const dependencies = analyzeDependencies(manifest, parsedLock);
const threatContext = { packageIdentity: { name: 'synthetic-benchmark', version: '1.0.0' }, packageJson: 'package.json', javascriptFiles: [], lifecycleAssociations: [], packageInstances: [], trustedPackageIdentities: [], expectedRegistryPolicies: [] };
const threatFindings = { lifecycleFindings: lifecycle, javascriptFindings: [], obfuscationFindings: [], dependencyFindings: dependencies.findings, integrityFindings: [], activeDependencyFindings: dependencies.activeFindings, lifecycleScripts: scripts };
const risk = assessRisk({ lifecycleFindings: lifecycle, javascriptFindings: [], obfuscationFindings: [], dependencyFindings: dependencies.activeFindings });
const report = buildModeCanonicalReport({ analysisMode: 'dependencies', analyzedInputs: ['benchmark/package.json'], findings: [], riskAssessment: assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [] }),
  availability: { lifecycle: 'not-applicable', javascript: 'not-applicable', obfuscation: 'not-applicable', dependencies: 'analyzed', dependencyReachability: 'unavailable', integrity: 'not-applicable', threatCorrelation: 'not-analyzed' },
  dependencyDeclarations: { status: 'analyzed', items: manifest.declarations.map((item) => ({ name: item.name, specifier: item.specifier, type: item.type, sourceKind: item.classification.kind })) },
  dependencyGraph: { status: 'unavailable', nodeCount: null, edgeCount: null, unresolvedCount: null, reachableCount: null, unreachableCount: null, records: [], edges: [] },
  dependencyReachability: { available: false, sourceObservations: [], unavailableReason: 'No lockfile.' } });
const dir = await mkdtemp(join(tmpdir(), 'npm-sentinel-benchmark-'));
const artifact = join(dir, 'artifact.bin');
await writeFile(artifact, Buffer.alloc(4 * 1024 * 1024, 0x5a), { flag: 'wx', mode: 0o600 });
try {
  console.log(JSON.stringify({ runtime: process.version, platform: `${os.platform()} ${os.release()} ${os.arch()}`, conditions: 'single local process; warm module cache; synthetic data; no analyzed code execution' }));
  for (const count of [100, 200, 400]) {
    const text = JSON.stringify({ name: 'synthetic-benchmark', version: '1.0.0', dependencies: Object.fromEntries(Array.from({ length: count }, (_, i) => [`sample-${i}`, `^${1 + i % 4}.0.0`])) });
    await measure(`manifest-parse-${count}`, Buffer.byteLength(text), () => parseDependencyManifestText(text, 'benchmark/package.json'));
  }
  await measure('lifecycle-detection', scripts.length, () => detectSuspiciousCommands(scripts));
  for (const count of [250, 500, 1000]) {
    const source = Array.from({ length: count }, (_, i) => `const value${i} = "segment" + "${i}";`).join('\n');
    await measure(`javascript-parse-${count}`, Buffer.byteLength(source), () => parseJavaScript(source, 'script'));
    await measure(`obfuscation-detection-${count}`, source.length, () => detectObfuscationIndicators(source, 'benchmark.js', 'script'));
  }
  await measure('risk-scoring', lifecycle.length + dependencies.activeFindings.length, () => assessRisk({ lifecycleFindings: lifecycle, javascriptFindings: [], obfuscationFindings: [], dependencyFindings: dependencies.activeFindings }));
  for (const count of [100, 200, 400]) {
    const values = Object.fromEntries(Object.entries(manifestValue.dependencies).slice(0, count).map(([name, version]) => [name, { name, version: version.slice(1), resolved: `https://registry.npmjs.org/${name}/-/${name}.tgz`, integrity: 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==' }]));
    const scaledManifest = parseDependencyManifestText(JSON.stringify({ name: manifestValue.name, version: manifestValue.version, dependencies: Object.fromEntries(Object.entries(manifestValue.dependencies).slice(0, count)) }), 'benchmark/package.json');
    const scaledLock = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: { '': manifestValue, ...values } }), 'benchmark/package-lock.json');
    await measure(`dependency-graph-construction-${count}`, scaledLock.packages.length, () => analyzeDependencies(scaledManifest, scaledLock).graph?.nodes ?? []);
  }
  for (const size of [1, 2, 4]) {
    await writeFile(artifact, Buffer.alloc(size * 1024 * 1024, 0x5a));
    await measure(`artifact-hashing-${size}MiB`, size * 1024 * 1024, () => hashArtifact(artifact));
  }
  await measure('threat-correlation', dependencies.findings.length + lifecycle.length, () => analyzeThreats(threatContext, threatFindings, dependencies).threats);
  await measure('report-generation', Buffer.byteLength(JSON.stringify(report)), () => renderJsonReport(report));
  await measure('report-comparison', 1, () => compareReports(report, report));
  await measure('integrity-metadata-parse', 64, () => parseIntegrityMetadata('sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=='));
} finally { await rm(dir, { recursive: true, force: true }); }
