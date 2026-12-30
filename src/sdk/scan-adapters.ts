import { createHash } from 'node:crypto';
import { readBoundedDependencyFile, MAX_DEPENDENCY_LOCKFILE_BYTES, MAX_DEPENDENCY_MANIFEST_BYTES } from '../dependencies/dependency-reader.js';
import { analyzeDependencies } from '../dependencies/dependency-detection-engine.js';
import { parseDependencyManifestText } from '../dependencies/dependency-normalizer.js';
import { parsePackageLockText } from '../dependencies/lockfile-parser.js';
import type { DependencyAnalysisResult } from '../dependencies/dependency.types.js';
import { detectSuspiciousCommands } from '../detection/detection-engine.js';
import { detectJavaScriptIndicators } from '../detection/javascript-detection-engine.js';
import { detectObfuscationIndicators } from '../detection/obfuscation-detection-engine.js';
import { analyzeIntegrity } from '../integrity/integrity-detection-engine.js';
import { hashArtifact } from '../integrity/integrity-hasher.js';
import { verifyIntegrity } from '../integrity/integrity-verifier.js';
import type { ExpectedIntegrityMetadata } from '../integrity/integrity.types.js';
import { assessRisk } from '../risk/risk-scoring-engine.js';
import { scanLifecycleScripts } from '../scanners/lifecycle-scanner.js';
import { readPackageJson } from '../scanners/package-json-reader.js';
import { readJavaScriptFile } from '../scanners/javascript-file-reader.js';
import type { ThreatContextRun } from '../threats/threat-context-analyzer.js';
import { analyzeThreatContextFile } from '../threats/threat-context-analyzer.js';
import { buildCanonicalReport } from '../reporting/report-builder.js';
import { buildModeCanonicalReport, type ModeFindingInput } from '../reporting/mode-report-builder.js';
import type { CanonicalReport } from '../reporting/report.types.js';

const NA = 'not-applicable' as const;
const NN = 'not-analyzed' as const;
const emptyRisk = () => assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [],
  dependencyFindings: [], integrityFindings: [] });
const digestIdentity = (values: readonly string[]): string => createHash('sha256').update(JSON.stringify(values), 'utf8').digest('hex').slice(0, 24);

export async function adaptPackage(path: string, identity: string): Promise<CanonicalReport> {
  const packageJson = await readPackageJson(path);
  const scripts = scanLifecycleScripts(packageJson);
  const rawFindings = detectSuspiciousCommands(scripts);
  const riskAssessment = assessRisk({ lifecycleFindings: rawFindings, lifecycleFilePath: identity, javascriptFindings: [], obfuscationFindings: [], dependencyFindings: [], integrityFindings: [] });
  const findings: ModeFindingInput[] = rawFindings.map((item) => ({ ruleId: item.ruleId,
    identity: `lifecycle:${digestIdentity([identity, item.ruleId, item.lifecycleScript])}`, evidenceCategory: 'lifecycle', evidenceKind: 'base-finding',
    provenance: 'inspected-package-json', description: item.description, evidence: item.matchedText, sourceIdentity: identity, lifecycleScript: item.lifecycleScript }));
  const manifest = packageJson as Record<string, unknown>;
  const observedPackageIdentity = typeof manifest.name === 'string'
    ? `${manifest.name}${typeof manifest.version === 'string' ? `@${manifest.version}` : ''}` : undefined;
  return buildModeCanonicalReport({ analysisMode: 'package', analyzedInputs: [identity], findings, riskAssessment,
    ...(observedPackageIdentity === undefined ? {} : { observedPackageIdentity }),
    availability: { lifecycle: 'analyzed', javascript: NA, obfuscation: NA, dependencies: NA, dependencyReachability: NA, integrity: NA, threatCorrelation: NN },
    lifecycleScripts: scripts.map((item) => ({ name: item.name, commandPresent: item.command.length > 0 })),
    limitations: ['Lifecycle command text was inspected as data and was not executed.'] });
}

export async function adaptJavaScript(path: string, identity: string, sourceType: 'script' | 'module'): Promise<CanonicalReport> {
  const source = await readJavaScriptFile(path);
  const javascriptFindings = detectJavaScriptIndicators(source, identity, sourceType);
  const obfuscationFindings = detectObfuscationIndicators(source, identity, sourceType);
  const riskAssessment = assessRisk({ lifecycleFindings: [], javascriptFindings, obfuscationFindings, dependencyFindings: [], integrityFindings: [] });
  const findings: ModeFindingInput[] = [
    ...javascriptFindings.map((item) => ({ ruleId: item.ruleId, identity: `javascript:${digestIdentity([identity, item.ruleId, String(item.location.line), String(item.location.column)])}`,
      evidenceCategory: 'javascript' as const, evidenceKind: 'base-finding' as const, provenance: 'inspected-javascript' as const,
      description: item.description, evidence: item.matchedSource, sourceIdentity: identity, sourceType, location: item.location })),
    ...obfuscationFindings.map((item) => ({ ruleId: item.ruleId, identity: `obfuscation:${digestIdentity([identity, item.ruleId, String(item.location.line), String(item.location.column)])}`,
      evidenceCategory: 'obfuscation' as const, evidenceKind: 'base-finding' as const, provenance: 'inspected-javascript' as const,
      description: item.description, evidence: item.matchedSource, sourceIdentity: identity, sourceType, location: item.location })),
  ];
  return buildModeCanonicalReport({ analysisMode: 'javascript', analyzedInputs: [identity], findings, riskAssessment,
    availability: { lifecycle: NA, javascript: 'analyzed', obfuscation: 'analyzed', dependencies: NA, dependencyReachability: NA, integrity: NA, threatCorrelation: NN },
    javascriptSources: [{ sourceIdentity: identity, sourceType }], limitations: ['JavaScript static indicators do not establish runtime execution.'] });
}

function dependencyFindings(result: DependencyAnalysisResult): ModeFindingInput[] {
  return result.findings.map((item) => ({ ruleId: item.ruleId,
    identity: `dependency:${digestIdentity([item.ruleId, item.dependencyName, item.dependencyType, item.scope, item.installedPath ?? '', item.sourceIdentity])}`,
    evidenceCategory: 'dependency', evidenceKind: 'inspected-record',
    provenance: item.scope === 'manifest' ? 'dependency-manifest' : item.scope === 'reachable-lockfile' ? 'reachable-lockfile' : 'unreachable-lockfile',
    description: item.description, evidence: `${item.specifier}${item.resolved === undefined ? '' : `; observed source ${item.resolved}`}`,
    sourceIdentity: item.sourceIdentity, dependencyScope: item.scope, dependencyName: item.dependencyName,
    dependencySpecifier: item.specifier, dependencyType: item.dependencyType, ...(item.installedPath === undefined ? {} : { installedPath: item.installedPath }) }));
}

function dependencyReport(result: DependencyAnalysisResult, identities: readonly string[]): CanonicalReport {
  const graph = result.graph;
  const manifestIdentity = result.manifest.name === undefined ? undefined : `${result.manifest.name}${result.manifest.version === undefined ? '' : `@${result.manifest.version}`}`;
  const riskAssessment = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [], dependencyFindings: result.activeFindings, integrityFindings: [] });
  return buildModeCanonicalReport({ analysisMode: 'dependencies', analyzedInputs: identities, findings: dependencyFindings(result), riskAssessment,
    ...(manifestIdentity === undefined ? {} : { observedPackageIdentity: manifestIdentity }), completeness: result.analysisCompleteness,
    limitations: result.analysisCompleteness === 'partial' ? ['Some dependency graph relationships were unresolved or unsupported.'] : [],
    availability: { lifecycle: NA, javascript: NA, obfuscation: NA, dependencies: 'analyzed',
      dependencyReachability: graph === undefined ? 'unavailable' : 'analyzed', integrity: NA, threatCorrelation: NN },
    dependencyDeclarations: { status: 'analyzed', items: result.manifest.declarations.map((item) => ({ name: item.name, specifier: item.specifier, type: item.type, sourceKind: item.classification.kind })) },
    dependencyGraph: { status: graph === undefined ? 'unavailable' : 'analyzed', nodeCount: graph?.nodes.length ?? null, edgeCount: graph?.edges.length ?? null,
      unresolvedCount: graph?.unresolvedCount ?? null, reachableCount: graph?.reachableInstalledPaths.size ?? null,
      unreachableCount: result.lockfile === undefined ? null : result.lockfile.packages.length - (graph?.reachableInstalledPaths.size ?? 0),
      records: (graph?.nodes ?? []).map((node) => ({ identity: node.identity, packageName: node.name, version: node.version ?? null,
        installedPath: node.installedPath ?? null, sourceIdentity: node.sourceIdentity,
        reachable: node.isRoot || (node.installedPath !== undefined && graph?.reachableInstalledPaths.has(node.installedPath) === true), link: node.link })),
      edges: (graph?.edges ?? []).map((edge) => ({ fromIdentity: edge.from, toIdentity: edge.to, dependencyName: edge.dependencyName,
        sourceCompatibility: edge.sourceCompatibility, versionCompatibility: edge.versionCompatibility, unresolved: edge.unresolved, ...(edge.reason === undefined ? {} : { reason: edge.reason }) })) },
    dependencyReachability: { available: graph !== undefined, sourceObservations: [], ...(graph === undefined ? { unavailableReason: 'No lockfile was supplied.' } : {}) } });
}

export async function adaptDependencies(manifestPath: string, manifestIdentity: string, lockfilePath?: string, lockfileIdentity?: string): Promise<CanonicalReport> {
  const manifestBuffer = await readBoundedDependencyFile(manifestPath, MAX_DEPENDENCY_MANIFEST_BYTES, 'Dependency manifest');
  const manifestText = new TextDecoder('utf-8', { fatal: true }).decode(manifestBuffer);
  const manifest = parseDependencyManifestText(manifestText, manifestIdentity);
  let lockfile;
  if (lockfilePath !== undefined && lockfileIdentity !== undefined) {
    const bytes = await readBoundedDependencyFile(lockfilePath, MAX_DEPENDENCY_LOCKFILE_BYTES, 'Dependency lockfile');
    lockfile = parsePackageLockText(new TextDecoder('utf-8', { fatal: true }).decode(bytes), lockfileIdentity);
  }
  return dependencyReport(analyzeDependencies(manifest, lockfile), [manifestIdentity, ...(lockfileIdentity === undefined ? [] : [lockfileIdentity])]);
}

function integrityReport(artifactIdentity: string, verification: ReturnType<typeof verifyIntegrity>, hashOnly: boolean): CanonicalReport {
  const analysis = hashOnly ? { verification, findings: [] as ReturnType<typeof analyzeIntegrity>['findings'] } : analyzeIntegrity(verification);
  const riskAssessment = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [], dependencyFindings: [], integrityFindings: analysis.findings });
  const findings: ModeFindingInput[] = analysis.findings.map((item) => ({ ruleId: item.ruleId,
    identity: `integrity:${digestIdentity([item.ruleId, artifactIdentity, item.expectedMetadataIdentity])}`, evidenceCategory: 'integrity',
    evidenceKind: 'base-finding', provenance: 'integrity-verification', description: item.description,
    evidence: `${item.verificationStatus}${item.algorithm === undefined ? '' : ` ${item.algorithm}`}`, sourceIdentity: artifactIdentity, integrityStatus: item.verificationStatus }));
  return buildModeCanonicalReport({ analysisMode: hashOnly ? 'hash' : 'integrity', analyzedInputs: [artifactIdentity], findings, riskAssessment,
    availability: { lifecycle: NA, javascript: NA, obfuscation: NA, dependencies: NA, dependencyReachability: NA,
      integrity: hashOnly ? 'unverified' : 'analyzed', threatCorrelation: NN },
    integrity: { status: hashOnly ? 'unverified' : 'analyzed', findingCount: findings.length,
      results: verification.entries.map((entry) => ({ identity: entry.identity, verificationStatus: entry.status,
        ...(entry.selectedAlgorithm === undefined ? {} : { selectedAlgorithm: entry.selectedAlgorithm }),
        ...(analysis.findings.find((finding) => finding.expectedMetadataIdentity === entry.identity) === undefined ? {} :
          { ruleId: analysis.findings.find((finding) => finding.expectedMetadataIdentity === entry.identity)!.ruleId }) })).sort((a,b) => a.identity.localeCompare(b.identity)),
      artifactSize: verification.artifactSize, digests: verification.digests,
      limitation: hashOnly ? 'Hash-only mode computes bytes and does not verify against expected metadata.' : 'Digest agreement does not establish publisher authenticity or malware safety.' } });
}

export async function adaptHash(path: string, artifactIdentity: string): Promise<CanonicalReport> {
  const hashes = await hashArtifact(path);
  return integrityReport(artifactIdentity, verifyIntegrity(hashes, []), true);
}

export async function adaptIntegrity(path: string, artifactIdentity: string, expected: readonly ExpectedIntegrityMetadata[]): Promise<CanonicalReport> {
  const hashes = await hashArtifact(path);
  return integrityReport(artifactIdentity, verifyIntegrity(hashes, expected), false);
}

export async function adaptThreats(preflight: ThreatContextRun): Promise<CanonicalReport> {
  return buildCanonicalReport(preflight);
}
