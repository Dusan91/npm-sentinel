import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { readPackageJson } from './scanners/package-json-reader.js';
import { scanLifecycleScripts } from './scanners/lifecycle-scanner.js';
import { detectSuspiciousCommands } from './detection/detection-engine.js';
import { readJavaScriptFile } from './scanners/javascript-file-reader.js';
import { detectJavaScriptIndicators } from './detection/javascript-detection-engine.js';
import { detectObfuscationIndicators } from './detection/obfuscation-detection-engine.js';
import type { JavaScriptSourceType } from './scanners/javascript-parser.js';
import { assessRisk } from './risk/risk-scoring-engine.js';
import type { RiskAssessment } from './risk/risk.types.js';
import {
  MAX_DEPENDENCY_LOCKFILE_BYTES,
  MAX_DEPENDENCY_MANIFEST_BYTES,
  readBoundedDependencyFile,
} from './dependencies/dependency-reader.js';
import { parseDependencyManifestText } from './dependencies/dependency-normalizer.js';
import { parsePackageLockText } from './dependencies/lockfile-parser.js';
import { analyzeDependencies as runDependencyAnalysis } from './dependencies/dependency-detection-engine.js';
import type { DependencyAnalysisResult, DependencyGraphEdge } from './dependencies/dependency.types.js';
import { hashArtifact } from './integrity/integrity-hasher.js';
import { analyzeIntegrity } from './integrity/integrity-detection-engine.js';
import {
  verifyIntegrity,
  MAX_INTEGRITY_IDENTITY_LENGTH,
  MAX_INTEGRITY_LOCKFILE_PACKAGE_PATH_LENGTH,
  MAX_INTEGRITY_METADATA_SOURCES,
} from './integrity/integrity-verifier.js';
import type { ExpectedIntegrityMetadata } from './integrity/integrity.types.js';
import { parseIntegrityMetadata, MAX_INTEGRITY_METADATA_LENGTH } from './integrity/integrity-metadata-parser.js';
import { analyzeThreatContextFile } from './threats/threat-context-analyzer.js';
import { buildCanonicalReport, compareReports, parseJsonReport, readReportFile, renderHtmlReport, renderJsonReport, renderMarkdownReport, renderSarifReport, writeReportFile } from './reporting/index.js';
import { stableJson } from './reporting/stable-json.js';

const TOOL_NAME = 'NPM SENTINEL v0.9.0';
function safeReportingError(error: unknown): string {
  const raw = error instanceof Error ? error.message : 'Unknown reporting error';
  const hadTerminalControl = /[\u0000-\u001f\u007f-\u009f]/.test(raw);
  return hadTerminalControl ? 'Reporting operation failed. �' : 'Reporting operation failed (input, validation, resource, or output error).';
}
const LIFECYCLE_NAMES = ['preinstall', 'install', 'postinstall'] as const;
const USAGE = [
  'Usage:',
  '  npm-sentinel <path-to-package.json>',
  '  npm-sentinel --deps <path-to-package.json>',
  '  npm-sentinel --deps <path-to-package.json> --lockfile <path-to-package-lock.json>',
  '  npm-sentinel --js <path-to-javascript-file>',
  '  npm-sentinel --js <path-to-javascript-file> --script',
  '  npm-sentinel --hash <path-to-package-artifact>',
  '  npm-sentinel --integrity <path-to-package-artifact> --expected <SRI_METADATA>',
  '  npm-sentinel --integrity <path-to-package-artifact> --lockfile <package-lock.json> --package-path <installed-path>',
  '  npm-sentinel --threats --context <context.json>',
  '  npm-sentinel --threats --context <context.json> --format <json|html|markdown|sarif> --output <report-path>',
  '  npm-sentinel --compare <baseline.json> <current.json>',
].join('\n');

function sanitizeTerminalText(value: string): string {
  // Replace C0/C1 control characters, including ESC and line breaks.
  return value.replace(/[\u0000-\u001f\u007f-\u009f]/g, '\uFFFD');
}

function invalidArguments(): void {
  console.error(USAGE);
  process.exitCode = 2;
}

function printRiskAssessment(assessment: RiskAssessment): void {
  console.log('');
  console.log('RISK ASSESSMENT');
  console.log(`Risk score: ${assessment.finalScore}/100`);
  console.log(`Risk level: ${sanitizeTerminalText(assessment.riskLevel)}`);
  console.log(`Raw score: ${assessment.rawWeightedScore}`);
  console.log(`Deduplication adjustment: ${assessment.deduplicationAdjustment}`);
  console.log(`Correlation adjustment: ${assessment.correlationAdjustment}`);
  if (assessment.explanations.length === 0) {
    console.log('Scoring explanation: No deduplication or correlation adjustments applied.');
  } else {
    console.log('Scoring explanation:');
    for (const explanation of assessment.explanations) {
      console.log(`  ${sanitizeTerminalText(explanation.explanation)}`);
    }
  }
}

async function analyzeJavaScript(filePath: string, sourceType: JavaScriptSourceType): Promise<void> {
  const displayPath = sanitizeTerminalText(resolve(filePath));
  const source = await readJavaScriptFile(filePath);
  const javascriptFindings = detectJavaScriptIndicators(source, filePath, sourceType);
  const obfuscationFindings = detectObfuscationIndicators(source, filePath, sourceType);
  const riskAssessment = assessRisk({
    lifecycleFindings: [],
    javascriptFindings,
    obfuscationFindings,
  });

  console.log(TOOL_NAME);
  console.log('Analysis mode: JavaScript');
  console.log(`Analyzed file: ${displayPath}`);
  console.log(`Source type: ${sanitizeTerminalText(sourceType)}`);
  console.log('');
  console.log('JAVASCRIPT SECURITY FINDINGS');

  if (javascriptFindings.length === 0) {
    console.log('No matching JavaScript security indicators found');
  } else {
    for (const finding of javascriptFindings) {
      console.log(`Severity: ${sanitizeTerminalText(finding.severity.toUpperCase())}`);
      console.log(`Rule ID: ${sanitizeTerminalText(finding.ruleId)}`);
      console.log(`Name: ${sanitizeTerminalText(finding.name)}`);
      console.log(`Description: ${sanitizeTerminalText(finding.description)}`);
      console.log(`Category: ${sanitizeTerminalText(finding.category)}`);
      console.log(`File path: ${sanitizeTerminalText(finding.filePath)}`);
      console.log(`Node type: ${sanitizeTerminalText(finding.nodeType)}`);
      console.log(`Line: ${finding.location.line}`);
      console.log(`Column: ${finding.location.column}`);
      console.log(`Matched source: ${sanitizeTerminalText(finding.matchedSource)}`);
    }
  }

  console.log(`Total JavaScript security findings: ${javascriptFindings.length}`);
  console.log('');
  console.log('OBFUSCATION SECURITY FINDINGS');

  if (obfuscationFindings.length === 0) {
    console.log('No matching obfuscation security indicators found');
  } else {
    for (const finding of obfuscationFindings) {
      console.log(`Severity: ${sanitizeTerminalText(finding.severity.toUpperCase())}`);
      console.log(`Rule ID: ${sanitizeTerminalText(finding.ruleId)}`);
      console.log(`Name: ${sanitizeTerminalText(finding.name)}`);
      console.log(`Description: ${sanitizeTerminalText(finding.description)}`);
      console.log(`Category: ${sanitizeTerminalText(finding.category)}`);
      console.log(`File path: ${sanitizeTerminalText(finding.filePath)}`);
      console.log(`Node type: ${sanitizeTerminalText(finding.nodeType)}`);
      console.log(`Line: ${finding.location.line}`);
      console.log(`Column: ${finding.location.column}`);
      console.log(`Matched source: ${sanitizeTerminalText(finding.matchedSource)}`);
      console.log(`Evidence: ${sanitizeTerminalText(finding.evidence)}`);
    }
  }

  const totalFindings = javascriptFindings.length + obfuscationFindings.length;
  console.log(`Total obfuscation security findings: ${obfuscationFindings.length}`);
  console.log(`Total security findings: ${totalFindings}`);
  if (totalFindings > 0) {
    console.log('Manual review required');
  }
  printRiskAssessment(riskAssessment);
  console.log('Malware verdict: Unknown');
}

async function analyzeThreatContext(contextPath: string, reportOptions?: { readonly format: 'json' | 'html' | 'markdown' | 'sarif'; readonly outputPath: string }): Promise<void> {
  const run = await analyzeThreatContextFile(contextPath);
  if (reportOptions !== undefined) {
    const report = buildCanonicalReport(run);
    await writeReportFile(reportOptions.outputPath, report, reportOptions.format, run.analyzedInputs);
    return;
  }
  const { result, dependencyAnalysis } = run;
  console.log(TOOL_NAME);
  console.log('Analysis mode: Supply chain threats');
  console.log(`Analysis scope: ${sanitizeTerminalText(result.packageIdentity)}`);
  console.log('Analyzed inputs:');
  for (const input of run.analyzedInputs) console.log(`  ${sanitizeTerminalText(input)}`);
  console.log(`Analysis completeness: ${sanitizeTerminalText(result.analysisCompleteness)}`);
  console.log(`Identity consistency: ${result.identityConsistency.status}`);
  for (const reason of result.identityConsistency.reasons) console.log(`  ${sanitizeTerminalText(reason)}`);
  for (const reason of result.completenessReasons) console.log(`  Limitation: ${sanitizeTerminalText(reason)}`);
  console.log('Package identities:');
  console.log(`  Root claim: ${sanitizeTerminalText(result.packageIdentity)}`);
  const observedManifestIdentity = `${dependencyAnalysis.manifest.name ?? '?'}@${dependencyAnalysis.manifest.version ?? '?'}`;
  console.log(`  Manifest observation: ${sanitizeTerminalText(observedManifestIdentity)}`);
  if (dependencyAnalysis.rootIdentity !== undefined) {
    console.log(`  Manifest-lockfile root comparison: ${sanitizeTerminalText(dependencyAnalysis.rootIdentity.status)}`);
  }
  for (const instance of run.context.packageInstances) {
    console.log(`  Installed claim: ${sanitizeTerminalText(`${instance.packageName}@${instance.version ?? '?'} (${instance.installedPath})`)}`);
  }
  console.log('Base finding summary:');
  for (const [category, count] of Object.entries(result.baseFindingSummary)) console.log(`  ${sanitizeTerminalText(category)}: ${count}`);
  console.log(`Dependency declarations: ${dependencyAnalysis.declarationCount}`);
  console.log('Dependency source observations:');
  if (result.dependencySourceObservations.length === 0) console.log('  None available');
  for (const observation of result.dependencySourceObservations) {
    const observedPackage = `${observation.packageName}${observation.observedVersion === undefined ? '' : `@${observation.observedVersion}`}`;
    console.log(`  ${sanitizeTerminalText(observedPackage)} [${sanitizeTerminalText(observation.scope)}]: ${sanitizeTerminalText(observation.status)}`);
    if (observation.installedPath !== undefined) console.log(`    Installed path: ${sanitizeTerminalText(observation.installedPath)}`);
    if (observation.expectedPolicyIdentity !== undefined) console.log(`    Expected policy: ${sanitizeTerminalText(observation.expectedPolicyIdentity)}`);
    if (observation.observedSource !== undefined) console.log(`    Observed source: ${sanitizeTerminalText(observation.observedSource)}`);
  }
  console.log(`Reachable lockfile records: ${dependencyAnalysis.graph?.reachableInstalledPaths.size ?? 'unavailable'}`);
  const reachable = dependencyAnalysis.graph?.reachableInstalledPaths;
  const unreachableCount = dependencyAnalysis.lockfile === undefined ? 'unavailable'
    : dependencyAnalysis.lockfile.packages.filter((item) => !reachable?.has(item.installedPath)).length;
  console.log(`Unreachable lockfile records: ${unreachableCount}`);
  console.log(`Unresolved dependency relationships: ${dependencyAnalysis.graph?.unresolvedCount ?? 'unavailable'}`);
  console.log('Dependency finding scope:');
  for (const scope of ['manifest', 'reachable-lockfile', 'unreachable-lockfile'] as const) {
    console.log(`  ${scope}: ${dependencyAnalysis.findings.filter((finding) => finding.scope === scope).length}`);
  }
  console.log('THREAT PATTERNS');
  if (result.threats.length === 0) console.log('No correlated threat patterns found');
  for (const threat of result.threats) {
    console.log(`${sanitizeTerminalText(threat.ruleId)} ${sanitizeTerminalText(threat.name)} (${sanitizeTerminalText(threat.severity)})`);
    console.log(`  Package: ${sanitizeTerminalText(threat.packageIdentity)}`);
    console.log(`  Confidence: ${sanitizeTerminalText(threat.evidenceConfidence)} — ${sanitizeTerminalText(threat.confidenceExplanation)}`);
    console.log(`  Indicator confidence: ${sanitizeTerminalText(threat.indicatorConfidence)}`);
    console.log(`  Package attribution confidence: ${sanitizeTerminalText(threat.packageAttributionConfidence)}`);
    console.log(`  Explanation: ${sanitizeTerminalText(threat.explanation)}`);
    if (threat.dependencyScope !== undefined) console.log(`  Dependency scope: ${sanitizeTerminalText(threat.dependencyScope)}`);
    for (const evidence of threat.supportingEvidence) {
      console.log(`  Evidence: ${sanitizeTerminalText(evidence.ruleId ?? evidence.evidenceKind)} ${sanitizeTerminalText(evidence.evidenceIdentity)} [${sanitizeTerminalText(evidence.provenance)}]`);
      if (evidence.lifecycleScript !== undefined) console.log(`    Lifecycle script: ${sanitizeTerminalText(evidence.lifecycleScript)}`);
      if (evidence.sourceIdentity.length > 0) console.log(`    Source: ${sanitizeTerminalText(evidence.sourceIdentity)}`);
    }
    for (const relationship of threat.unverifiedRelationships) console.log(`  Unverified relationship: ${sanitizeTerminalText(relationship)}`);
  }
  console.log(`Threat count: ${result.threatCount}`);
  console.log('Unverified relationships:');
  if (result.unverifiedRelationships.length === 0) console.log('  None reported');
  for (const relationship of result.unverifiedRelationships) console.log(`  ${sanitizeTerminalText(relationship)}`);
  printRiskAssessment(result.riskAssessment);
  console.log('Threat assessment: separate from the numeric Risk Score.');
  console.log('Malware verdict: Unknown');
  console.log('Limitations: Heuristic indicators do not confirm malicious behavior. Caller policies and associations are claims, unreachable records are not proven unused, and package/artifact identity is not inferred from filenames.');
}

async function analyzePackageJson(packagePath: string): Promise<void> {
  const displayPath = sanitizeTerminalText(resolve(packagePath));

  const packageJson = await readPackageJson(packagePath);
  const lifecycleScripts = scanLifecycleScripts(packageJson);
  const findings = detectSuspiciousCommands(lifecycleScripts);
  const riskAssessment = assessRisk({
    lifecycleFindings: findings,
    javascriptFindings: [],
    obfuscationFindings: [],
    lifecycleFilePath: packagePath,
  });
  const scriptsByName = new Map(
    lifecycleScripts.map((script) => [script.name, script.command]),
  );

  console.log(TOOL_NAME);
  console.log(`Analyzed file: ${displayPath}`);

  for (const name of LIFECYCLE_NAMES) {
    const command = scriptsByName.get(name);

    if (command === undefined) {
      console.log(`${name}: not found`);
    } else {
      console.log(`${name}: found`);
      console.log(`  Command: ${sanitizeTerminalText(command)}`);
    }
  }

  console.log(`Total lifecycle scripts found: ${lifecycleScripts.length}`);

  console.log('');
  console.log('SECURITY FINDINGS');

  if (findings.length === 0) {
    console.log('No matching security indicators found');
  } else {
    for (const finding of findings) {
      console.log(`Severity: ${sanitizeTerminalText(finding.severity.toUpperCase())}`);
      console.log(`Rule ID: ${sanitizeTerminalText(finding.ruleId)}`);
      console.log(`Name: ${sanitizeTerminalText(finding.name)}`);
      console.log(`Description: ${sanitizeTerminalText(finding.description)}`);
      console.log(`Category: ${sanitizeTerminalText(finding.category)}`);
      console.log(`Lifecycle script: ${sanitizeTerminalText(finding.lifecycleScript)}`);
      console.log(`Matched text: ${sanitizeTerminalText(finding.matchedText)}`);
    }
  }

  console.log(`Total security findings: ${findings.length}`);

  if (lifecycleScripts.length > 0) {
    console.log('Manual review required');
  }

  printRiskAssessment(riskAssessment);
  console.log('Malware verdict: Unknown');
}

function printUnresolvedDependency(edge: DependencyGraphEdge): void {
  console.log(`  ${sanitizeTerminalText(edge.dependencyName)}: ${sanitizeTerminalText(edge.reason ?? 'unresolved')} ` +
    `(source: ${sanitizeTerminalText(edge.sourceCompatibility)}, version: ${sanitizeTerminalText(edge.versionCompatibility)}` +
    `${edge.candidateInstalledPath === undefined ? '' : `, candidate: ${sanitizeTerminalText(edge.candidateInstalledPath)}`})`);
}

function printDependencyFindings(title: string, findings: DependencyAnalysisResult['findings']): void {
  console.log('');
  console.log(title);
  if (findings.length === 0) {
    console.log('No matching dependency security indicators found');
  } else {
    for (const finding of findings) {
      console.log(`Rule ID: ${sanitizeTerminalText(finding.ruleId)}`);
      console.log(`Name: ${sanitizeTerminalText(finding.name)}`);
      console.log(`Description: ${sanitizeTerminalText(finding.description)}`);
      console.log(`Severity: ${sanitizeTerminalText(finding.severity.toUpperCase())}`);
      console.log(`Dependency: ${sanitizeTerminalText(finding.dependencyName)}`);
      console.log(`Specifier: ${sanitizeTerminalText(finding.specifier)}`);
      console.log(`Dependency type: ${sanitizeTerminalText(finding.dependencyType)}`);
      console.log(`Source identity: ${sanitizeTerminalText(finding.sourceIdentity)}`);
      console.log(`Finding scope: ${sanitizeTerminalText(finding.scope)}`);
      if (finding.installedPath !== undefined) {
        console.log(`Installed path: ${sanitizeTerminalText(finding.installedPath)}`);
      }
      if (finding.resolved !== undefined) console.log(`Resolved source: ${sanitizeTerminalText(finding.resolved)}`);
      if (finding.relatedReference !== undefined) {
        console.log(`Similar reference package: ${sanitizeTerminalText(finding.relatedReference)}`);
      }
    }
  }
  console.log(`Total findings in this scope: ${findings.length}`);
  if (findings.length > 0) console.log('Manual review required');
}

async function analyzeDependencyFiles(manifestPath: string, lockfilePath?: string): Promise<void> {
  const manifestBuffer = await readBoundedDependencyFile(
    manifestPath, MAX_DEPENDENCY_MANIFEST_BYTES, 'Dependency manifest',
  );
  let manifestText: string;
  try {
    manifestText = new TextDecoder('utf-8', { fatal: true }).decode(manifestBuffer);
  } catch (error) {
    throw new Error(`Dependency manifest is not valid UTF-8: ${manifestPath}`, { cause: error });
  }
  const manifest = parseDependencyManifestText(manifestText, manifestPath);

  let lockfile;
  if (lockfilePath !== undefined) {
    const lockfileBuffer = await readBoundedDependencyFile(
      lockfilePath, MAX_DEPENDENCY_LOCKFILE_BYTES, 'Dependency lockfile',
    );
    let lockfileText: string;
    try {
      lockfileText = new TextDecoder('utf-8', { fatal: true }).decode(lockfileBuffer);
    } catch (error) {
      throw new Error(`Dependency lockfile is not valid UTF-8: ${lockfilePath}`, { cause: error });
    }
    lockfile = parsePackageLockText(lockfileText, lockfilePath);
  }
  const result = runDependencyAnalysis(manifest, lockfile);
  const riskAssessment = assessRisk({
    lifecycleFindings: [],
    javascriptFindings: [],
    obfuscationFindings: [],
    dependencyFindings: result.activeFindings,
  });

  console.log(TOOL_NAME);
  console.log('Analysis mode: Dependencies');
  console.log(`Analyzed manifest: ${sanitizeTerminalText(resolve(manifestPath))}`);
  if (lockfilePath !== undefined) console.log(`Analyzed lockfile: ${sanitizeTerminalText(resolve(lockfilePath))}`);
  console.log(`Dependency declarations: ${result.declarationCount}`);
  console.log(`dependencies: ${result.countsByType.dependencies}`);
  console.log(`devDependencies: ${result.countsByType.devDependencies}`);
  console.log(`peerDependencies: ${result.countsByType.peerDependencies}`);
  console.log(`optionalDependencies: ${result.countsByType.optionalDependencies}`);
  if (result.graph === undefined) {
    console.log(`Direct dependency declarations: ${result.declarationCount}`);
    console.log('Transitive dependency count: unavailable (no lockfile provided)');
    console.log('Graph statistics: unavailable (no lockfile provided)');
    console.log('Unresolved dependency references: unavailable (no lockfile provided)');
  } else {
    console.log(`Direct dependency declarations: ${result.graph.directDependencyCount}`);
    console.log(`Transitive dependency count: ${result.graph.transitiveDependencyCount}`);
    console.log(`Graph nodes: ${result.graph.nodes.length}`);
    console.log(`Graph edges: ${result.graph.edges.length}`);
    console.log(`Unresolved dependency references: ${result.graph.unresolvedCount}`);
    for (const edge of result.graph.edges) {
      if (edge.unresolved) printUnresolvedDependency(edge);
    }
    console.log(`Reachable lockfile records: ${result.graph.reachableInstalledPaths.size}`);
    console.log(`Unreachable lockfile records: ${(result.lockfile?.packages.length ?? 0) - result.graph.reachableInstalledPaths.size}`);
  }
  console.log('Relationship compatibility: source compatibility is verified only for registry archive metadata; exact versions are checked, while ranges and tags remain unchecked. Unsupported sources and link records are not traversed.');
  console.log(`Manifest-lockfile consistency entries: ${result.consistency.length}`);
  for (const entry of result.consistency) {
    console.log(`  ${sanitizeTerminalText(entry.dependencyType)} ${sanitizeTerminalText(entry.declarationName)}: ${sanitizeTerminalText(entry.status)}${entry.reason === undefined ? '' : ` (${sanitizeTerminalText(entry.reason)})`}`);
  }
  if (result.rootIdentity !== undefined) console.log(`Root package identity consistency: ${result.rootIdentity.status}`);
  console.log(`Analysis completeness: ${result.analysisCompleteness}`);
  printDependencyFindings('ACTIVE DEPENDENCY SECURITY FINDINGS', result.activeFindings);
  printDependencyFindings('UNREACHABLE LOCKFILE SECURITY FINDINGS', result.unreachableFindings);
  printRiskAssessment(riskAssessment);
  console.log('Primary risk score scope: manifest findings and confirmed reachable lockfile findings. Unreachable lockfile findings are listed separately and excluded.');
  console.log('Unreachable does not prove unused, uninstalled, or harmless. Peer placement, links, workspaces, and semver ranges are not fully resolved.');
  console.log('Malware verdict: Unknown');
}

async function analyzeIntegrityArtifact(
  artifactPath: string,
  expectedSources: readonly ExpectedIntegrityMetadata[],
  hashOnly: boolean,
): Promise<void> {
  if (expectedSources.length > MAX_INTEGRITY_METADATA_SOURCES) throw new Error('Integrity metadata source count exceeds its configured limit.');
  for (const source of expectedSources) {
    if (source.identity.length === 0 || source.identity.length > MAX_INTEGRITY_IDENTITY_LENGTH) {
      throw new Error('Integrity metadata identity exceeds its configured limit.');
    }
    if (source.metadata !== undefined) {
      if (source.metadata.length > MAX_INTEGRITY_METADATA_LENGTH) {
        throw new Error(`Integrity metadata exceeds the ${MAX_INTEGRITY_METADATA_LENGTH}-code-unit limit.`);
      }
      parseIntegrityMetadata(source.metadata);
    }
  }
  const hashes = await hashArtifact(artifactPath);
  const result = analyzeIntegrity(verifyIntegrity(hashes, expectedSources));
  const riskAssessment = assessRisk({
    lifecycleFindings: [],
    javascriptFindings: [],
    obfuscationFindings: [],
    integrityFindings: result.findings,
  });

  console.log(TOOL_NAME);
  console.log(`Analysis mode: ${hashOnly ? 'Artifact Hash' : 'Package Integrity'}`);
  console.log(`Artifact: ${sanitizeTerminalText(resolve(artifactPath))}`);
  console.log(`Artifact size: ${result.verification.artifactSize} bytes`);
  console.log('Calculated digests:');
  for (const digest of result.verification.digests) {
    console.log(`  ${digest.algorithm}: ${digest.hex}`);
    console.log(`  ${digest.algorithm} Base64: ${digest.base64}`);
  }
  if (hashOnly) {
    console.log('Verification status: unverified (hash-only; no expected metadata supplied)');
  } else {
    for (const entry of result.verification.entries) {
      console.log(`Expected metadata source: ${sanitizeTerminalText(entry.identity)}`);
      console.log(`Expected integrity metadata: ${sanitizeTerminalText(expectedSources.find((source) => source.identity === entry.identity)?.metadata ?? '(missing)')}`);
      console.log(`Metadata source status: ${sanitizeTerminalText(entry.status)}`);
    }
    console.log(`Verification status: ${sanitizeTerminalText(result.verification.status)}`);
  }
  console.log(`Integrity findings: ${result.findings.length}`);
  for (const finding of result.findings) {
    console.log(`Rule ID: ${sanitizeTerminalText(finding.ruleId)}`);
    console.log(`Severity: ${sanitizeTerminalText(finding.severity.toUpperCase())}`);
    console.log(`Name: ${sanitizeTerminalText(finding.name)}`);
    console.log(`Description: ${sanitizeTerminalText(finding.description)}`);
    console.log(`Artifact identity: ${sanitizeTerminalText(finding.artifactIdentity)}`);
    console.log(`Expected metadata identity: ${sanitizeTerminalText(finding.expectedMetadataIdentity)}`);
    for (const conflict of finding.conflictEvidence ?? []) {
      console.log(`Conflict algorithm: ${sanitizeTerminalText(conflict.algorithm)}`);
      console.log(`Conflicting metadata sources: ${conflict.sourceIdentities.map(sanitizeTerminalText).join(', ')}`);
    }
  }
  printRiskAssessment(riskAssessment);
  console.log('A matching digest confirms only byte agreement with supplied metadata; it does not establish publisher authenticity or malware safety.');
  console.log('Supported SRI subset: whitespace-separated SHA-256, SHA-384, and SHA-512 tokens without SRI options; MD5 and SHA-1 are reported as weak and never used as successful verification.');
  console.log('Artifacts are read as raw bytes and are never extracted, installed, or executed.');
  console.log('Malware verdict: Unknown');
}

async function expectedIntegrityFromLockfile(lockfilePath: string, packagePath: string): Promise<ExpectedIntegrityMetadata> {
  if (packagePath.length === 0 || packagePath.length > MAX_INTEGRITY_LOCKFILE_PACKAGE_PATH_LENGTH ||
    packagePath.startsWith('/') || packagePath.includes('\\') || packagePath.split('/').some((part) => part === '' || part === '.' || part === '..')) {
    throw new Error('Selected lockfile package path is invalid.');
  }
  const identity = `lockfile:${resolve(lockfilePath)}#${packagePath}`;
  if (identity.length > MAX_INTEGRITY_IDENTITY_LENGTH) throw new Error('Selected lockfile package identity exceeds the integrity identity limit.');
  const bytes = await readBoundedDependencyFile(lockfilePath, MAX_DEPENDENCY_LOCKFILE_BYTES, 'Dependency lockfile');
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch (error) {
    throw new Error(`Dependency lockfile is not valid UTF-8: ${lockfilePath}`, { cause: error });
  }
  const lockfile = parsePackageLockText(text, lockfilePath);
  const matches = lockfile.packages.filter((record) => record.installedPath === packagePath);
  if (matches.length === 0) throw new Error(`No lockfile package record matches ${packagePath}.`);
  if (matches.length !== 1 || matches[0]?.name === undefined) throw new Error(`Lockfile package identity is missing or ambiguous: ${packagePath}.`);
  return { identity, ...(matches[0].integrity === undefined ? {} : { metadata: matches[0].integrity }) };
}

export async function runCli(args: readonly string[] = process.argv.slice(2)): Promise<void> {
  if (args[0] === '--compare') {
    if (args.length !== 3 || args[1] === undefined || args[1].length === 0 || args[1].startsWith('-') || args[2] === undefined || args[2].length === 0 || args[2].startsWith('-')) { invalidArguments(); return; }
    try {
      const baseline = parseJsonReport(await readReportFile(args[1]));
      const current = parseJsonReport(await readReportFile(args[2]));
      const comparison = compareReports(baseline, current);
      console.log(stableJson(comparison).trimEnd());
      process.exitCode = 0;
    } catch (error) {
      console.error(`${TOOL_NAME}: ${safeReportingError(error)}`);
      process.exitCode = 1;
    }
    return;
  }
  if (args[0] === '--threats') {
    const contextPath = args[1] === '--context' ? args[2] : undefined;
    const defaultMode = args.length === 3 && contextPath !== undefined && contextPath.length > 0 && !contextPath.startsWith('-');
    const reportMode = args.length === 7 && contextPath !== undefined && contextPath.length > 0 && !contextPath.startsWith('-') &&
      args[3] === '--format' && ['json','html','markdown','sarif'].includes(args[4] ?? '') && args[5] === '--output' &&
      args[6] !== undefined && args[6].length > 0 && !args[6].startsWith('-');
    if (!defaultMode && !reportMode) { invalidArguments(); return; }
    try {
      await analyzeThreatContext(contextPath!, reportMode ? { format: args[4] as 'json' | 'html' | 'markdown' | 'sarif', outputPath: args[6]! } : undefined);
      process.exitCode = 0;
    } catch (error) {
      console.error(`${TOOL_NAME}: ${safeReportingError(error)}`);
      process.exitCode = 1;
    }
    return;
  }
  if (args[0] === '--hash') {
    const artifactPath = args[1];
    if (artifactPath === undefined || artifactPath.length === 0 || artifactPath.startsWith('-') || args.length !== 2) {
      invalidArguments();
      return;
    }
    try {
      await analyzeIntegrityArtifact(artifactPath, [], true);
      process.exitCode = 0;
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      console.error(`${TOOL_NAME}: ${sanitizeTerminalText(message)}`);
      process.exitCode = 1;
    }
    return;
  }

  if (args[0] === '--integrity') {
    const artifactPath = args[1];
    const option = args[2];
    const optionValue = args[3];
    const secondOption = args[4];
    const secondValue = args[5];
    const explicitExpected = args.length === 4 && option === '--expected' && optionValue !== undefined;
    const lockExpected = args.length === 6 && option === '--lockfile' && optionValue !== undefined &&
      optionValue.length > 0 && !optionValue.startsWith('-') && secondOption === '--package-path' &&
      secondValue !== undefined && secondValue.length > 0;
    if (artifactPath === undefined || artifactPath.length === 0 || artifactPath.startsWith('-') ||
      (!explicitExpected && !lockExpected)) {
      invalidArguments();
      return;
    }
    try {
      const expectedSources = explicitExpected
        ? [{ identity: 'cli:--expected', metadata: optionValue! }]
        : [await expectedIntegrityFromLockfile(optionValue!, secondValue!)];
      await analyzeIntegrityArtifact(artifactPath, expectedSources, false);
      process.exitCode = 0;
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      console.error(`${TOOL_NAME}: ${sanitizeTerminalText(message)}`);
      process.exitCode = 1;
    }
    return;
  }

  if (args[0] === '--deps') {
    const manifestPath = args[1];
    const lockOption = args[2];
    const lockfilePath = args[3];
    if (
      manifestPath === undefined || manifestPath.length === 0 || manifestPath.startsWith('-') ||
      (args.length !== 2 && (args.length !== 4 || lockOption !== '--lockfile' ||
        lockfilePath === undefined || lockfilePath.length === 0 || lockfilePath.startsWith('-')))
    ) {
      invalidArguments();
      return;
    }
    try {
      await analyzeDependencyFiles(manifestPath, lockfilePath);
      process.exitCode = 0;
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      console.error(`${TOOL_NAME}: ${sanitizeTerminalText(message)}`);
      process.exitCode = 1;
    }
    return;
  }

  if (args[0] === '--js') {
    const filePath = args[1];
    const scriptOption = args[2];
    if (
      filePath === undefined ||
      filePath.length === 0 ||
      filePath.startsWith('-') ||
      args.length > 3 ||
      (args.length === 3 && scriptOption !== '--script')
    ) {
      invalidArguments();
      return;
    }

    const sourceType: JavaScriptSourceType = scriptOption === '--script' ? 'script' : 'module';
    try {
      await analyzeJavaScript(filePath, sourceType);
      process.exitCode = 0;
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Unknown error';
      console.error(`${TOOL_NAME}: ${sanitizeTerminalText(message)}`);
      process.exitCode = 1;
    }
    return;
  }

  const packagePath = args[0];
  if (
    packagePath === undefined ||
    packagePath.length === 0 ||
    packagePath.startsWith('-') ||
    args.length !== 1
  ) {
    invalidArguments();
    return;
  }

  try {
    await analyzePackageJson(packagePath);
    process.exitCode = 0;
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';

    console.error(`${TOOL_NAME}: ${sanitizeTerminalText(message)}`);
    process.exitCode = 1;
  }
}

const invokedPath = process.argv[1];
if (invokedPath !== undefined && import.meta.url === pathToFileURL(resolve(invokedPath)).href) {
  void runCli();
}
