#!/usr/bin/env node
import { isAbsolute, relative, resolve } from 'node:path';
import { createHash } from 'node:crypto';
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
import { buildModeCanonicalReport, type ModeFindingInput } from './reporting/mode-report-builder.js';
import type { ReportFormat } from './reporting/report.types.js';
import { redactText } from './reporting/redaction.js';
import { MAX_REDACTION_WORK, MAX_SERIALIZED_REPORT_BYTES } from './reporting/report-limits.js';
import { format as formatTerminal } from 'node:util';
import { TOOL_VERSION } from './reporting/report.types.js';

const TOOL_NAME = `NPM SENTINEL v${TOOL_VERSION}`;
const PACKAGE_VERSION = TOOL_VERSION;
type ReportOptions = { readonly format: ReportFormat; readonly outputPath: string };
const NOT_APPLICABLE = 'not-applicable' as const;
const NOT_ANALYZED = 'not-analyzed' as const;
function reportSuffix(args: readonly string[]): { readonly baseArgs: readonly string[]; readonly options?: ReportOptions; readonly invalid: boolean } {
  const formatCount = args.filter((item) => item === '--format').length;
  const outputCount = args.filter((item) => item === '--output').length;
  if (formatCount === 0 && outputCount === 0) return { baseArgs: args, invalid: false };
  if (formatCount !== 1 || outputCount !== 1 || args.length < 5 || args[args.length - 4] !== '--format' || args[args.length - 2] !== '--output') return { baseArgs: args, invalid: true };
  const format = args[args.length - 3]; const outputPath = args[args.length - 1];
  if (!['json','html','markdown','sarif'].includes(format ?? '') || outputPath === undefined || outputPath.length === 0 || outputPath.startsWith('-')) return { baseArgs: args, invalid: true };
  return { baseArgs: args.slice(0, -4), options: { format: format as ReportFormat, outputPath }, invalid: false };
}
function reportIdentity(parts: readonly unknown[]): string { return createHash('sha256').update(JSON.stringify(parts), 'utf8').digest('hex').slice(0, 24); }
function safeReportingError(error: unknown): string {
  const raw = error instanceof Error ? error.message : 'Unknown reporting error';
  const hadTerminalControl = /[\u0000-\u001f\u007f-\u009f]/.test(raw);
  return hadTerminalControl ? 'Reporting operation failed. �' : 'Reporting operation failed (input, validation, resource, or output error).';
}
function cliErrorText(error: unknown, reporting: boolean): string {
  if (reporting) return safeReportingError(error);
  const message = error instanceof Error ? error.message : 'Unknown error';
  return sanitizeTerminalText(message);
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
  '  npm-sentinel <path-to-package.json> --format <json|html|markdown|sarif> --output <report-path>',
  '  npm-sentinel --js <file> [--script] --format <json|html|markdown|sarif> --output <report-path>',
  '  npm-sentinel --deps <manifest> [--lockfile <lockfile>] --format <json|html|markdown|sarif> --output <report-path>',
  '  npm-sentinel --hash <artifact> --format <json|html|markdown|sarif> --output <report-path>',
  '  npm-sentinel --integrity <artifact> (--expected <SRI>|--lockfile <lock> --package-path <path>) --format <json|html|markdown|sarif> --output <report-path>',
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

function portableReportPath(filePath: string): string {
  const absolute = resolve(filePath);
  const rel = relative(process.cwd(), absolute);
  if (rel !== '' && rel !== '..' && !rel.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) && !isAbsolute(rel)) return rel;
  return `external-input:${reportIdentity([absolute])}`;
}
function lifecycleReportFindings(findings: readonly import('./detection/detection.types.js').SecurityFinding[], filePath: string): ModeFindingInput[] {
  return findings.map((item) => ({ ruleId: item.ruleId, identity: `lifecycle:${reportIdentity([item.ruleId, portableReportPath(filePath), item.lifecycleScript])}`,
    evidenceCategory: 'lifecycle', evidenceKind: 'base-finding', provenance: 'inspected-package-json', description: redactText(item.description),
    evidence: redactText(item.matchedText), sourceIdentity: portableReportPath(filePath), lifecycleScript: item.lifecycleScript }));
}
async function analyzeJavaScript(filePath: string, sourceType: JavaScriptSourceType, reportOptions?: ReportOptions): Promise<void> {
  const displayPath = sanitizeTerminalText(resolve(filePath));
  const source = await readJavaScriptFile(filePath);
  const javascriptFindings = detectJavaScriptIndicators(source, filePath, sourceType);
  const obfuscationFindings = detectObfuscationIndicators(source, filePath, sourceType);
  const riskAssessment = assessRisk({
    lifecycleFindings: [],
    javascriptFindings,
    obfuscationFindings,
  });

  if (reportOptions !== undefined) {
    const sourceIdentity = portableReportPath(filePath);
    const findings: ModeFindingInput[] = [
      ...javascriptFindings.map((item) => ({ ruleId: item.ruleId, identity: `javascript:${reportIdentity([item.ruleId, sourceIdentity, item.location.line, item.location.column])}`,
        evidenceCategory: 'javascript' as const, evidenceKind: 'base-finding' as const, provenance: 'inspected-javascript' as const,
        description: redactText(item.description), evidence: redactText(item.matchedSource), sourceIdentity, sourceType,
        location: item.location })),
      ...obfuscationFindings.map((item) => ({ ruleId: item.ruleId, identity: `obfuscation:${reportIdentity([item.ruleId, sourceIdentity, item.location.line, item.location.column])}`,
        evidenceCategory: 'obfuscation' as const, evidenceKind: 'base-finding' as const, provenance: 'inspected-javascript' as const,
        description: redactText(item.description), evidence: redactText(item.matchedSource), sourceIdentity, sourceType, location: item.location })),
    ];
    const report = buildModeCanonicalReport({ analysisMode: 'javascript', analyzedInputs: [sourceIdentity], findings, riskAssessment,
      availability: { lifecycle: NOT_APPLICABLE, javascript: 'analyzed', obfuscation: 'analyzed', dependencies: NOT_APPLICABLE,
        dependencyReachability: NOT_APPLICABLE, integrity: NOT_APPLICABLE, threatCorrelation: NOT_ANALYZED },
      javascriptSources: [{ sourceIdentity, sourceType }], limitations: ['JavaScript static indicators do not establish runtime execution.'] });
    await writeReportFile(reportOptions.outputPath, report, reportOptions.format, [filePath]);
    return;
  }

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

async function analyzePackageJson(packagePath: string, reportOptions?: ReportOptions): Promise<void> {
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

  if (reportOptions !== undefined) {
    const manifest = packageJson as Record<string, unknown>;
    const name = typeof manifest.name === 'string' ? redactText(manifest.name) : undefined;
    const version = typeof manifest.version === 'string' ? redactText(manifest.version) : undefined;
    const observed = name === undefined ? undefined : `${name}${version === undefined ? '' : `@${version}`}`;
    const inputIdentity = portableReportPath(packagePath);
    const report = buildModeCanonicalReport({ analysisMode: 'package', analyzedInputs: [inputIdentity],
      findings: lifecycleReportFindings(findings, inputIdentity), riskAssessment,
      ...(observed === undefined ? {} : { observedPackageIdentity: observed }),
      availability: { lifecycle: 'analyzed', javascript: NOT_APPLICABLE, obfuscation: NOT_APPLICABLE, dependencies: NOT_APPLICABLE,
        dependencyReachability: NOT_APPLICABLE, integrity: NOT_APPLICABLE, threatCorrelation: NOT_ANALYZED },
      lifecycleScripts: lifecycleScripts.map((item) => ({ name: item.name, commandPresent: item.command.length > 0 })),
      limitations: ['Lifecycle command text was inspected as data and was not executed.'] });
    await writeReportFile(reportOptions.outputPath, report, reportOptions.format, [packagePath]);
    return;
  }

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

async function analyzeDependencyFiles(manifestPath: string, lockfilePath?: string, reportOptions?: ReportOptions): Promise<void> {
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

  if (reportOptions !== undefined) {
    const manifestIdentity = result.manifest.name === undefined ? undefined : `${redactText(result.manifest.name)}${result.manifest.version === undefined ? '' : `@${redactText(result.manifest.version)}`}`;
    const findings: ModeFindingInput[] = result.findings.map((item) => ({
      ruleId: item.ruleId,
      identity: `dependency:${reportIdentity([item.ruleId, item.dependencyName, item.dependencyType, item.scope, item.installedPath ?? '', portableReportPath(item.sourceIdentity)])}`,
      evidenceCategory: 'dependency', evidenceKind: 'base-finding',
      provenance: item.scope === 'manifest' ? 'dependency-manifest' : item.scope === 'reachable-lockfile' ? 'reachable-lockfile' : 'unreachable-lockfile',
      description: redactText(item.description), evidence: redactText(`${item.specifier}${item.resolved === undefined ? '' : `; observed source ${item.resolved}`}`),
      sourceIdentity: portableReportPath(item.sourceIdentity), dependencyScope: item.scope, dependencyName: redactText(item.dependencyName),
      dependencySpecifier: redactText(item.specifier), dependencyType: item.dependencyType,
      ...(item.installedPath === undefined ? {} : { installedPath: redactText(item.installedPath) }),
    }));
    const graph = result.graph;
    const report = buildModeCanonicalReport({ analysisMode: 'dependencies', analyzedInputs: [portableReportPath(manifestPath), ...(lockfilePath === undefined ? [] : [portableReportPath(lockfilePath)])],
      findings, riskAssessment, ...(manifestIdentity === undefined ? {} : { observedPackageIdentity: manifestIdentity }),
      completeness: result.analysisCompleteness, limitations: result.analysisCompleteness === 'partial' ? ['Some dependency graph relationships were unresolved or unsupported.'] : [],
      availability: { lifecycle: NOT_APPLICABLE, javascript: NOT_APPLICABLE, obfuscation: NOT_APPLICABLE, dependencies: 'analyzed',
        dependencyReachability: graph === undefined ? 'unavailable' : 'analyzed', integrity: NOT_APPLICABLE, threatCorrelation: NOT_ANALYZED },
      dependencyDeclarations: { status: 'analyzed', items: result.manifest.declarations.map((item) => ({ name: redactText(item.name), specifier: redactText(item.specifier), type: item.type, sourceKind: item.classification.kind })) },
      dependencyGraph: { status: graph === undefined ? 'unavailable' : 'analyzed', nodeCount: graph?.nodes.length ?? null, edgeCount: graph?.edges.length ?? null,
        unresolvedCount: graph?.unresolvedCount ?? null, reachableCount: graph?.reachableInstalledPaths.size ?? null,
        unreachableCount: result.lockfile === undefined ? null : result.lockfile.packages.length - (graph?.reachableInstalledPaths.size ?? 0),
        records: (graph?.nodes ?? []).map((node) => ({ identity: redactText(node.identity), packageName: redactText(node.name), version: node.version === undefined ? null : redactText(node.version),
          installedPath: node.installedPath === undefined ? null : redactText(node.installedPath), sourceIdentity: portableReportPath(node.sourceIdentity),
          reachable: node.isRoot || (node.installedPath !== undefined && graph?.reachableInstalledPaths.has(node.installedPath) === true), link: node.link })),
        edges: (graph?.edges ?? []).map((edge) => ({ fromIdentity: redactText(edge.from), toIdentity: edge.to === null ? null : redactText(edge.to), dependencyName: redactText(edge.dependencyName),
          sourceCompatibility: edge.sourceCompatibility, versionCompatibility: edge.versionCompatibility, unresolved: edge.unresolved, ...(edge.reason === undefined ? {} : { reason: edge.reason }) })) },
      dependencyReachability: { available: graph !== undefined, sourceObservations: [], ...(graph === undefined ? { unavailableReason: 'No lockfile was supplied.' } : {}) } });
    await writeReportFile(reportOptions.outputPath, report, reportOptions.format, [manifestPath, ...(lockfilePath === undefined ? [] : [lockfilePath])]);
    return;
  }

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
  reportOptions?: ReportOptions,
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
  const verification = verifyIntegrity(hashes, expectedSources);
  const result = hashOnly ? { verification, findings: [] } : analyzeIntegrity(verification);
  const riskAssessment = assessRisk({
    lifecycleFindings: [],
    javascriptFindings: [],
    obfuscationFindings: [],
    integrityFindings: result.findings,
  });

  if (reportOptions !== undefined) {
    const artifactIdentity = portableReportPath(artifactPath);
    const findings: ModeFindingInput[] = result.findings.map((item) => ({ ruleId: item.ruleId,
      identity: `integrity:${reportIdentity([item.ruleId, artifactIdentity, item.expectedMetadataIdentity])}`,
      evidenceCategory: 'integrity', evidenceKind: 'base-finding', provenance: 'integrity-verification', description: redactText(item.description),
      evidence: redactText(`${item.verificationStatus}${item.algorithm === undefined ? '' : ` ${item.algorithm}`}`), sourceIdentity: artifactIdentity,
      integrityStatus: item.verificationStatus }));
    const report = buildModeCanonicalReport({ analysisMode: hashOnly ? 'hash' : 'integrity', analyzedInputs: [artifactIdentity], findings, riskAssessment,
      availability: { lifecycle: NOT_APPLICABLE, javascript: NOT_APPLICABLE, obfuscation: NOT_APPLICABLE, dependencies: NOT_APPLICABLE,
        dependencyReachability: NOT_APPLICABLE, integrity: hashOnly ? 'unverified' : 'analyzed', threatCorrelation: NOT_ANALYZED },
      integrity: { status: hashOnly ? 'unverified' : 'analyzed', findingCount: findings.length,
        results: verification.entries.map((entry) => ({ identity: redactText(entry.identity), verificationStatus: entry.status,
          ...(entry.selectedAlgorithm === undefined ? {} : { selectedAlgorithm: entry.selectedAlgorithm }),
          ...(result.findings.find((finding) => finding.expectedMetadataIdentity === entry.identity) === undefined ? {} : { ruleId: result.findings.find((finding) => finding.expectedMetadataIdentity === entry.identity)!.ruleId }) })).sort((a,b) => a.identity.localeCompare(b.identity)),
        artifactSize: verification.artifactSize, digests: verification.digests,
        limitation: hashOnly ? 'Hash-only mode computes bytes and does not verify against expected metadata.' : 'Digest agreement does not establish publisher authenticity or malware safety.' } });
    await writeReportFile(reportOptions.outputPath, report, reportOptions.format, [artifactPath]);
    return;
  }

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

async function runCliInternal(args: readonly string[]): Promise<void> {
  if (args.length === 1 && (args[0] === '--help' || args[0] === '-h')) {
    console.log(USAGE);
    process.exitCode = 0;
    return;
  }
  if (args.length === 1 && (args[0] === '--version' || args[0] === '-v')) {
    console.log(`npm-sentinel v${PACKAGE_VERSION}`);
    process.exitCode = 0;
    return;
  }
  const suffix = reportSuffix(args);
  if (suffix.invalid) { invalidArguments(); return; }
  args = suffix.baseArgs;
  const reportOptions = suffix.options;
  if (args[0] === '--compare') {
    if (reportOptions !== undefined || args.length !== 3 || args[1] === undefined || args[1].length === 0 || args[1].startsWith('-') || args[2] === undefined || args[2].length === 0 || args[2].startsWith('-')) { invalidArguments(); return; }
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
    if (args.length !== 3 || contextPath === undefined || contextPath.length === 0 || contextPath.startsWith('-')) { invalidArguments(); return; }
    try {
      await analyzeThreatContext(contextPath, reportOptions);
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
      await analyzeIntegrityArtifact(artifactPath, [], true, reportOptions);
      process.exitCode = 0;
    } catch (error) {
      console.error(`${TOOL_NAME}: ${cliErrorText(error, reportOptions !== undefined)}`);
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
      await analyzeIntegrityArtifact(artifactPath, expectedSources, false, reportOptions);
      process.exitCode = 0;
    } catch (error) {
      console.error(`${TOOL_NAME}: ${cliErrorText(error, reportOptions !== undefined)}`);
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
      await analyzeDependencyFiles(manifestPath, lockfilePath, reportOptions);
      process.exitCode = 0;
    } catch (error) {
      console.error(`${TOOL_NAME}: ${cliErrorText(error, reportOptions !== undefined)}`);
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
      await analyzeJavaScript(filePath, sourceType, reportOptions);
      process.exitCode = 0;
    } catch (error) {
      console.error(`${TOOL_NAME}: ${cliErrorText(error, reportOptions !== undefined)}`);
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
    await analyzePackageJson(packagePath, reportOptions);
    process.exitCode = 0;
  } catch (error) {
    console.error(`${TOOL_NAME}: ${cliErrorText(error, reportOptions !== undefined)}`);
    process.exitCode = 1;
  }
}

/** Capture, redact, and bound terminal output before emitting any result. */
export async function runCli(args: readonly string[] = process.argv.slice(2)): Promise<void> {
  const originalLog = console.log;
  const originalError = console.error;
  const pending: Array<{ readonly stream: 'stdout' | 'stderr'; readonly text: string }> = [];
  let redactionWork = 0;
  let outputBytes = 0;
  let failedClosed = false;
  const capture = (stream: 'stdout' | 'stderr') => (...values: unknown[]): void => {
    if (failedClosed) return;
    try {
      // Current CLI call sites pass primitives. Reject objects rather than
      // invoking caller-defined coercion or inspection behavior.
      if (values.some((value) => typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean')) {
        throw new Error('Unsupported terminal output value.');
      }
      const raw = formatTerminal(...values);
      redactionWork += raw.length;
      if (redactionWork > MAX_REDACTION_WORK) throw new Error('Terminal redaction work limit exceeded.');
      const text = sanitizeTerminalText(redactText(raw));
      outputBytes += Buffer.byteLength(text, 'utf8') + 1;
      if (outputBytes > MAX_SERIALIZED_REPORT_BYTES) throw new Error('Terminal output limit exceeded.');
      pending.push({ stream, text });
    } catch {
      failedClosed = true;
      pending.length = 0;
      process.exitCode = 1;
    }
  };

  console.log = capture('stdout');
  console.error = capture('stderr');
  try {
    await runCliInternal(args);
  } catch {
    // Never fall back to formatting an unexpected error into raw output.
    failedClosed = true;
    pending.length = 0;
    process.exitCode = 1;
  } finally {
    console.log = originalLog;
    console.error = originalError;
  }

  if (failedClosed) {
    process.exitCode = 1;
    return;
  }
  for (const item of pending) {
    if (item.stream === 'stdout') originalLog(item.text);
    else originalError(item.text);
  }
}

const invokedPath = process.argv[1];
if (invokedPath !== undefined && import.meta.url === pathToFileURL(resolve(invokedPath)).href) {
  void runCli();
}
