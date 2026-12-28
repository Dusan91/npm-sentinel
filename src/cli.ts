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

const TOOL_NAME = 'NPM SENTINEL v0.5.0';
const LIFECYCLE_NAMES = ['preinstall', 'install', 'postinstall'] as const;
const USAGE = [
  'Usage:',
  '  npm-sentinel <path-to-package.json>',
  '  npm-sentinel --js <path-to-javascript-file>',
  '  npm-sentinel --js <path-to-javascript-file> --script',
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

export async function runCli(args: readonly string[] = process.argv.slice(2)): Promise<void> {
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
