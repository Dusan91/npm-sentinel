import { resolve } from 'node:path';
import { readPackageJson } from './scanners/package-json-reader.js';
import { scanLifecycleScripts } from './scanners/lifecycle-scanner.js';
import { detectSuspiciousCommands } from './detection/detection-engine.js';

const TOOL_NAME = 'NPM SENTINEL v0.2.0';
const LIFECYCLE_NAMES = ['preinstall', 'install', 'postinstall'] as const;

function sanitizeTerminalText(value: string): string {
  // Replace C0/C1 control characters, including ESC and line breaks.
  return value.replace(/[\u0000-\u001f\u007f-\u009f]/g, '\uFFFD');
}

async function main(): Promise<void> {
  const packagePath = process.argv[2];

  if (!packagePath || process.argv.length !== 3) {
    console.error('Usage: npm-sentinel <path-to-package.json>');
    process.exitCode = 2;
    return;
  }

  const displayPath = sanitizeTerminalText(resolve(packagePath));

  try {
    const packageJson = await readPackageJson(packagePath);
    const lifecycleScripts = scanLifecycleScripts(packageJson);
    const findings = detectSuspiciousCommands(lifecycleScripts);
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

    console.log('Malware verdict: Unknown');

    process.exitCode = 0;
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';

    console.error(`${TOOL_NAME}: ${sanitizeTerminalText(message)}`);
    process.exitCode = 1;
  }
}

void main();
