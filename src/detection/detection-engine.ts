import type { LifecycleScript } from '../scanners/lifecycle-scanner.js';
import { DETECTION_RULES } from './detection.rules.js';
import type { DetectionRule, SecurityFinding } from './detection.types.js';

export function detectSuspiciousCommands(
  scripts: readonly LifecycleScript[],
  rules: readonly DetectionRule[] = DETECTION_RULES,
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];

  for (const script of scripts) {
    for (const rule of rules) {
      const pattern = new RegExp(rule.pattern.source, rule.pattern.flags);
      const match = pattern.exec(script.command);

      if (match !== null) {
        findings.push({
          ruleId: rule.id,
          name: rule.name,
          description: rule.description,
          category: rule.category,
          severity: rule.severity,
          lifecycleScript: script.name,
          command: script.command,
          matchedText: match[0],
        });
      }
    }
  }

  return findings;
}
