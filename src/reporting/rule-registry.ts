import { DEPENDENCY_DETECTION_RULES } from '../dependencies/dependency-detection.rules.js';
import { DETECTION_RULES } from '../detection/detection.rules.js';
import { JAVASCRIPT_DETECTION_RULES } from '../detection/javascript-detection.rules.js';
import { OBFUSCATION_DETECTION_RULES } from '../detection/obfuscation-detection.rules.js';
import { INTEGRITY_RULES } from '../integrity/integrity-detection.rules.js';
import { THREAT_RULES } from '../threats/threat-detection.rules.js';

export interface ReportRuleDefinition {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly severity: string;
  readonly category: string;
  readonly kind: 'base' | 'threat';
}
const definitions: ReportRuleDefinition[] = [
  ...DETECTION_RULES.map((item) => ({ id: item.id, name: item.name, description: item.description, severity: item.severity, category: item.category, kind: 'base' as const })),
  ...JAVASCRIPT_DETECTION_RULES.map((item) => ({ id: item.id, name: item.name, description: item.description, severity: item.severity, category: item.category, kind: 'base' as const })),
  ...OBFUSCATION_DETECTION_RULES.map((item) => ({ id: item.id, name: item.name, description: item.description, severity: item.severity, category: item.category, kind: 'base' as const })),
  ...DEPENDENCY_DETECTION_RULES.map((item) => ({ id: item.id, name: item.name, description: item.description, severity: item.severity, category: 'dependency', kind: 'base' as const })),
  ...Object.values(INTEGRITY_RULES).map((item) => ({ id: item.id, name: item.name, description: item.description, severity: item.severity, category: 'integrity', kind: 'base' as const })),
  ...Object.values(THREAT_RULES).map((item) => ({ id: item.id, name: item.name, description: item.description, severity: item.severity, category: 'threat', kind: 'threat' as const })),
];
export const REPORT_RULE_REGISTRY: Readonly<Record<string, ReportRuleDefinition>> = Object.freeze(Object.fromEntries(definitions.map((item) => [item.id, Object.freeze(item)])));
export const REPORT_RULE_SET_ID = definitions.map((item) => `${item.id}:${item.severity}:${item.category}`).sort().join('|');
