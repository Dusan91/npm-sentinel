import type { LifecycleScriptName } from '../scanners/lifecycle-scanner.js';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type DetectionCategory =
  | 'network'
  | 'execution'
  | 'encoding'
  | 'permissions'
  | 'environment'
  | 'sensitive-files';

export interface DetectionRule {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly category: DetectionCategory;
  readonly severity: Severity;
  readonly pattern: RegExp;
}

export interface SecurityFinding {
  readonly ruleId: string;
  readonly name: string;
  readonly description: string;
  readonly category: DetectionCategory;
  readonly severity: Severity;
  readonly lifecycleScript: LifecycleScriptName;
  readonly command: string;
  readonly matchedText: string;
}
