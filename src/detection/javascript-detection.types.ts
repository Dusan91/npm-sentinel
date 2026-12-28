import type { Node } from 'acorn';
import type { Severity } from './detection.types.js';

export type JavaScriptDetectionCategory =
  | 'execution'
  | 'network'
  | 'filesystem'
  | 'environment'
  | 'encoding'
  | 'obfuscation'
  | 'sensitive-files';

export interface JavaScriptDetectionRule {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly category: JavaScriptDetectionCategory;
  readonly severity: Severity;
  readonly match: (node: Node) => boolean;
}

export interface JavaScriptSourceLocation {
  /** The source line number, starting at one. */
  readonly line: number;
  /** The source column number, starting at zero. */
  readonly column: number;
}

export interface JavaScriptSecurityFinding {
  readonly ruleId: string;
  readonly name: string;
  readonly description: string;
  readonly category: JavaScriptDetectionCategory;
  readonly severity: Severity;
  readonly filePath: string;
  readonly nodeType: string;
  readonly location: JavaScriptSourceLocation;
  readonly matchedSource: string;
}
