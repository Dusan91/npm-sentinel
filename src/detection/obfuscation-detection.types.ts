import type { Node } from 'acorn';
import type { Severity } from './detection.types.js';
import type { JavaScriptSecurityFinding } from './javascript-detection.types.js';

export interface ObfuscationDetectionContext {
  /** AST node being considered by a detection rule. */
  readonly node: Node;
  /** Untrusted source text; consumers must not execute or interpret it as code. */
  readonly source: string;
}

export interface ObfuscationRuleMatch {
  /** Untrusted source text matched by a rule. */
  readonly matchedSource: string;
  /** Descriptive information about the match, not a malware verdict. */
  readonly evidence: string;
}

export interface ObfuscationDetectionRule {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly category: 'obfuscation';
  readonly severity: Severity;
  /** A null result means that this rule found no matching indicator. */
  readonly match: (
    context: ObfuscationDetectionContext
  ) => ObfuscationRuleMatch | null;
}

export interface ObfuscationSecurityFinding
  extends JavaScriptSecurityFinding {
  readonly category: 'obfuscation';
  /** Descriptive evidence, not a malware verdict. */
  readonly evidence: string;
}
