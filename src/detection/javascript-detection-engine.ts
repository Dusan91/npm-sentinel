import type { Node } from 'acorn';
import { JAVASCRIPT_DETECTION_RULES } from './javascript-detection.rules.js';
import type { JavaScriptDetectionRule, JavaScriptSecurityFinding } from './javascript-detection.types.js';
import { walkAST } from '../scanners/ast-walker.js';
import { parseJavaScript } from '../scanners/javascript-parser.js';
import type { JavaScriptSourceType } from '../scanners/javascript-parser.js';

/**
 * Finds syntactic indicators in JavaScript source. Findings are syntactic
 * indicators and do not prove malicious behavior.
 */
export function detectJavaScriptIndicators(
  source: string,
  filePath: string,
  sourceType: JavaScriptSourceType = 'module',
  rules: readonly JavaScriptDetectionRule[] = JAVASCRIPT_DETECTION_RULES,
): JavaScriptSecurityFinding[] {
  const ast = parseJavaScript(source, sourceType);
  const findings: JavaScriptSecurityFinding[] = [];

  walkAST(ast, (node: Node): void => {
    for (const rule of rules) {
      if (!rule.match(node)) {
        continue;
      }

      const location = node.loc?.start;
      if (location === undefined || location === null) {
        throw new Error(`Cannot create finding for ${rule.id}: AST node has no source location.`);
      }

      findings.push({
        ruleId: rule.id,
        name: rule.name,
        description: rule.description,
        category: rule.category,
        severity: rule.severity,
        filePath,
        nodeType: node.type,
        location: {
          line: location.line,
          column: location.column,
        },
        matchedSource: source.slice(node.start, node.end),
      });
    }
  });

  return findings;
}
