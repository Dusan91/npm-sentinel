import type { Node } from 'acorn';
import { describe, expect, it } from 'vitest';
import { JAVASCRIPT_DETECTION_RULES } from '../src/detection/javascript-detection.rules.js';
import { detectJavaScriptIndicators } from '../src/detection/javascript-detection-engine.js';
import type {
  JavaScriptDetectionRule,
  JavaScriptSecurityFinding,
} from '../src/detection/javascript-detection.types.js';
import { MAX_AST_NODES } from '../src/scanners/ast-walker.js';

function makeRule(
  id: string,
  name: string,
  match: (node: Node) => boolean,
): JavaScriptDetectionRule {
  return {
    id,
    name,
    description: `Custom test rule ${id}.`,
    category: 'execution',
    severity: 'medium',
    match,
  };
}

describe('detectJavaScriptIndicators', () => {
  it('T01 — detects a direct eval call as JS-001', () => {
    const findings = detectJavaScriptIndicators('eval("x");', 'sample.js');

    expect(findings.map((finding) => finding.ruleId)).toEqual(['JS-001']);
  });

  it('T02 — detects new Function as JS-002', () => {
    const findings = detectJavaScriptIndicators('new Function("return 1");', 'sample.js');

    expect(findings.map((finding) => finding.ruleId)).toEqual(['JS-002']);
  });

  it('T03 — detects eval inside nested functions and conditional blocks', () => {
    const source = 'function outer() { if (true) { function inner() { eval("x"); } } }';
    const findings = detectJavaScriptIndicators(source, 'nested.js');

    expect(findings.map((finding) => finding.ruleId)).toEqual(['JS-001']);
    expect(findings[0]?.matchedSource).toBe('eval("x")');
  });

  it('T04 — detects both JS-001 and JS-002 in the same source', () => {
    const findings = detectJavaScriptIndicators('eval("x"); new Function("return 1");', 'both.js');

    expect(findings.map((finding) => finding.ruleId)).toEqual(['JS-001', 'JS-002']);
  });

  it('T05 — reports repeated eval calls as separate findings', () => {
    const findings = detectJavaScriptIndicators('eval("a"); eval("b");', 'repeated.js');

    expect(findings.map((finding) => finding.matchedSource)).toEqual(['eval("a")', 'eval("b")']);
  });

  it('T06 — returns no findings for ordinary JavaScript', () => {
    expect(detectJavaScriptIndicators('const value = 1 + 2;', 'ordinary.js')).toEqual([]);
  });

  it('T07 — returns no findings for empty source', () => {
    expect(detectJavaScriptIndicators('', 'empty.js')).toEqual([]);
  });

  it('T08 — ignores eval and new Function appearing only in comments', () => {
    const source = '// eval("x") and new Function("x")\n/* eval("y"); new Function("y"); */';

    expect(detectJavaScriptIndicators(source, 'comments.js')).toEqual([]);
  });

  it('T09 — ignores eval and new Function appearing only in string literals', () => {
    const source = 'const text = "eval(\\"x\\") new Function(\\"x\\")";';

    expect(detectJavaScriptIndicators(source, 'strings.js')).toEqual([]);
  });

  it('T10 — ignores similar identifiers such as evalCount and myeval', () => {
    expect(detectJavaScriptIndicators('evalCount(); myeval();', 'similar.js')).toEqual([]);
  });

  it('T11 — does not match obj.eval() as a direct identifier call', () => {
    expect(detectJavaScriptIndicators('obj.eval("x");', 'member.js')).toEqual([]);
  });

  it('T12 — does not match Function() without new', () => {
    expect(detectJavaScriptIndicators('Function("return 1");', 'function-call.js')).toEqual([]);
  });

  it('T13 — populates every property of a complete security finding', () => {
    const findings = detectJavaScriptIndicators('eval("x");', 'src/input.js');
    const finding = findings[0];

    expect(finding).toEqual({
      ruleId: 'JS-001',
      name: 'Potential dynamic code execution',
      description: 'JavaScript contains a direct identifier call to eval.',
      category: 'execution',
      severity: 'high',
      filePath: 'src/input.js',
      nodeType: 'CallExpression',
      location: { line: 1, column: 0 },
      matchedSource: 'eval("x")',
    } satisfies JavaScriptSecurityFinding);
  });

  it('T14 — reports exact one-based line and zero-based column with indentation', () => {
    const findings = detectJavaScriptIndicators('const value = 1;\n  eval("x");', 'indented.js');

    expect(findings[0]?.location).toEqual({ line: 2, column: 2 });
  });

  it('T15 — extracts the exact matched source without the statement semicolon', () => {
    const findings = detectJavaScriptIndicators('eval("exact");', 'source.js');

    expect(findings[0]?.matchedSource).toBe('eval("exact")');
  });

  it('T16 — preserves the supplied file path', () => {
    const filePath = 'packages/example/src/index.js';
    const findings = detectJavaScriptIndicators('eval("x");', filePath);

    expect(findings[0]?.filePath).toBe(filePath);
  });

  it('T17 — propagates SyntaxError for malformed JavaScript', () => {
    expect(() => detectJavaScriptIndicators('const = ;', 'malformed.js')).toThrow(SyntaxError);
  });

  it('T18 — detects indicators in explicit script mode', () => {
    const findings = detectJavaScriptIndicators('eval("x");', 'script.js', 'script');

    expect(findings.map((finding) => finding.ruleId)).toEqual(['JS-001']);
  });

  it('T19 — detects indicators in module source containing an export declaration', () => {
    const findings = detectJavaScriptIndicators('export const result = eval("x");', 'module.js', 'module');

    expect(findings.map((finding) => finding.ruleId)).toEqual(['JS-001']);
  });

  it('T20 — uses custom rules instead of extending the default registry', () => {
    const customRule = makeRule(
      'CUSTOM-001',
      'Custom call indicator',
      (node) => node.type === 'CallExpression' &&
        'callee' in node &&
        typeof node.callee === 'object' &&
        node.callee !== null &&
        'type' in node.callee &&
        node.callee.type === 'Identifier' &&
        'name' in node.callee &&
        node.callee.name === 'customTarget',
    );
    const findings = detectJavaScriptIndicators('customTarget(); eval("x");', 'custom.js', 'module', [customRule]);

    expect(findings.map((finding) => finding.ruleId)).toEqual(['CUSTOM-001']);
    expect(findings[0]?.matchedSource).toBe('customTarget()');
  });

  it('T21 — returns no findings when the custom rule array is empty', () => {
    expect(detectJavaScriptIndicators('eval("x");', 'empty-rules.js', 'module', [])).toEqual([]);
  });

  it('T22 — emits multiple custom findings for one node in rule order', () => {
    const firstRule = makeRule('CUSTOM-001', 'First custom rule', (node) => node.type === 'CallExpression');
    const secondRule = makeRule('CUSTOM-002', 'Second custom rule', (node) => node.type === 'CallExpression');
    const findings = detectJavaScriptIndicators('target();', 'ordered.js', 'module', [firstRule, secondRule]);

    expect(findings.map((finding) => finding.ruleId)).toEqual(['CUSTOM-001', 'CUSTOM-002']);
  });

  it('T23 — propagates a custom rule exception with its original identity', () => {
    const originalError = new Error('custom matcher failed');
    const throwingRule = makeRule('CUSTOM-THROW', 'Throwing rule', () => {
      throw originalError;
    });
    let caughtError: unknown;

    try {
      detectJavaScriptIndicators('const value = 1;', 'throwing-rule.js', 'module', [throwingRule]);
    } catch (error: unknown) {
      caughtError = error;
    }

    expect(caughtError).toBe(originalError);
  });

  it('T24 — propagates a later matcher exception after an earlier match without returning partial findings', () => {
    const originalError = new Error('later node failed');
    const rule = makeRule('CUSTOM-SEQUENCE', 'Sequential rule', (node) => {
      if (node.type === 'CallExpression') {
        return true;
      }
      if (node.type === 'Identifier') {
        throw originalError;
      }
      return false;
    });
    let findings: JavaScriptSecurityFinding[] | undefined;
    let caughtError: unknown;

    try {
      findings = detectJavaScriptIndicators('target();', 'partial.js', 'module', [rule]);
    } catch (error: unknown) {
      caughtError = error;
    }

    expect(caughtError).toBe(originalError);
    expect(findings).toBeUndefined();
  });

  it('T25 — throws the missing source location error when a matching rule nulls node.loc', () => {
    const mutatingRule = makeRule('CUSTOM-NO-LOCATION', 'Missing location rule', (node) => {
      if (node.type !== 'CallExpression') {
        return false;
      }
      node.loc = null;
      return true;
    });

    expect(() => detectJavaScriptIndicators('eval("x");', 'no-location.js', 'module', [mutatingRule]))
      .toThrow('Cannot create finding for CUSTOM-NO-LOCATION: AST node has no source location.');
  });

  it('T26 — produces structurally identical findings for repeated analysis', () => {
    const source = 'eval("x"); new Function("return 1");';
    const firstFindings = detectJavaScriptIndicators(source, 'repeat.js');
    const secondFindings = detectJavaScriptIndicators(source, 'repeat.js');

    expect(secondFindings).toEqual(firstFindings);
  });

  it('T27 — does not mutate the default detection rule registry', () => {
    const before = JAVASCRIPT_DETECTION_RULES.map((rule) => ({
      id: rule.id,
      name: rule.name,
      description: rule.description,
      category: rule.category,
      severity: rule.severity,
      match: rule.match,
    }));

    detectJavaScriptIndicators('eval("x"); new Function("return 1");', 'registry.js');

    const after = JAVASCRIPT_DETECTION_RULES.map((rule) => ({
      id: rule.id,
      name: rule.name,
      description: rule.description,
      category: rule.category,
      severity: rule.severity,
      match: rule.match,
    }));
    expect(after).toEqual(before);
    expect(after.map((rule) => rule.match)).toEqual(before.map((rule) => rule.match));
  });

  it('T28 — propagates the AST node limit error through the complete detection engine', () => {
    const source = ';'.repeat(MAX_AST_NODES);

    expect(() => detectJavaScriptIndicators(source, 'node-limit.js')).toThrow(/AST node limit exceeded/);
  });
});
