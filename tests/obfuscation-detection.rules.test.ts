import { describe, expect, it } from 'vitest';
import type { Node } from 'acorn';
import {
  MAX_CONCATENATION_NODES,
  MIN_STRING_CONCATENATION_FRAGMENTS,
  OBFUSCATION_DETECTION_RULES,
} from '../src/detection/obfuscation-detection.rules.js';
import type {
  ObfuscationDetectionRule,
  ObfuscationRuleMatch,
} from '../src/detection/obfuscation-detection.types.js';
import { createConcatenationAnalyzer } from '../src/detection/concatenation-analyzer.js';
import { createObfuscationWorkBudget } from '../src/detection/obfuscation-work-budget.js';
import { walkAST } from '../src/scanners/ast-walker.js';
import { parseJavaScript } from '../src/scanners/javascript-parser.js';

function getRule(id: string): ObfuscationDetectionRule {
  const rule = OBFUSCATION_DETECTION_RULES.find((candidate) => candidate.id === id);
  if (rule === undefined) {
    throw new Error(`Test rule ${id} is not registered.`);
  }
  return rule;
}

function findNode(source: string, predicate: (node: Node) => boolean): Node {
  let result: Node | undefined;
  walkAST(parseJavaScript(source), (node) => {
    if (result === undefined && predicate(node)) {
      result = node;
    }
  });

  if (result === undefined) {
    throw new Error('The requested AST fixture node was not found.');
  }
  return result;
}

function matchNode(
  ruleId: string,
  source: string,
  predicate: (node: Node) => boolean,
): ObfuscationRuleMatch | null {
  return getRule(ruleId).match({ node: findNode(source, predicate), source });
}

function matchFirstCall(ruleId: string, source: string): ObfuscationRuleMatch | null {
  return matchNode(ruleId, source, (node) => node.type === 'CallExpression');
}

function matchRootExpression(ruleId: string, source: string): ObfuscationRuleMatch | null {
  const root = findNode(source, (node) =>
    node.type === 'BinaryExpression' || node.type === 'CallExpression' || node.type === 'NewExpression');
  return getRule(ruleId).match({ node: root, source });
}

function matchAllNodes(ruleId: string, source: string): ObfuscationRuleMatch[] {
  const rule = getRule(ruleId);
  const matches: ObfuscationRuleMatch[] = [];
  walkAST(parseJavaScript(source), (node) => {
    const match = rule.match({ node, source });
    if (match !== null) {
      matches.push(match);
    }
  });
  return matches;
}

function balancedConcatenationSource(fragmentCount: number): string {
  let level = Array.from({ length: fragmentCount }, () => "'x'");
  while (level.length > 1) {
    const next: string[] = [];
    for (let index = 0; index < level.length; index += 2) {
      const left = level[index];
      const right = level[index + 1];
      if (left === undefined) {
        continue;
      }
      next.push(right === undefined ? left : `(${left} + ${right})`);
    }
    level = next;
  }

  const expression = level[0];
  if (expression === undefined) {
    throw new Error('Balanced concatenation fixture requires at least one fragment.');
  }
  return `const value = ${expression};`;
}

describe('obfuscation rule registry integrity', () => {
  it('contains exactly eight rules', () => {
    expect(OBFUSCATION_DETECTION_RULES).toHaveLength(8);
  });

  it('contains the expected IDs in order', () => {
    expect(OBFUSCATION_DETECTION_RULES.map((rule) => rule.id)).toEqual([
      'OBF-001', 'OBF-002', 'OBF-003', 'OBF-004',
      'OBF-005', 'OBF-006', 'OBF-007', 'OBF-008',
    ]);
  });

  it('has unique rule IDs', () => {
    const ids = OBFUSCATION_DETECTION_RULES.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('uses the expected severity for every rule', () => {
    expect(OBFUSCATION_DETECTION_RULES.map((rule) => [rule.id, rule.severity])).toEqual([
      ['OBF-001', 'low'],
      ['OBF-002', 'low'],
      ['OBF-003', 'low'],
      ['OBF-004', 'medium'],
      ['OBF-005', 'low'],
      ['OBF-006', 'low'],
      ['OBF-007', 'medium'],
      ['OBF-008', 'high'],
    ]);
  });

  it('assigns the obfuscation category to every rule', () => {
    expect(OBFUSCATION_DETECTION_RULES.every((rule) => rule.category === 'obfuscation')).toBe(true);
  });

  it('has nonempty metadata and callable match functions', () => {
    for (const rule of OBFUSCATION_DETECTION_RULES) {
      expect(rule.name.trim().length).toBeGreaterThan(0);
      expect(rule.description.trim().length).toBeGreaterThan(0);
      expect(typeof rule.match).toBe('function');
    }
  });
});

describe('OBF-001 potential Base64 string', () => {
  it('matches a canonical string at the minimum length with exact evidence', () => {
    const source = "'YWJjZGVmZ2hpamts';";
    const match = matchNode('OBF-001', source, (node) => node.type === 'Literal');
    expect(match).toEqual({
      matchedSource: "'YWJjZGVmZ2hpamts'",
      evidence: 'Canonical Base64 candidate: 16 encoded characters, 12 decoded bytes.',
    });
  });

  it('matches the minimum canonical Base64 length', () => {
    const source = `'${'A'.repeat(16)}';`;
    expect(matchNode('OBF-001', source, (node) => node.type === 'Literal')).not.toBeNull();
  });

  it('matches a canonical value with one padding character', () => {
    const source = "'YWJjZGVmZ2hpamk=';";
    expect(matchNode('OBF-001', source, (node) => node.type === 'Literal')?.matchedSource)
      .toBe("'YWJjZGVmZ2hpamk='");
  });

  it('matches a canonical value with two padding characters', () => {
    const source = "'YWJjZGVmZ2hpag==';";
    expect(matchNode('OBF-001', source, (node) => node.type === 'Literal')).not.toBeNull();
  });

  it('rejects an invalid alphabet character', () => {
    const source = "'YWJjZGVmZ2hpam!s';";
    expect(matchNode('OBF-001', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects invalid padding', () => {
    const source = `'${'A'.repeat(13)}===';`;
    expect(matchNode('OBF-001', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects noncanonical unused padding bits', () => {
    const source = `'${'A'.repeat(12)}AB==';`;
    expect(matchNode('OBF-001', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects a valid but short Base64 string', () => {
    const source = "'YWJj';";
    expect(matchNode('OBF-001', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects a non-string literal', () => {
    const source = 'const value = 123;';
    expect(matchNode('OBF-001', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects an unrelated AST node', () => {
    const source = "'YWJjZGVmZ2hpamts';";
    expect(matchNode('OBF-001', source, (node) => node.type === 'Program')).toBeNull();
  });
});

describe('OBF-002 potential hexadecimal escape obfuscation', () => {
  it('rejects zero hexadecimal escapes', () => {
    const source = String.raw`'ordinary text';`;
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects one hexadecimal escape', () => {
    const source = String.raw`"\x41";`;
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects two hexadecimal escapes', () => {
    const source = String.raw`"\x41\x42";`;
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('matches exactly three hexadecimal escapes', () => {
    const source = String.raw`"\x41\x42\x43";`;
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Hexadecimal escape sequences detected: 3.');
  });

  it('reports multiple hexadecimal escapes', () => {
    const source = String.raw`"\x41\x42\x43\x44\x45";`;
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Hexadecimal escape sequences detected: 5.');
  });

  it('accepts uppercase hexadecimal digits', () => {
    const source = String.raw`"\xAF\xBC\xDE";`;
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')).not.toBeNull();
  });

  it('does not count hexadecimal-looking text after escaped backslashes', () => {
    const source = String.raw`"\\x41\\x42\\x43";`;
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('counts hexadecimal escapes mixed with ordinary characters', () => {
    const source = String.raw`"\x41-middle-\x42-end-\x43";`;
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Hexadecimal escape sequences detected: 3.');
  });

  it('does not match ordinary text', () => {
    const source = "'a string with no escapes';";
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects a non-string literal', () => {
    const source = 'const value = 42;';
    expect(matchNode('OBF-002', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects an unrelated AST node', () => {
    const source = String.raw`"\x41\x42\x43";`;
    expect(matchNode('OBF-002', source, (node) => node.type === 'Program')).toBeNull();
  });

  it('preserves exact raw source evidence', () => {
    const source = String.raw`const text = "\x41\x42\x43";`;
    const match = matchNode('OBF-002', source, (node) => node.type === 'Literal');
    expect(match).toEqual({
      matchedSource: String.raw`"\x41\x42\x43"`,
      evidence: 'Hexadecimal escape sequences detected: 3.',
    });
  });
});

describe('OBF-003 potential Unicode escape obfuscation', () => {
  it('rejects zero Unicode escapes in ordinary Unicode text', () => {
    const source = "'café 😀';";
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects two fixed-width Unicode escapes below threshold', () => {
    const source = String.raw`"\u0041\u0042";`;
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('matches three fixed-width Unicode escapes', () => {
    const source = String.raw`"\u0041\u0042\u0043";`;
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Unicode escape sequences detected: 3.');
  });

  it('reports more than three fixed-width Unicode escapes', () => {
    const source = String.raw`"\u0041\u0042\u0043\u0044";`;
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Unicode escape sequences detected: 4.');
  });

  it('matches code point escapes', () => {
    const source = String.raw`"\u{41}\u{42}\u{43}";`;
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Unicode escape sequences detected: 3.');
  });

  it('counts mixed fixed-width and code point escapes', () => {
    const source = String.raw`"\u0041\u{42}\u0043";`;
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Unicode escape sequences detected: 3.');
  });

  it('does not count Unicode-looking text after escaped backslashes', () => {
    const source = String.raw`"\\u0041\\u0042\\u0043";`;
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('counts surrogate pair escape sequences individually', () => {
    const source = String.raw`"\uD83D\uDE00\u0041";`;
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Unicode escape sequences detected: 3.');
  });

  it('accepts code point escapes with leading zeros', () => {
    const source = String.raw`"\u{000041}\u{000042}\u{000043}";`;
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Unicode escape sequences detected: 3.');
  });

  it('does not match ordinary Unicode characters', () => {
    const source = "'é漢😀';";
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects an unrelated AST node', () => {
    const source = String.raw`"\u0041\u0042\u0043";`;
    expect(matchNode('OBF-003', source, (node) => node.type === 'Program')).toBeNull();
  });

  it('rejects a non-string literal', () => {
    const source = 'const value = 7;';
    expect(matchNode('OBF-003', source, (node) => node.type === 'Literal')).toBeNull();
  });
});

describe('OBF-004 potential large Base64 string', () => {
  it('does not classify canonical length 252 as large', () => {
    const source = `'${'A'.repeat(252)}';`;
    expect(matchNode('OBF-004', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('matches canonical length 256 with exact evidence', () => {
    const source = `'${'A'.repeat(256)}';`;
    expect(matchNode('OBF-004', source, (node) => node.type === 'Literal')).toEqual({
      matchedSource: `'${'A'.repeat(256)}'`,
      evidence: 'Large canonical Base64 candidate: 256 encoded characters, 192 decoded bytes.',
    });
  });

  it('matches canonical length 260', () => {
    const source = `'${'A'.repeat(260)}';`;
    expect(matchNode('OBF-004', source, (node) => node.type === 'Literal')).not.toBeNull();
  });

  it('matches canonical length 65536', () => {
    const source = `'${'A'.repeat(65_536)}';`;
    expect(matchNode('OBF-004', source, (node) => node.type === 'Literal')?.evidence)
      .toBe('Large canonical Base64 candidate: 65536 encoded characters, 49152 decoded bytes.');
  });

  it('rejects length 65540 above the analyzer maximum', () => {
    const source = `'${'A'.repeat(65_540)}';`;
    expect(matchNode('OBF-004', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects invalid large Base64 text', () => {
    const source = `'${'A'.repeat(255)}!';`;
    expect(matchNode('OBF-004', source, (node) => node.type === 'Literal')).toBeNull();
  });

  it('rejects an unrelated AST node for a large Base64 literal', () => {
    const source = `'${'A'.repeat(256)}';`;
    expect(matchNode('OBF-004', source, (node) => node.type === 'Program')).toBeNull();
  });

  it('preserves exact matched source for a large Base64 literal', () => {
    const literal = `'${'A'.repeat(256)}'`;
    const source = `const data = ${literal};`;
    expect(matchNode('OBF-004', source, (node) => node.type === 'Literal')?.matchedSource)
      .toBe(literal);
  });
});

describe('OBF-005 potential Base64 decoding operation', () => {
  it('matches a direct atob call', () => {
    expect(matchFirstCall('OBF-005', "atob('harmless');")?.evidence)
      .toBe('Potential Base64 decoding operation: atob().');
  });

  it('matches Buffer.from with a Base64 encoding literal', () => {
    const source = "Buffer.from('harmless', 'base64');";
    expect(matchFirstCall('OBF-005', source)?.matchedSource)
      .toBe("Buffer.from('harmless', 'base64')");
  });

  it('matches a computed literal from property', () => {
    const source = "Buffer['from']('harmless', 'base64');";
    expect(matchFirstCall('OBF-005', source)).not.toBeNull();
  });

  it('matches case-insensitive Base64 encoding names', () => {
    expect(matchFirstCall('OBF-005', "Buffer.from('harmless', 'BaSe64');")).not.toBeNull();
  });

  it('rejects atob with no arguments', () => {
    expect(matchFirstCall('OBF-005', 'atob();')).toBeNull();
  });

  it('rejects Buffer.from with no encoding argument', () => {
    expect(matchFirstCall('OBF-005', "Buffer.from('harmless');")).toBeNull();
  });

  it('rejects an unsupported encoding literal', () => {
    expect(matchFirstCall('OBF-005', "Buffer.from('harmless', 'utf8');")).toBeNull();
  });

  it('rejects a dynamic encoding argument', () => {
    expect(matchFirstCall('OBF-005', "Buffer.from('harmless', encoding);"))
      .toBeNull();
  });

  it('rejects an unrelated function call', () => {
    expect(matchFirstCall('OBF-005', "decode('harmless', 'base64');")).toBeNull();
  });

  it('rejects Buffer.from on an unrelated receiver', () => {
    expect(matchFirstCall('OBF-005', "Other.from('harmless', 'base64');")).toBeNull();
  });

  it('rejects a dynamic computed property', () => {
    expect(matchFirstCall('OBF-005', "Buffer[property]('harmless', 'base64');"))
      .toBeNull();
  });

  it('rejects an unsupported computed method name', () => {
    expect(matchFirstCall('OBF-005', "Buffer['toString']('harmless', 'base64');"))
      .toBeNull();
  });

  it('returns exact atob evidence', () => {
    expect(matchFirstCall('OBF-005', "atob('harmless');")?.evidence)
      .toBe('Potential Base64 decoding operation: atob().');
  });

  it('returns the exact matched source for Buffer.from', () => {
    const source = "  Buffer.from('harmless', 'base64')  ;";
    expect(matchFirstCall('OBF-005', source)?.matchedSource)
      .toBe("Buffer.from('harmless', 'base64')");
  });
});

describe('OBF-006 potential character code operation', () => {
  it('matches direct String.fromCharCode', () => {
    expect(matchFirstCall('OBF-006', 'String.fromCharCode(65);')?.evidence)
      .toBe('Potential character code obfuscation operation: String.fromCharCode().');
  });

  it('matches a computed literal fromCharCode property', () => {
    expect(matchFirstCall('OBF-006', "String['fromCharCode'](65);")).not.toBeNull();
  });

  it('matches one argument', () => {
    expect(matchFirstCall('OBF-006', 'String.fromCharCode(65);')).not.toBeNull();
  });

  it('matches multiple arguments', () => {
    expect(matchFirstCall('OBF-006', 'String.fromCharCode(65, 66, 67);')).not.toBeNull();
  });

  it('matches a dynamic argument without evaluating it', () => {
    expect(matchFirstCall('OBF-006', 'String.fromCharCode(getValue());')).not.toBeNull();
  });

  it('rejects a call with no arguments', () => {
    expect(matchFirstCall('OBF-006', 'String.fromCharCode();')).toBeNull();
  });

  it('rejects an unrelated receiver', () => {
    expect(matchFirstCall('OBF-006', 'Other.fromCharCode(65);')).toBeNull();
  });

  it('rejects an unsupported String method', () => {
    expect(matchFirstCall('OBF-006', 'String.fromCodePoint(65);')).toBeNull();
  });

  it('rejects a dynamic computed property', () => {
    expect(matchFirstCall('OBF-006', 'String[property](65);')).toBeNull();
  });

  it('returns exact evidence and matched source', () => {
    const source = 'String.fromCharCode(65, 66);';
    expect(matchFirstCall('OBF-006', source)).toEqual({
      matchedSource: 'String.fromCharCode(65, 66)',
      evidence: 'Potential character code obfuscation operation: String.fromCharCode().',
    });
  });
});

describe('OBF-007 potential excessive string concatenation', () => {
  it('rejects two string fragments', () => {
    const source = "'a' + 'b';";
    expect(matchRootExpression('OBF-007', source)).toBeNull();
  });

  it('rejects four string fragments', () => {
    const source = "'a' + 'b' + 'c' + 'd';";
    expect(matchRootExpression('OBF-007', source)).toBeNull();
  });

  it('matches five string fragments', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    expect(matchRootExpression('OBF-007', source)?.evidence)
      .toBe('String concatenation fragments detected: 5.');
  });

  it('matches six string fragments with exact evidence', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e' + 'f';";
    expect(matchRootExpression('OBF-007', source)).toEqual({
      matchedSource: "'a' + 'b' + 'c' + 'd' + 'e' + 'f'",
      evidence: 'String concatenation fragments detected: 6.',
    });
  });

  it('matches a balanced concatenation tree', () => {
    const source = "const value = ('a' + 'b') + ('c' + 'd' + 'e');";
    expect(matchRootExpression('OBF-007', source)).not.toBeNull();
  });

  it('counts empty string literals as fragments', () => {
    const source = "'' + '' + '' + '' + '';";
    expect(matchRootExpression('OBF-007', source)?.evidence)
      .toBe('String concatenation fragments detected: 5.');
  });

  it('rejects numeric operands in the candidate subtree', () => {
    const source = "'a' + 'b' + 'c' + 1 + 'd' + 'e';";
    expect(matchRootExpression('OBF-007', source)).toBeNull();
  });

  it('rejects variable operands in the candidate subtree', () => {
    const source = "'a' + 'b' + 'c' + value + 'd' + 'e';";
    expect(matchRootExpression('OBF-007', source)).toBeNull();
  });

  it('rejects a mixed expression while retaining a valid nested subtree', () => {
    const source = "('a' + 'b' + 'c' + 'd' + 'e') + value;";
    const matches = matchAllNodes('OBF-007', source);
    expect(matches).toHaveLength(1);
    expect(matches[0]?.matchedSource).toBe("'a' + 'b' + 'c' + 'd' + 'e'");
  });

  it('rejects an unsupported root operator', () => {
    const source = "('a' + 'b' + 'c' + 'd' + 'e') * 'f';";
    expect(matchRootExpression('OBF-007', source)).toBeNull();
  });

  it('does not deduplicate nested rule-level matches', () => {
    const source = "'a' + ('b' + 'c' + 'd' + 'e' + 'f') + 'g';";
    expect(matchAllNodes('OBF-007', source).length).toBeGreaterThan(1);
  });

  it('accepts the exact local subtree node limit', () => {
    const source = balancedConcatenationSource(5_000);
    expect(matchRootExpression('OBF-007', source)?.evidence)
      .toBe(`String concatenation fragments detected: 5000.`);
  });

  it('rejects a subtree one node over the local limit', () => {
    const source = balancedConcatenationSource(5_001);
    expect(matchRootExpression('OBF-007', source)).toBeNull();
    expect(MAX_CONCATENATION_NODES).toBe(10_000);
  });

  it('agrees with optimized analysis for parser-generated trees', () => {
    const sources = [
      "('a' + 'b') + ('c' + 'd' + 'e');",
      "'a' + 'b' + 'c' + 'd' + 'e' + 'f';",
      "('a' + 'b' + 'c' + 'd' + 'e') + value;",
      "'' + '' + '' + '' + '';",
    ];

    for (const source of sources) {
      const analyzer = createConcatenationAnalyzer(createObfuscationWorkBudget());
      const nodes: Node[] = [];
      walkAST(parseJavaScript(source), (node) => {
        if (node.type === 'BinaryExpression' && 'operator' in node && node.operator === '+') {
          nodes.push(node);
        }
      });

      for (const node of nodes) {
        const fallback = getRule('OBF-007').match({ node, source });
        const optimized = getRule('OBF-007').match({ node, source, concatenationAnalyzer: analyzer });
        expect(optimized).toEqual(fallback);
      }
    }
  });
});

describe('OBF-008 potential encoded content execution', () => {
  it('matches direct eval with atob in the first argument', () => {
    const source = "eval(atob('harmless'));";
    expect(matchFirstCall('OBF-008', source)?.evidence)
      .toBe('Potential Base64 decoding operation directly associated with dynamic code execution.');
  });

  it('matches direct eval with Buffer.from using a Base64 encoding literal', () => {
    expect(matchFirstCall('OBF-008', "eval(Buffer.from('harmless', 'base64'));")).not.toBeNull();
  });

  it('matches computed Buffer.from and case-insensitive encoding directly in eval', () => {
    const source = "eval(Buffer['from']('harmless', 'BaSe64'));";
    expect(matchFirstCall('OBF-008', source)?.matchedSource)
      .toBe("eval(Buffer['from']('harmless', 'BaSe64'))");
  });

  it('matches a Function constructor when the decoder is its last argument', () => {
    const source = "new Function('parameter', atob('harmless'));";
    const match = matchNode('OBF-008', source, (node) => node.type === 'NewExpression');
    expect(match?.matchedSource).toBe("new Function('parameter', atob('harmless'))");
  });

  it('rejects a decoder in eval argument positions after the first', () => {
    const source = "eval('harmless', atob('harmless'));";
    expect(matchNode('OBF-008', source, (node) => node.type === 'CallExpression')).toBeNull();
  });

  it('rejects a decoder before the last Function constructor argument', () => {
    const source = "new Function(atob('harmless'), 'return 1;');";
    expect(matchNode('OBF-008', source, (node) => node.type === 'NewExpression')).toBeNull();
  });

  it('rejects a decoder hidden behind an unsupported wrapper', () => {
    const source = "eval(String(atob('harmless')));";
    expect(matchNode('OBF-008', source, (node) => node.type === 'CallExpression')).toBeNull();
  });

  it('requires direct identifier callees and rejects aliases or member callees', () => {
    const aliasSource = "const run = eval; run(atob('harmless'));";
    const memberSource = "holder.eval(atob('harmless'));";
    expect(matchNode('OBF-008', aliasSource, (node) => node.type === 'CallExpression')).toBeNull();
    expect(matchNode('OBF-008', memberSource, (node) => node.type === 'CallExpression')).toBeNull();
  });

  it('rejects missing dynamic or decoding arguments and unrelated AST nodes', () => {
    expect(matchNode('OBF-008', 'eval();', (node) => node.type === 'CallExpression')).toBeNull();
    expect(matchNode('OBF-008', 'new Function();', (node) => node.type === 'NewExpression')).toBeNull();
    expect(matchNode('OBF-008', "eval(atob());", (node) => node.type === 'CallExpression')).toBeNull();
    expect(matchNode('OBF-008', "eval(atob('harmless'));", (node) => node.type === 'Program')).toBeNull();
  });

  it('returns exact evidence and matched source for a direct relationship', () => {
    const source = 'eval( atob(\'harmless\') );';
    expect(matchFirstCall('OBF-008', source)).toEqual({
      matchedSource: "eval( atob('harmless') )",
      evidence: 'Potential Base64 decoding operation directly associated with dynamic code execution.',
    });
  });
});
