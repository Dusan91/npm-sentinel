import { describe, expect, it } from 'vitest';
import {
  MAX_CONCATENATION_WORK,
} from '../src/detection/obfuscation-work-budget.js';
import { MAX_AST_NODES } from '../src/scanners/ast-walker.js';
import {
  MAX_CONCATENATION_NODES,
  OBFUSCATION_DETECTION_RULES,
} from '../src/detection/obfuscation-detection.rules.js';
import {
  detectObfuscationIndicators,
  MAX_FINDING_TEXT_LENGTH,
  MAX_OBFUSCATION_RULES,
  MAX_OBFUSCATION_SOURCE_LENGTH,
  MAX_RAW_FINDINGS,
  MAX_RULE_INVOCATIONS,
} from '../src/detection/obfuscation-detection-engine.js';
import type {
  ObfuscationDetectionContext,
  ObfuscationDetectionRule,
  ObfuscationRuleMatch,
} from '../src/detection/obfuscation-detection.types.js';
import type { ObfuscationSecurityFinding } from '../src/detection/obfuscation-detection.types.js';
import type { ConcatenationAnalyzer } from '../src/detection/concatenation-analyzer.js';
import type { ObfuscationWorkBudget } from '../src/detection/obfuscation-work-budget.js';

const filePath = 'fixtures/sample.js';

function createRule(
  id: string,
  match: (context: ObfuscationDetectionContext) => ObfuscationRuleMatch | null,
): ObfuscationDetectionRule {
  return {
    id,
    name: `Test rule ${id}`,
    description: `Trusted fixture rule ${id}.`,
    category: 'obfuscation',
    severity: 'low',
    match,
  };
}

function noMatchRule(id: string): ObfuscationDetectionRule {
  return createRule(id, () => null);
}

function requiredWorkBudget(context: ObfuscationDetectionContext): ObfuscationWorkBudget {
  const workBudget = context.workBudget;
  if (workBudget === undefined) {
    throw new Error('Expected the engine to provide an obfuscation work budget.');
  }
  return workBudget;
}

function constantMatchRule(
  id: string,
  matchedSource = 'fixture',
  evidence = 'fixture evidence',
): ObfuscationDetectionRule {
  return createRule(id, () => ({ matchedSource, evidence }));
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
    throw new Error('A balanced fixture needs at least one fragment.');
  }
  return `${expression};`;
}

function expectFinding(
  finding: ObfuscationSecurityFinding | undefined,
  expected: ObfuscationSecurityFinding,
): void {
  expect(finding).toEqual(expected);
}

describe('obfuscation detection engine public limits', () => {
  it('exports the configured engine, walker, concatenation and work limits', () => {
    expect({
      source: MAX_OBFUSCATION_SOURCE_LENGTH,
      rules: MAX_OBFUSCATION_RULES,
      invocations: MAX_RULE_INVOCATIONS,
      findings: MAX_RAW_FINDINGS,
      findingText: MAX_FINDING_TEXT_LENGTH,
      astNodes: MAX_AST_NODES,
      concatNodes: MAX_CONCATENATION_NODES,
      concatWork: MAX_CONCATENATION_WORK,
    }).toEqual({
      source: 1_048_576,
      rules: 32,
      invocations: 1_000_000,
      findings: 10_000,
      findingText: 1_048_576,
      astNodes: 100_000,
      concatNodes: 10_000,
      concatWork: 1_000_000,
    });
  });
});

describe('obfuscation detection engine functional behavior', () => {
  it('returns no findings for empty source', () => {
    expect(detectObfuscationIndicators('', filePath)).toEqual([]);
  });

  it('returns no findings for ordinary JavaScript', () => {
    expect(detectObfuscationIndicators('const answer = 42; answer;', filePath)).toEqual([]);
  });

  it.each([
    {
      id: 'OBF-001',
      source: "const value = 'YWJjZGVmZ2hpamts';",
      nodeType: 'Literal',
      matchedSource: "'YWJjZGVmZ2hpamts'",
      evidence: 'Canonical Base64 candidate: 16 encoded characters, 12 decoded bytes.',
      severity: 'low',
      expectedRuleIds: ['OBF-001'],
    },
    {
      id: 'OBF-002',
      source: String.raw`const value = '\x41\x42\x43';`,
      nodeType: 'Literal',
      matchedSource: String.raw`'\x41\x42\x43'`,
      evidence: 'Hexadecimal escape sequences detected: 3.',
      severity: 'low',
      expectedRuleIds: ['OBF-002'],
    },
    {
      id: 'OBF-003',
      source: String.raw`const value = '\u0041\u0042\u0043';`,
      nodeType: 'Literal',
      matchedSource: String.raw`'\u0041\u0042\u0043'`,
      evidence: 'Unicode escape sequences detected: 3.',
      severity: 'low',
      expectedRuleIds: ['OBF-003'],
    },
    {
      id: 'OBF-004',
      source: `const value = '${'A'.repeat(256)}';`,
      nodeType: 'Literal',
      matchedSource: `'${'A'.repeat(256)}'`,
      evidence: 'Large canonical Base64 candidate: 256 encoded characters, 192 decoded bytes.',
      severity: 'medium',
      expectedRuleIds: ['OBF-001', 'OBF-004'],
    },
    {
      id: 'OBF-005',
      source: "const value = atob('inert');",
      nodeType: 'CallExpression',
      matchedSource: "atob('inert')",
      evidence: 'Potential Base64 decoding operation: atob().',
      severity: 'low',
      expectedRuleIds: ['OBF-005'],
    },
    {
      id: 'OBF-006',
      source: 'const value = String.fromCharCode(65);',
      nodeType: 'CallExpression',
      matchedSource: 'String.fromCharCode(65)',
      evidence: 'Potential character code obfuscation operation: String.fromCharCode().',
      severity: 'low',
      expectedRuleIds: ['OBF-006'],
    },
    {
      id: 'OBF-007',
      source: "'a' + 'b' + 'c' + 'd' + 'e';",
      nodeType: 'BinaryExpression',
      matchedSource: "'a' + 'b' + 'c' + 'd' + 'e'",
      evidence: 'String concatenation fragments detected: 5.',
      severity: 'medium',
      expectedRuleIds: ['OBF-007'],
    },
    {
      id: 'OBF-008',
      source: "eval(atob('YWJjZGVm'));",
      nodeType: 'CallExpression',
      matchedSource: "eval(atob('YWJjZGVm'))",
      evidence: 'Potential Base64 decoding operation directly associated with dynamic code execution.',
      severity: 'high',
      expectedRuleIds: ['OBF-008', 'OBF-005'],
    },
  ] as const)('detects $id and returns the expected match data', (testCase) => {
    const findings = detectObfuscationIndicators(testCase.source, filePath);
    const finding = findings.find((candidate) => candidate.ruleId === testCase.id);
    expect(findings.map((candidate) => candidate.ruleId)).toEqual(testCase.expectedRuleIds);
    expect(finding).toMatchObject({
      ruleId: testCase.id,
      name: OBFUSCATION_DETECTION_RULES.find((rule) => rule.id === testCase.id)?.name,
      description: OBFUSCATION_DETECTION_RULES.find((rule) => rule.id === testCase.id)?.description,
      category: 'obfuscation',
      severity: testCase.severity,
      filePath,
      nodeType: testCase.nodeType,
      matchedSource: testCase.matchedSource,
      evidence: testCase.evidence,
    });
  });

  it('reports multiple indicators from one source in AST discovery order', () => {
    const findings = detectObfuscationIndicators(
      "atob('YWJjZGVmZ2hpamts'); String.fromCharCode(65);",
      filePath,
    );
    expect(findings.map((finding) => finding.ruleId)).toEqual(['OBF-005', 'OBF-001', 'OBF-006']);
  });

  it('returns complete finding metadata and exact location, source and evidence', () => {
    const source = "\nconst payload = 'YWJjZGVmZ2hpamts';";
    const findings = detectObfuscationIndicators(source, filePath);
    expectFinding(findings[0], {
      ruleId: 'OBF-001',
      name: 'Potential Base64 string',
      description: 'JavaScript string literal matches the canonical Base64 format.',
      category: 'obfuscation',
      severity: 'low',
      filePath,
      nodeType: 'Literal',
      location: { line: 2, column: 16 },
      matchedSource: "'YWJjZGVmZ2hpamts'",
      evidence: 'Canonical Base64 candidate: 16 encoded characters, 12 decoded bytes.',
    });
  });

  it('uses custom rules in place of the default registry', () => {
    const custom = constantMatchRule('CUSTOM-001', 'custom source', 'custom evidence');
    const findings = detectObfuscationIndicators('value;', filePath, 'module', [custom]);
    expect(findings.length).toBeGreaterThan(0);
    expect(findings.every((finding) => finding.ruleId === 'CUSTOM-001')).toBe(true);
  });

  it('returns no findings for an empty custom registry', () => {
    expect(detectObfuscationIndicators("'YWJjZGVmZ2hpamts';", filePath, 'module', [])).toEqual([]);
  });

  it('supports script source type', () => {
    expect(detectObfuscationIndicators("atob('inert');", filePath, 'script')
      .map((finding) => finding.ruleId)).toContain('OBF-005');
  });

  it('supports module source type', () => {
    expect(detectObfuscationIndicators("export const value = atob('inert');", filePath, 'module')
      .map((finding) => finding.ruleId)).toContain('OBF-005');
  });

  it('propagates parser errors', () => {
    expect(() => detectObfuscationIndicators('const = ;', filePath)).toThrow();
  });
});

describe('obfuscation detection engine deduplication and ordering', () => {
  it('retains only the outermost nested OBF-007 finding', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e' + 'f' + 'g';";
    const findings = detectObfuscationIndicators(source, filePath)
      .filter((finding) => finding.ruleId === 'OBF-007');
    expect(findings).toHaveLength(1);
    expect(findings[0]?.evidence).toBe('String concatenation fragments detected: 7.');
    expect(findings[0]?.matchedSource).toBe(source.slice(0, -1));
  });

  it('preserves independent concatenations', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e'; 'f' + 'g' + 'h' + 'i' + 'j';";
    const findings = detectObfuscationIndicators(source, filePath)
      .filter((finding) => finding.ruleId === 'OBF-007');
    expect(findings.map((finding) => finding.matchedSource)).toEqual([
      "'a' + 'b' + 'c' + 'd' + 'e'",
      "'f' + 'g' + 'h' + 'i' + 'j'",
    ]);
  });

  it('preserves findings with different rule IDs on overlapping ranges', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    const rules = [
      createRule('OBF-007', (context) => context.node.type === 'BinaryExpression'
        ? { matchedSource: source.slice(context.node.start, context.node.end), evidence: 'concat' }
        : null),
      createRule('OBF-008', (context) => context.node.type === 'BinaryExpression'
        ? { matchedSource: source.slice(context.node.start, context.node.end), evidence: 'other' }
        : null),
    ];
    const findings = detectObfuscationIndicators(source, filePath, 'module', rules);
    expect(findings.some((finding) => finding.ruleId === 'OBF-007')).toBe(true);
    expect(findings.filter((finding) => finding.ruleId === 'OBF-008')).toHaveLength(4);
  });

  it('preserves original discovery order', () => {
    const source = 'first; second;';
    const ruleA = createRule('A', (context) => context.node.type === 'Identifier'
      ? { matchedSource: source.slice(context.node.start, context.node.end), evidence: 'A' }
      : null);
    const ruleB = createRule('B', (context) => context.node.type === 'Identifier'
      ? { matchedSource: source.slice(context.node.start, context.node.end), evidence: 'B' }
      : null);
    const findings = detectObfuscationIndicators(source, filePath, 'module', [ruleA, ruleB]);
    expect(findings.map((finding) => `${finding.ruleId}:${finding.matchedSource}`)).toEqual([
      'A:first', 'B:first', 'A:second', 'B:second',
    ]);
  });

  it('preserves a valid concatenation nested inside an invalid parent', () => {
    const source = "('a' + 'b' + 'c' + 'd' + 'e') + value;";
    const findings = detectObfuscationIndicators(source, filePath)
      .filter((finding) => finding.ruleId === 'OBF-007');
    expect(findings).toHaveLength(1);
    expect(findings[0]?.matchedSource).toBe("'a' + 'b' + 'c' + 'd' + 'e'");
  });

  it('preserves repeated independent Base64 indicators', () => {
    const source = "'YWJjZGVmZ2hpamts'; 'YWJjZGVmZ2hpamts';";
    const findings = detectObfuscationIndicators(source, filePath)
      .filter((finding) => finding.ruleId === 'OBF-001');
    expect(findings).toHaveLength(2);
    expect(findings.map((finding) => finding.location.column)).toEqual([0, 20]);
  });
});

describe('obfuscation detection engine resource limits', () => {
  it('accepts the exact source length limit', () => {
    const source = ' '.repeat(MAX_OBFUSCATION_SOURCE_LENGTH);
    expect(detectObfuscationIndicators(source, filePath, 'module', [])).toEqual([]);
  });

  it('rejects source length limit plus one before parsing', () => {
    const source = `const = ;${' '.repeat(MAX_OBFUSCATION_SOURCE_LENGTH)}`;
    expect(() => detectObfuscationIndicators(source, filePath, 'module', [])).toThrow(
      `Obfuscation source length exceeds the maximum of ${MAX_OBFUSCATION_SOURCE_LENGTH} UTF-16 code units.`,
    );
  });

  it('accepts exactly 32 custom rules', () => {
    let calls = 0;
    const rules = Array.from({ length: MAX_OBFUSCATION_RULES }, (_, index) =>
      createRule(`R-${index}`, () => { calls += 1; return null; }));
    expect(detectObfuscationIndicators('', filePath, 'module', rules)).toEqual([]);
    expect(calls).toBe(MAX_OBFUSCATION_RULES);
  });

  it('rejects 33 rules before parsing', () => {
    const rules = Array.from({ length: MAX_OBFUSCATION_RULES + 1 }, (_, index) => noMatchRule(`R-${index}`));
    expect(() => detectObfuscationIndicators('const = ;', filePath, 'module', rules)).toThrow(
      `Obfuscation rule count exceeds the maximum of ${MAX_OBFUSCATION_RULES}.`,
    );
  });

  it('allows exactly the rule invocation limit', () => {
    let calls = 0;
    const rules = Array.from({ length: 20 }, (_, index) => createRule(`R-${index}`, () => {
      calls += 1;
      return null;
    }));
    const source = ';'.repeat(49_999); // Program plus 49,999 statements = 50,000 nodes.
    expect(detectObfuscationIndicators(source, filePath, 'module', rules)).toEqual([]);
    expect(calls).toBe(MAX_RULE_INVOCATIONS);
  });

  it('rejects the next rule invocation before calling that rule', () => {
    let calls = 0;
    const rules = Array.from({ length: 20 }, (_, index) => createRule(`R-${index}`, () => {
      calls += 1;
      return null;
    }));
    const source = ';'.repeat(50_000); // 50,001 nodes; the final node attempts invocation 1,000,001.
    expect(() => detectObfuscationIndicators(source, filePath, 'module', rules)).toThrow(
      `Obfuscation rule invocation count exceeds the maximum of ${MAX_RULE_INVOCATIONS}.`,
    );
    expect(calls).toBe(MAX_RULE_INVOCATIONS);
  });

  it('accepts exactly the raw finding limit', () => {
    const rule = constantMatchRule('CUSTOM-RAW', '', '');
    const source = ';'.repeat(MAX_RAW_FINDINGS - 1); // Program plus statements = 10,000 nodes.
    expect(detectObfuscationIndicators(source, filePath, 'module', [rule])).toHaveLength(MAX_RAW_FINDINGS);
  });

  it('enforces raw finding limits before OBF-007 deduplication', () => {
    const source = balancedConcatenationSource(MAX_RAW_FINDINGS + 20);
    const rule = createRule('OBF-007', (context) => context.node.type === 'BinaryExpression'
      ? { matchedSource: '', evidence: '' }
      : null);
    expect(() => detectObfuscationIndicators(source, filePath, 'module', [rule])).toThrow(
      `Raw obfuscation finding count exceeds the maximum of ${MAX_RAW_FINDINGS}.`,
    );
  });

  it('accepts the exact cumulative finding text limit', () => {
    const rule = createRule('CUSTOM-TEXT', (context) => context.node.type === 'Program'
      ? { matchedSource: 'x'.repeat(MAX_FINDING_TEXT_LENGTH - 1), evidence: 'e' }
      : null);
    const finding = detectObfuscationIndicators('', filePath, 'module', [rule])[0];
    expect((finding?.matchedSource.length ?? 0) + (finding?.evidence.length ?? 0))
      .toBe(MAX_FINDING_TEXT_LENGTH);
  });

  it('enforces cumulative finding text before deduplication', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    let matchCount = 0;
    const rule = createRule('OBF-007', (context) => {
      if (context.node.type !== 'BinaryExpression') {
        return null;
      }
      matchCount += 1;
      return matchCount === 1
        ? { matchedSource: 'x'.repeat(MAX_FINDING_TEXT_LENGTH - 1), evidence: 'e' }
        : { matchedSource: 'x', evidence: '' };
    });
    expect(() => detectObfuscationIndicators(source, filePath, 'module', [rule])).toThrow(
      `Cumulative obfuscation finding text length exceeds the maximum of ${MAX_FINDING_TEXT_LENGTH} UTF-16 code units.`,
    );
    expect(matchCount).toBeGreaterThan(1);
  });

  it('accepts exactly MAX_AST_NODES visited nodes', () => {
    expect(detectObfuscationIndicators(';'.repeat(MAX_AST_NODES - 1), filePath)).toEqual([]);
  });

  it('rejects the first AST node beyond MAX_AST_NODES', () => {
    expect(() => detectObfuscationIndicators(';'.repeat(MAX_AST_NODES), filePath)).toThrow(
      `AST node limit exceeded (maximum ${MAX_AST_NODES}).`,
    );
  });

  it('accepts exactly the concatenation work budget through the context', () => {
    const rule = createRule('CUSTOM-WORK-EXACT', (context) => {
      requiredWorkBudget(context).consume(MAX_CONCATENATION_WORK);
      return null;
    });
    expect(detectObfuscationIndicators('', filePath, 'module', [rule])).toEqual([]);
  });

  it('rejects one unit beyond the concatenation work budget', () => {
    const rule = createRule('CUSTOM-WORK-OVER', (context) => {
      const workBudget = requiredWorkBudget(context);
      workBudget.consume(MAX_CONCATENATION_WORK);
      workBudget.consume(1);
      return null;
    });
    expect(() => detectObfuscationIndicators('', filePath, 'module', [rule])).toThrow(
      `Concatenation work budget exceeded: requested 1 units with 0 remaining.`,
    );
  });

  it('propagates concatenation work budget exhaustion within other engine limits', () => {
    const rule = createRule('CUSTOM-WORK-ANALYZER', (context) => {
      if (context.node.type === 'Program') {
        const analyzer = context.concatenationAnalyzer;
        if (analyzer === undefined) {
          throw new Error('The engine did not provide its concatenation analyzer.');
        }
        analyzer.analyze(context.node);
      }
      return null;
    });
    const source = ';'.repeat(85_000);
    expect(source.length).toBeLessThan(MAX_OBFUSCATION_SOURCE_LENGTH);
    expect(() => detectObfuscationIndicators(source, filePath, 'module', [rule])).toThrow(
      'Concatenation work budget exceeded',
    );
  });

  it('uses fresh work budgets and caches for separate analyses', () => {
    const budgets: ObfuscationWorkBudget[] = [];
    const analyzers: ConcatenationAnalyzer[] = [];
    const rule = createRule('CUSTOM-FRESH-ANALYSIS', (context) => {
      budgets.push(requiredWorkBudget(context));
      const analyzer = context.concatenationAnalyzer;
      if (analyzer === undefined) {
        throw new Error('Expected the engine to provide a concatenation analyzer.');
      }
      analyzers.push(analyzer);
      requiredWorkBudget(context).consume(MAX_CONCATENATION_WORK);
      return null;
    });
    const first = detectObfuscationIndicators('', filePath, 'module', [rule]);
    const second = detectObfuscationIndicators('', filePath, 'module', [rule]);
    expect(second).toEqual(first);
    expect(budgets).toHaveLength(2);
    expect(budgets[0]).not.toBe(budgets[1]);
    expect(analyzers).toHaveLength(2);
    expect(analyzers[0]).not.toBe(analyzers[1]);
  });

  it('returns deterministic findings for repeated analyses', () => {
    const source = "atob('YWJjZGVm'); 'a' + 'b' + 'c' + 'd' + 'e';";
    expect(detectObfuscationIndicators(source, filePath)).toEqual(
      detectObfuscationIndicators(source, filePath),
    );
  });
});

describe('obfuscation detection engine error and execution safety', () => {
  it('propagates custom rule exceptions', () => {
    const rule = createRule('CUSTOM-THROW', () => { throw new Error('fixture rule failure'); });
    expect(() => detectObfuscationIndicators('value;', filePath, 'module', [rule]))
      .toThrow('fixture rule failure');
  });

  it('does not return partial findings after a later rule failure', () => {
    let successfulMatches = 0;
    const rule = createRule('CUSTOM-PARTIAL', () => {
      if (successfulMatches === 0) {
        successfulMatches += 1;
        return { matchedSource: 'prior', evidence: 'first match occurred' };
      }
      throw new Error('failure after successful match');
    });
    expect(() => detectObfuscationIndicators('value;', filePath, 'module', [rule]))
      .toThrow('failure after successful match');
    expect(successfulMatches).toBe(1);
  });

  it('does not execute harmless analyzed source', () => {
    const canary = { calls: 0 };
    const key = '__npmSentinelEngineCanary';
    const hadPreviousValue = Reflect.has(globalThis, key);
    const previousValue: unknown = Reflect.get(globalThis, key);
    Reflect.set(globalThis, key, () => { canary.calls += 1; });
    try {
      detectObfuscationIndicators(`${key}();`, filePath);
      expect(canary.calls).toBe(0);
    } finally {
      if (hadPreviousValue) {
        Reflect.set(globalThis, key, previousValue);
      } else {
        Reflect.deleteProperty(globalThis, key);
      }
    }
  });
});
