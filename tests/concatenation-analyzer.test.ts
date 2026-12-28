import { describe, expect, it } from 'vitest';
import type { Node } from 'acorn';
import {
  MAX_CONCATENATION_NODES,
  OBFUSCATION_DETECTION_RULES,
} from '../src/detection/obfuscation-detection.rules.js';
import { createConcatenationAnalyzer } from '../src/detection/concatenation-analyzer.js';
import type { ConcatenationAnalysis } from '../src/detection/concatenation-analyzer.js';
import { createObfuscationWorkBudget } from '../src/detection/obfuscation-work-budget.js';
import { walkAST } from '../src/scanners/ast-walker.js';
import { parseJavaScript } from '../src/scanners/javascript-parser.js';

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

function findRootPlus(source: string): Node {
  return findNode(source, (node) =>
    node.type === 'BinaryExpression' && 'operator' in node && node.operator === '+');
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

function makeSyntheticLiteral(value: string, start: number): Node {
  const literal = {
    type: 'Literal',
    start,
    end: start + 1,
    value,
  };
  return literal;
}

function makeSyntheticBinary(left: Node, right: Node, operator = '+'): Node {
  const binary = {
    type: 'BinaryExpression',
    start: left.start,
    end: right.end,
    operator,
    left,
    right,
  };
  return binary;
}

function createCountingBudget(): {
  readonly budget: { consume(units: number): void };
  readonly readConsumed: () => number;
} {
  let consumed = 0;
  return {
    budget: {
      consume(units: number): void {
        consumed += units;
      },
    },
    readConsumed: () => consumed,
  };
}

function getObfuscationRule007(): (context: {
  readonly node: Node;
  readonly source: string;
  readonly concatenationAnalyzer?: ReturnType<typeof createConcatenationAnalyzer>;
}) => { readonly matchedSource: string; readonly evidence: string } | null {
  const rule = OBFUSCATION_DETECTION_RULES.find((candidate) => candidate.id === 'OBF-007');
  if (rule === undefined) {
    throw new Error('OBF-007 rule was not registered.');
  }
  return rule.match;
}

describe('concatenation analyzer structural results', () => {
  it('analyzes a single string literal', () => {
    const node = findNode("'x';", (candidate) => candidate.type === 'Literal');
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(node)).toEqual({
      isValidStringConcatenation: true,
      fragmentCount: 1,
      nodeCount: 1,
    });
  });

  it('counts an empty string literal as one fragment', () => {
    const node = findNode("'';", (candidate) => candidate.type === 'Literal');
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(node)).toEqual({
      isValidStringConcatenation: true,
      fragmentCount: 1,
      nodeCount: 1,
    });
  });

  it('rejects a numeric literal', () => {
    const node = findNode('42;', (candidate) => candidate.type === 'Literal');
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(node)).toEqual({
      isValidStringConcatenation: false,
      fragmentCount: 0,
      nodeCount: 1,
    });
  });

  it('rejects an identifier', () => {
    const node = findNode('value;', (candidate) => candidate.type === 'Identifier');
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(node)).toEqual({
      isValidStringConcatenation: false,
      fragmentCount: 0,
      nodeCount: 1,
    });
  });

  it('analyzes two string fragments and counts three nodes', () => {
    const source = "'a' + 'b';";
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: true, fragmentCount: 2, nodeCount: 3 });
  });

  it('analyzes five string fragments and counts nine nodes', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: true, fragmentCount: 5, nodeCount: 9 });
  });

  it('analyzes a balanced concatenation tree', () => {
    const source = "('a' + 'b') + ('c' + 'd' + 'e');";
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: true, fragmentCount: 5, nodeCount: 9 });
  });

  it('analyzes a left-associative concatenation tree', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: true, fragmentCount: 5, nodeCount: 9 });
  });

  it('analyzes a right-associative concatenation tree', () => {
    const source = "'a' + ('b' + ('c' + ('d' + 'e')));";
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: true, fragmentCount: 5, nodeCount: 9 });
  });

  it('counts empty string fragments in a concatenation', () => {
    const source = "'' + '' + '' + '' + '';";
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: true, fragmentCount: 5, nodeCount: 9 });
  });

  it('marks a mixed numeric expression invalid and reports its full node count', () => {
    const source = "'a' + 'b' + 1;";
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: false, fragmentCount: 2, nodeCount: 5 });
  });

  it('marks a mixed variable expression invalid and reports its full node count', () => {
    const source = "'a' + 'b' + value;";
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: false, fragmentCount: 2, nodeCount: 5 });
  });

  it('rejects an unsupported binary operator and counts all descendants', () => {
    const source = "('a' + 'b') - 'c';";
    const root = findNode(source, (node) => node.type === 'BinaryExpression' &&
      'operator' in node && node.operator === '-');
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(root)).toEqual({
      isValidStringConcatenation: false,
      fragmentCount: 0,
      nodeCount: 5,
    });
  });

  it('rejects an unsupported AST node and counts its AST descendants', () => {
    const source = "inspect('x');";
    const call = findNode(source, (node) => node.type === 'CallExpression');
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(call)).toEqual({
      isValidStringConcatenation: false,
      fragmentCount: 0,
      nodeCount: 3,
    });
  });

  it('reports exact fragment and AST node counts for a six-fragment tree', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e' + 'f';";
    const result: ConcatenationAnalysis = createConcatenationAnalyzer(
      createObfuscationWorkBudget(),
    ).analyze(findRootPlus(source));
    expect(result).toEqual({ isValidStringConcatenation: true, fragmentCount: 6, nodeCount: 11 });
  });
});

describe('concatenation analyzer cache behavior', () => {
  it('returns the same result when the same immutable node is analyzed repeatedly', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    const node = findRootPlus(source);
    const analyzer = createConcatenationAnalyzer(createObfuscationWorkBudget());

    expect(analyzer.analyze(node)).toEqual(analyzer.analyze(node));
  });

  it('uses fewer work units for cached analysis than for the initial analysis', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    const { budget, readConsumed } = createCountingBudget();
    const analyzer = createConcatenationAnalyzer(budget);
    const node = findRootPlus(source);

    analyzer.analyze(node);
    const initialUnits = readConsumed();
    analyzer.analyze(node);
    const repeatedUnits = readConsumed() - initialUnits;

    expect(initialUnits).toBeGreaterThan(repeatedUnits);
    expect(repeatedUnits).toBeGreaterThan(0);
  });

  it('reuses cached results for a previously analyzed nested subtree', () => {
    const source = "('a' + 'b') + ('c' + 'd' + 'e');";
    const ast = parseJavaScript(source);
    const plusNodes: Node[] = [];
    walkAST(ast, (node) => {
      if (node.type === 'BinaryExpression' && 'operator' in node && node.operator === '+') {
        plusNodes.push(node);
      }
    });
    const root = plusNodes[0];
    const nested = plusNodes[1];
    if (root === undefined || nested === undefined) {
      throw new Error('Expected nested plus expressions in test fixture.');
    }

    const { budget, readConsumed } = createCountingBudget();
    const analyzer = createConcatenationAnalyzer(budget);
    analyzer.analyze(root);
    const beforeNested = readConsumed();
    analyzer.analyze(nested);
    const cachedNestedUnits = readConsumed() - beforeNested;

    const separateCounter = createCountingBudget();
    createConcatenationAnalyzer(separateCounter.budget).analyze(nested);
    const initialNestedUnits = separateCounter.readConsumed();

    expect(cachedNestedUnits).toBeLessThan(initialNestedUnits);
    expect(cachedNestedUnits).toBeGreaterThan(0);
  });

  it('does not use object-identity cache entries for separately allocated equivalent ASTs', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    const firstNode = findRootPlus(source);
    const secondNode = findRootPlus(source);
    const { budget, readConsumed } = createCountingBudget();
    const analyzer = createConcatenationAnalyzer(budget);

    analyzer.analyze(firstNode);
    const beforeSecond = readConsumed();
    expect(analyzer.analyze(secondNode)).toEqual({
      isValidStringConcatenation: true,
      fragmentCount: 5,
      nodeCount: 9,
    });
    const secondUnits = readConsumed() - beforeSecond;

    expect(secondNode).not.toBe(firstNode);
    expect(secondUnits).toBeGreaterThan(2);
  });

  it('produces the same structural result from independent analyzers', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    const node = findRootPlus(source);
    const first = createConcatenationAnalyzer(createObfuscationWorkBudget());
    const second = createConcatenationAnalyzer(createObfuscationWorkBudget());

    expect(second.analyze(node)).toEqual(first.analyze(node));
  });

  it('keeps cache state isolated between analyzer instances', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    const node = findRootPlus(source);
    const firstCounter = createCountingBudget();
    const secondCounter = createCountingBudget();
    const first = createConcatenationAnalyzer(firstCounter.budget);
    const second = createConcatenationAnalyzer(secondCounter.budget);

    first.analyze(node);
    second.analyze(node);

    expect(firstCounter.readConsumed()).toBeGreaterThan(2);
    expect(secondCounter.readConsumed()).toBe(firstCounter.readConsumed());
  });

  it('memoizes invalid subtree analysis results', () => {
    const source = "'a' + value;";
    const node = findRootPlus(source);
    const { budget, readConsumed } = createCountingBudget();
    const analyzer = createConcatenationAnalyzer(budget);

    const firstResult = analyzer.analyze(node);
    const initialUnits = readConsumed();
    const secondResult = analyzer.analyze(node);
    const cachedUnits = readConsumed() - initialUnits;

    expect(firstResult).toEqual({ isValidStringConcatenation: false, fragmentCount: 1, nodeCount: 3 });
    expect(secondResult).toEqual(firstResult);
    expect(initialUnits).toBeGreaterThan(cachedUnits);
    expect(cachedUnits).toBeGreaterThan(0);
  });

  it('returns deterministic results for repeated calls', () => {
    const source = "'a' + 'b' + 'c' + 'd' + 'e';";
    const analyzer = createConcatenationAnalyzer(createObfuscationWorkBudget());
    const node = findRootPlus(source);

    expect(analyzer.analyze(node)).toEqual(analyzer.analyze(node));
  });
});

describe('concatenation analyzer security and resource behavior', () => {
  it('propagates work-budget exhaustion', () => {
    const node = findRootPlus("'a' + 'b';");
    const analyzer = createConcatenationAnalyzer(createObfuscationWorkBudget(1));

    expect(() => analyzer.analyze(node)).toThrow('Concatenation work budget exceeded');
  });

  it('throws when the initial work budget is insufficient', () => {
    const node = findRootPlus("'a' + 'b';");
    const analyzer = createConcatenationAnalyzer(createObfuscationWorkBudget(0));

    expect(() => analyzer.analyze(node)).toThrow(
      'Concatenation work budget exceeded: requested 1 units with 0 remaining.',
    );
  });

  it('analyzes a deep bounded synthetic tree without recursive traversal', () => {
    let node: Node = makeSyntheticLiteral('x', 0);
    for (let index = 1; index <= 2_000; index += 1) {
      node = makeSyntheticBinary(node, makeSyntheticLiteral('x', index));
    }

    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(node)).toEqual({
      isValidStringConcatenation: true,
      fragmentCount: 2_001,
      nodeCount: 4_001,
    });
  });

  it('analyzes a large balanced parser-generated AST', () => {
    const source = balancedConcatenationSource(3_000);
    const result = createConcatenationAnalyzer(createObfuscationWorkBudget())
      .analyze(findRootPlus(source));

    expect(result).toEqual({
      isValidStringConcatenation: true,
      fragmentCount: 3_000,
      nodeCount: 5_999,
    });
  });

  it('analyzes 4999 fragments as 9997 nodes', () => {
    const source = balancedConcatenationSource(4_999);
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: true, fragmentCount: 4_999, nodeCount: 9_997 });
  });

  it('analyzes 5000 fragments as 9999 nodes', () => {
    const source = balancedConcatenationSource(5_000);
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: true, fragmentCount: 5_000, nodeCount: 9_999 });
  });

  it('returns a structurally valid 5001-fragment result containing 10001 nodes', () => {
    const source = balancedConcatenationSource(5_001);
    expect(createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(findRootPlus(source)))
      .toEqual({ isValidStringConcatenation: true, fragmentCount: 5_001, nodeCount: 10_001 });
  });

  it('does not mutate the supplied AST during analysis', () => {
    const source = "('a' + 'b') + ('c' + 'd' + 'e');";
    const ast = parseJavaScript(source);
    let node: Node | undefined;
    walkAST(ast, (candidate) => {
      if (node === undefined && candidate.type === 'BinaryExpression' &&
        'operator' in candidate && candidate.operator === '+') {
        node = candidate;
      }
    });
    if (node === undefined) {
      throw new Error('Expected a plus-expression node in the immutability fixture.');
    }
    const before = JSON.stringify(node);
    createConcatenationAnalyzer(createObfuscationWorkBudget()).analyze(node);

    expect(JSON.stringify(node)).toBe(before);
  });

  it('terminates a controlled cyclic AST through finite work-budget exhaustion', () => {
    const cyclicNode: {
      type: 'BinaryExpression';
      start: number;
      end: number;
      operator: '+';
      left?: Node;
      right: Node;
    } = {
      type: 'BinaryExpression',
      start: 0,
      end: 2,
      operator: '+',
      right: makeSyntheticLiteral('x', 1),
    };
    cyclicNode.left = cyclicNode;
    const analyzer = createConcatenationAnalyzer(createObfuscationWorkBudget(40));

    expect(() => analyzer.analyze(cyclicNode)).toThrow('Concatenation work budget exceeded');
  });

  it('keeps optimized and fallback OBF-007 results aligned at local size boundaries', () => {
    const rule = getObfuscationRule007();
    const cases = [
      { fragments: 4_999, expectedMatch: true, expectedNodes: 9_997 },
      { fragments: 5_000, expectedMatch: true, expectedNodes: 9_999 },
      { fragments: 5_001, expectedMatch: false, expectedNodes: 10_001 },
    ];

    for (const testCase of cases) {
      const source = balancedConcatenationSource(testCase.fragments);
      const node = findRootPlus(source);
      const fallback = rule({ node, source });
      const optimized = rule({
        node,
        source,
        concatenationAnalyzer: createConcatenationAnalyzer(createObfuscationWorkBudget()),
      });

      expect(optimized).toEqual(fallback);
      expect(optimized !== null).toBe(testCase.expectedMatch);
      expect(testCase.expectedNodes).toBe(testCase.fragments * 2 - 1);
      expect(testCase.expectedNodes > MAX_CONCATENATION_NODES).toBe(!testCase.expectedMatch);
    }
  });
});
