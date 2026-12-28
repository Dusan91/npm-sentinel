import type { Node } from 'acorn';
import { describe, expect, it } from 'vitest';
import { MAX_AST_NODES, walkAST } from '../src/scanners/ast-walker.js';
import { parseJavaScript } from '../src/scanners/javascript-parser.js';

interface SyntheticNode extends Node {
  [key: string]: unknown;
}

function makeNode(type: string): SyntheticNode {
  return { type, start: 0, end: 0 };
}

function makeChain(length: number): SyntheticNode {
  const root = makeNode('Synthetic');
  let current = root;

  for (let index = 1; index < length; index += 1) {
    const child = makeNode('Synthetic');
    current.child = child;
    current = child;
  }

  return root;
}

describe('walkAST', () => {
  it('T01 — visits a single AST node exactly once', () => {
    const root = makeNode('Single');
    let visits = 0;

    walkAST(root, () => {
      visits += 1;
    });

    expect(visits).toBe(1);
  });

  it('T02 — visits nested node types in a real parsed Acorn AST', () => {
    const ast = parseJavaScript('const result = outer(inner(1 + 2));');
    const visitedTypes = new Set<string>();

    walkAST(ast, (node) => {
      visitedTypes.add(node.type);
    });

    expect(visitedTypes.has('VariableDeclaration')).toBe(true);
    expect(visitedTypes.has('CallExpression')).toBe(true);
    expect(visitedTypes.has('BinaryExpression')).toBe(true);
    expect(visitedTypes.has('Literal')).toBe(true);
  });

  it('T03 — traverses synthetic nodes in deterministic depth-first preorder A, B, D, C', () => {
    const root = makeNode('A');
    const first = makeNode('B');
    const nested = makeNode('D');
    const second = makeNode('C');
    root.first = first;
    root.second = second;
    first.child = nested;
    const order: string[] = [];

    walkAST(root, (node) => {
      order.push(node.type);
    });

    expect(order).toEqual(['A', 'B', 'D', 'C']);
  });

  it('T04 — traverses child AST nodes stored in object properties', () => {
    const root = makeNode('Parent');
    root.expression = makeNode('Expression');
    const visited: string[] = [];

    walkAST(root, (node) => {
      visited.push(node.type);
    });

    expect(visited).toEqual(['Parent', 'Expression']);
  });

  it('T05 — traverses child AST nodes stored in arrays', () => {
    const root = makeNode('Parent');
    root.items = [makeNode('First'), makeNode('Second')];
    const visited: string[] = [];

    walkAST(root, (node) => {
      visited.push(node.type);
    });

    expect(visited).toEqual(['Parent', 'First', 'Second']);
  });

  it('T06 — ignores metadata, primitive values, locations, and range arrays', () => {
    const root = makeNode('Root');
    root.label = 'metadata';
    root.enabled = true;
    root.count = 7;
    root.loc = { start: { line: 1, column: 0 }, end: { line: 1, column: 1 } };
    root.range = [0, 1];
    root.child = makeNode('Child');
    const visited: string[] = [];

    walkAST(root, (node) => {
      visited.push(node.type);
    });

    expect(visited).toEqual(['Root', 'Child']);
  });

  it('T07 — visits a shared AST node referenced by multiple parents once', () => {
    const root = makeNode('Root');
    const firstParent = makeNode('Parent');
    const secondParent = makeNode('Parent');
    const shared = makeNode('Shared');
    firstParent.child = shared;
    secondParent.child = shared;
    root.first = firstParent;
    root.second = secondParent;
    let sharedVisits = 0;

    walkAST(root, (node) => {
      if (node === shared) {
        sharedVisits += 1;
      }
    });

    expect(sharedVisits).toBe(1);
  });

  it('T08 — handles a self-referencing AST node without looping', () => {
    const root = makeNode('Self');
    root.self = root;
    let visits = 0;

    walkAST(root, () => {
      visits += 1;
    });

    expect(visits).toBe(1);
  });

  it('T09 — handles circular references between multiple AST nodes', () => {
    const first = makeNode('First');
    const second = makeNode('Second');
    first.next = second;
    second.next = first;
    let visits = 0;

    walkAST(first, () => {
      visits += 1;
    });

    expect(visits).toBe(2);
  });

  it('T10 — traverses a 20,000-node nested tree without recursive construction', () => {
    const root = makeChain(20_000);
    let visits = 0;

    walkAST(root, () => {
      visits += 1;
    });

    expect(visits).toBe(20_000);
  });

  it('T11 — successfully visits MAX_AST_NODES minus one unique nodes', () => {
    const root = makeChain(MAX_AST_NODES - 1);
    let visits = 0;

    walkAST(root, () => {
      visits += 1;
    });

    expect(visits).toBe(MAX_AST_NODES - 1);
  });

  it('T12 — successfully visits exactly MAX_AST_NODES unique nodes', () => {
    const root = makeChain(MAX_AST_NODES);
    let visits = 0;

    walkAST(root, () => {
      visits += 1;
    });

    expect(visits).toBe(MAX_AST_NODES);
  });

  it('T13 — throws at MAX_AST_NODES plus one and visits only the configured limit', () => {
    const root = makeChain(MAX_AST_NODES + 1);
    let visits = 0;

    expect(() => {
      walkAST(root, () => {
        visits += 1;
      });
    }).toThrow(/AST node limit exceeded/);
    expect(visits).toBe(MAX_AST_NODES);
  });

  it('T14 — propagates the original visitor exception object', () => {
    const root = makeNode('Root');
    const originalError = new Error('visitor failed');
    let caughtError: unknown;

    try {
      walkAST(root, () => {
        throw originalError;
      });
    } catch (error: unknown) {
      caughtError = error;
    }

    expect(caughtError).toBe(originalError);
  });

  it('T15 — does not mutate a normal acyclic AST', () => {
    const root = makeNode('Root');
    const child = makeNode('Child');
    root.child = child;
    root.items = [makeNode('Item')];
    const beforeRootKeys = Object.keys(root);
    const beforeChildKeys = Object.keys(child);
    const beforeItems = root.items;

    walkAST(root, () => {});

    expect(Object.keys(root)).toEqual(beforeRootKeys);
    expect(Object.keys(child)).toEqual(beforeChildKeys);
    expect(root.items).toBe(beforeItems);
  });

  it('T16 — produces identical visitation order on repeated traversals', () => {
    const root = makeNode('Root');
    root.first = makeNode('First');
    root.second = makeNode('Second');
    const firstOrder: string[] = [];
    const secondOrder: string[] = [];

    walkAST(root, (node) => firstOrder.push(node.type));
    walkAST(root, (node) => secondOrder.push(node.type));

    expect(secondOrder).toEqual(firstOrder);
  });

  it('T17 — keeps traversal state independent between calls', () => {
    const root = makeNode('Root');
    root.child = makeNode('Child');
    let firstVisits = 0;
    let secondVisits = 0;

    walkAST(root, () => {
      firstVisits += 1;
    });
    walkAST(root, () => {
      secondVisits += 1;
    });

    expect(firstVisits).toBe(2);
    expect(secondVisits).toBe(2);
  });

  it('T18 — ignores child objects missing required AST properties', () => {
    const root = makeNode('Root');
    root.invalidType = { start: 0, end: 1 };
    root.invalidOffsets = { type: 'MissingStart', end: 1 };
    root.validChild = makeNode('ValidChild');
    const visited: string[] = [];

    walkAST(root, (node) => {
      visited.push(node.type);
    });

    expect(visited).toEqual(['Root', 'ValidChild']);
  });
});
