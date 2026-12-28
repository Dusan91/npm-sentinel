import type { Node } from 'acorn';
import type { JavaScriptDetectionRule } from './javascript-detection.types.js';

function hasIdentifierCallee(node: Node, expressionType: 'CallExpression' | 'NewExpression', identifierName: 'eval' | 'Function'): boolean {
  if (node.type !== expressionType || !('callee' in node)) {
    return false;
  }

  const callee = node.callee;
  if (typeof callee !== 'object' || callee === null || !('type' in callee) || !('name' in callee)) {
    return false;
  }

  return callee.type === 'Identifier' && callee.name === identifierName;
}

export const JAVASCRIPT_DETECTION_RULES: readonly JavaScriptDetectionRule[] = [
  {
    id: 'JS-001',
    name: 'Potential dynamic code execution',
    description: 'JavaScript contains a direct identifier call to eval.',
    category: 'execution',
    severity: 'high',
    match: (node: Node): boolean => hasIdentifierCallee(node, 'CallExpression', 'eval'),
  },
  {
    id: 'JS-002',
    name: 'Potential dynamic function construction',
    description: 'JavaScript contains a new expression targeting the Function identifier.',
    category: 'execution',
    severity: 'high',
    match: (node: Node): boolean => hasIdentifierCallee(node, 'NewExpression', 'Function'),
  },
];
