import type { Node } from 'acorn';

export const MAX_AST_NODES = 100_000;

function isASTNode(value: unknown): value is Node & { readonly [key: string]: unknown } {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }

  return 'type' in value &&
    typeof value.type === 'string' &&
    'start' in value &&
    typeof value.start === 'number' &&
    'end' in value &&
    typeof value.end === 'number';
}

/**
 * Walks an AST in deterministic depth-first preorder, visiting parents before
 * children. Throws before visiting a node that would exceed MAX_AST_NODES.
 */
export function walkAST(
  root: Node,
  visitor: (node: Node) => void,
): void {
  const stack: Node[] = [root];
  const visited = new WeakSet<object>();
  let visitedCount = 0;

  while (stack.length > 0) {
    const node = stack.pop();
    if (node === undefined || visited.has(node)) {
      continue;
    }

    const candidate: unknown = node;
    if (!isASTNode(candidate)) {
      continue;
    }

    if (visitedCount >= MAX_AST_NODES) {
      throw new Error(`AST node limit exceeded (maximum ${MAX_AST_NODES}).`);
    }

    visited.add(node);
    visitedCount += 1;
    visitor(node);

    const children: Node[] = [];
    for (const key of Object.keys(candidate)) {
      const value = candidate[key];
      if (isASTNode(value)) {
        children.push(value);
      } else if (Array.isArray(value)) {
        for (const item of value) {
          if (isASTNode(item)) {
            children.push(item);
          }
        }
      }
    }

    for (let index = children.length - 1; index >= 0; index -= 1) {
      const child = children[index];
      if (child !== undefined && !visited.has(child)) {
        stack.push(child);
      }
    }
  }
}
