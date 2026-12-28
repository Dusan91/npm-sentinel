import type { Node } from 'acorn';
import type { ObfuscationWorkBudget } from './obfuscation-work-budget.js';

export interface ConcatenationAnalysis {
  readonly isValidStringConcatenation: boolean;
  readonly fragmentCount: number;
  readonly nodeCount: number;
}

export interface ConcatenationAnalyzer {
  analyze(node: Node): ConcatenationAnalysis;
}

interface AnalysisFrame {
  readonly node: Node;
  readonly expanded: boolean;
  readonly children?: readonly Node[];
}

function isAstNode(value: unknown): value is Node & { readonly [key: string]: unknown } {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }

  return 'type' in value && typeof value.type === 'string' &&
    'start' in value && typeof value.start === 'number' &&
    'end' in value && typeof value.end === 'number';
}

function getAstChildren(node: Node, workBudget: ObfuscationWorkBudget): Node[] {
  workBudget.consume(1);
  const candidate: unknown = node;
  if (!isAstNode(candidate)) {
    return [];
  }

  const children: Node[] = [];
  for (const key of Object.keys(candidate)) {
    workBudget.consume(1);
    const value: unknown = candidate[key];
    if (isAstNode(value)) {
      children.push(value);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        workBudget.consume(1);
        if (isAstNode(item)) {
          children.push(item);
        }
      }
    }
  }

  return children;
}

function invalidNodeAnalysis(): ConcatenationAnalysis {
  return {
    isValidStringConcatenation: false,
    fragmentCount: 0,
    nodeCount: 1,
  };
}

export function createConcatenationAnalyzer(
  workBudget: ObfuscationWorkBudget,
): ConcatenationAnalyzer {
  const analysisCache = new WeakMap<Node, ConcatenationAnalysis>();

  /**
   * Work accounting charges one unit for each stack-frame pop, each WeakMap
   * lookup, the start of each child-collection step, each enumerable node
   * property, each array element examined, and each cache insertion.
   */
  return {
    analyze(root: Node): ConcatenationAnalysis {
      const stack: AnalysisFrame[] = [{ node: root, expanded: false }];
      let rootAnalysis: ConcatenationAnalysis | undefined;

      while (stack.length > 0) {
        workBudget.consume(1);
        const frame = stack.pop();
        if (frame === undefined) {
          continue;
        }

        workBudget.consume(1);
        const cachedAnalysis = analysisCache.get(frame.node);
        if (cachedAnalysis !== undefined) {
          if (frame.node === root) {
            rootAnalysis = cachedAnalysis;
          }
          continue;
        }

        if (!frame.expanded) {
          const children = getAstChildren(frame.node, workBudget);
          stack.push({ node: frame.node, expanded: true, children });
          for (let index = children.length - 1; index >= 0; index -= 1) {
            const child = children[index];
            if (child !== undefined) {
              stack.push({ node: child, expanded: false });
            }
          }
          continue;
        }

        const children = frame.children ?? [];
        let isValid = frame.node.type === 'Literal' && children.length === 0 &&
          'value' in frame.node && typeof frame.node.value === 'string';
        let fragmentCount = isValid ? 1 : 0;
        let nodeCount = 1;

        if (frame.node.type === 'BinaryExpression' && 'operator' in frame.node &&
          frame.node.operator === '+' && children.length === 2) {
          isValid = true;
          for (const child of children) {
            workBudget.consume(1);
            const childAnalysis = analysisCache.get(child);
            if (childAnalysis === undefined) {
              isValid = false;
              continue;
            }

            isValid = isValid && childAnalysis.isValidStringConcatenation;
            fragmentCount += childAnalysis.fragmentCount;
            nodeCount += childAnalysis.nodeCount;
          }
        } else {
          for (const child of children) {
            workBudget.consume(1);
            const childAnalysis = analysisCache.get(child);
            if (childAnalysis !== undefined) {
              nodeCount += childAnalysis.nodeCount;
            }
          }
        }

        const nodeAnalysis: ConcatenationAnalysis = {
          isValidStringConcatenation: isValid,
          fragmentCount,
          nodeCount,
        };

        workBudget.consume(1);
        analysisCache.set(frame.node, nodeAnalysis);
        if (frame.node === root) {
          rootAnalysis = nodeAnalysis;
        }
      }

      return rootAnalysis ?? invalidNodeAnalysis();
    },
  };
}
