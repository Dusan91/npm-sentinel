import type { Node } from 'acorn';
import { OBFUSCATION_DETECTION_RULES } from './obfuscation-detection.rules.js';
import type {
  ObfuscationDetectionRule,
  ObfuscationSecurityFinding,
} from './obfuscation-detection.types.js';
import { walkAST } from '../scanners/ast-walker.js';
import { parseJavaScript } from '../scanners/javascript-parser.js';
import type { JavaScriptSourceType } from '../scanners/javascript-parser.js';
import { createObfuscationWorkBudget } from './obfuscation-work-budget.js';
import { createConcatenationAnalyzer } from './concatenation-analyzer.js';

export const MAX_OBFUSCATION_SOURCE_LENGTH = 1_048_576;
export const MAX_OBFUSCATION_RULES = 32;
export const MAX_RULE_INVOCATIONS = 1_000_000;
export const MAX_RAW_FINDINGS = 10_000;
export const MAX_FINDING_TEXT_LENGTH = 1_048_576;

interface ObfuscationFindingCandidate {
  readonly finding: ObfuscationSecurityFinding;
  readonly nodeStartOffset: number;
  readonly nodeEndOffset: number;
}

function deduplicateNestedConcatenationFindings(
  candidates: readonly ObfuscationFindingCandidate[],
): ObfuscationFindingCandidate[] {
  const concatenationCandidates = candidates
    .filter((candidate) => candidate.finding.ruleId === 'OBF-007')
    .sort((left, right) =>
      left.nodeStartOffset - right.nodeStartOffset ||
      right.nodeEndOffset - left.nodeEndOffset);
  const containedCandidates = new Set<ObfuscationFindingCandidate>();
  let outermostStartOffset: number | undefined;
  let furthestEndOffset: number | undefined;

  for (const candidate of concatenationCandidates) {
    const isStrictlyContained = outermostStartOffset !== undefined &&
      furthestEndOffset !== undefined &&
      outermostStartOffset <= candidate.nodeStartOffset &&
      furthestEndOffset >= candidate.nodeEndOffset &&
      (outermostStartOffset < candidate.nodeStartOffset ||
        furthestEndOffset > candidate.nodeEndOffset);

    if (isStrictlyContained) {
      containedCandidates.add(candidate);
      continue;
    }

    if (furthestEndOffset === undefined || candidate.nodeEndOffset > furthestEndOffset) {
      outermostStartOffset = candidate.nodeStartOffset;
      furthestEndOffset = candidate.nodeEndOffset;
    }
  }

  return candidates.filter((candidate) => !containedCandidates.has(candidate));
}

/**
 * Finds syntactic obfuscation indicators without executing or interpreting
 * the analyzed source. Findings describe patterns and do not prove malware.
 */
export function detectObfuscationIndicators(
  source: string,
  filePath: string,
  sourceType: JavaScriptSourceType = 'module',
  rules: readonly ObfuscationDetectionRule[] = OBFUSCATION_DETECTION_RULES,
): ObfuscationSecurityFinding[] {
  if (source.length > MAX_OBFUSCATION_SOURCE_LENGTH) {
    throw new Error(
      `Obfuscation source length exceeds the maximum of ${MAX_OBFUSCATION_SOURCE_LENGTH} UTF-16 code units.`,
    );
  }

  if (rules.length > MAX_OBFUSCATION_RULES) {
    throw new Error(`Obfuscation rule count exceeds the maximum of ${MAX_OBFUSCATION_RULES}.`);
  }

  const workBudget = createObfuscationWorkBudget();
  const concatenationAnalyzer = createConcatenationAnalyzer(workBudget);
  const ast = parseJavaScript(source, sourceType);
  const candidates: ObfuscationFindingCandidate[] = [];
  let ruleInvocationCount = 0;
  let rawFindingCount = 0;
  let findingTextLength = 0;

  walkAST(ast, (node: Node): void => {
    for (const rule of rules) {
      if (ruleInvocationCount >= MAX_RULE_INVOCATIONS) {
        throw new Error(`Obfuscation rule invocation count exceeds the maximum of ${MAX_RULE_INVOCATIONS}.`);
      }

      ruleInvocationCount += 1;
      const match = rule.match({ node, source, workBudget, concatenationAnalyzer });
      if (match === null) {
        continue;
      }

      if (rawFindingCount >= MAX_RAW_FINDINGS) {
        throw new Error(`Raw obfuscation finding count exceeds the maximum of ${MAX_RAW_FINDINGS}.`);
      }

      const candidateTextLength = match.matchedSource.length + match.evidence.length;
      if (candidateTextLength > MAX_FINDING_TEXT_LENGTH - findingTextLength) {
        throw new Error(
          `Cumulative obfuscation finding text length exceeds the maximum of ${MAX_FINDING_TEXT_LENGTH} UTF-16 code units.`,
        );
      }

      if (!Number.isInteger(node.start) || !Number.isInteger(node.end) ||
        node.start < 0 || node.end < node.start || node.end > source.length) {
        throw new Error(`Cannot create finding for ${rule.id}: AST node has an invalid source range.`);
      }

      const location = node.loc?.start;
      if (location === undefined || location === null ||
        typeof location.line !== 'number' || typeof location.column !== 'number') {
        throw new Error(`Cannot create finding for ${rule.id}: AST node has no valid source location.`);
      }

      rawFindingCount += 1;
      findingTextLength += candidateTextLength;
      candidates.push({
        finding: {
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
          matchedSource: match.matchedSource,
          evidence: match.evidence,
        },
        nodeStartOffset: node.start,
        nodeEndOffset: node.end,
      });
    }
  });

  return deduplicateNestedConcatenationFindings(candidates)
    .map((candidate) => candidate.finding);
}
