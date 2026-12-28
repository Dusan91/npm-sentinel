import { analyzeBase64 } from '../scanners/base64-analyzer.js';
import type { Node } from 'acorn';
import type {
  ObfuscationDetectionContext,
  ObfuscationDetectionRule,
} from './obfuscation-detection.types.js';
import type { ObfuscationWorkBudget } from './obfuscation-work-budget.js';
import type { ConcatenationAnalyzer } from './concatenation-analyzer.js';

export const MIN_HEX_ESCAPE_COUNT = 3;
export const MIN_UNICODE_ESCAPE_COUNT = 3;
export const MIN_STRING_CONCATENATION_FRAGMENTS = 5;
export const MAX_CONCATENATION_NODES = 10_000;

function isHexadecimalDigit(character: string | undefined): boolean {
  return character !== undefined && /^[0-9A-Fa-f]$/.test(character);
}

function countHexadecimalEscapes(source: string): number {
  let count = 0;
  let index = 0;

  while (index < source.length) {
    if (source[index] !== '\\') {
      index += 1;
      continue;
    }

    let backslashEnd = index;
    while (backslashEnd < source.length && source[backslashEnd] === '\\') {
      backslashEnd += 1;
    }

    const backslashCount = backslashEnd - index;
    if (backslashCount % 2 === 1 && source[backslashEnd] === 'x' &&
      isHexadecimalDigit(source[backslashEnd + 1]) &&
      isHexadecimalDigit(source[backslashEnd + 2])) {
      count += 1;
      index = backslashEnd + 3;
    } else {
      index = backslashEnd;
    }
  }

  return count;
}

function countUnicodeEscapes(source: string): number {
  let count = 0;
  let index = 0;

  while (index < source.length) {
    if (source[index] !== '\\') {
      index += 1;
      continue;
    }

    let backslashEnd = index;
    while (backslashEnd < source.length && source[backslashEnd] === '\\') {
      backslashEnd += 1;
    }

    const backslashCount = backslashEnd - index;
    if (backslashCount % 2 !== 1 || source[backslashEnd] !== 'u') {
      index = backslashEnd;
      continue;
    }

    const escapeStart = backslashEnd + 1;
    if (source[escapeStart] === '{') {
      let digitIndex = escapeStart + 1;
      let digitCount = 0;
      let codePoint = 0;

      while (digitIndex < source.length && isHexadecimalDigit(source[digitIndex])) {
        const character = source[digitIndex];
        if (character === undefined) {
          break;
        }

        const characterCode = character.charCodeAt(0);
        let digitValue: number;
        if (characterCode >= 48 && characterCode <= 57) {
          digitValue = characterCode - 48;
        } else if (characterCode >= 65 && characterCode <= 70) {
          digitValue = characterCode - 55;
        } else {
          digitValue = characterCode - 87;
        }

        codePoint = Math.min(0x110000, codePoint * 16 + digitValue);
        digitCount += 1;
        digitIndex += 1;
      }

      if (digitCount > 0 && source[digitIndex] === '}' && codePoint <= 0x10ffff) {
        count += 1;
        index = digitIndex + 1;
      } else {
        index = backslashEnd;
      }
      continue;
    }

    let isStandardUnicodeEscape = true;
    for (let offset = 0; offset < 4; offset += 1) {
      if (!isHexadecimalDigit(source[escapeStart + offset])) {
        isStandardUnicodeEscape = false;
        break;
      }
    }

    if (isStandardUnicodeEscape) {
      count += 1;
      index = escapeStart + 4;
    } else {
      index = backslashEnd;
    }
  }

  return count;
}

function isIdentifierNamed(value: unknown, expectedName: string): boolean {
  return typeof value === 'object' && value !== null &&
    'type' in value && value.type === 'Identifier' &&
    'name' in value && value.name === expectedName;
}

function isStringLiteral(value: unknown, expectedValue: string): boolean {
  return typeof value === 'object' && value !== null &&
    'type' in value && value.type === 'Literal' &&
    'value' in value && typeof value.value === 'string' && value.value === expectedValue;
}

function isBase64EncodingLiteral(value: unknown): boolean {
  return typeof value === 'object' && value !== null &&
    'type' in value && value.type === 'Literal' &&
    'value' in value && typeof value.value === 'string' &&
    value.value.toLowerCase() === 'base64';
}

function isBase64BufferFromCall(node: unknown): boolean {
  if (typeof node !== 'object' || node === null || !('type' in node) ||
    node.type !== 'CallExpression' || !('callee' in node)) {
    return false;
  }

  const callee = node.callee;
  if (typeof callee !== 'object' || callee === null ||
    !('type' in callee) || callee.type !== 'MemberExpression' ||
    !('object' in callee) || !isIdentifierNamed(callee.object, 'Buffer') ||
    !('computed' in callee) || typeof callee.computed !== 'boolean' ||
    !('property' in callee) || !('arguments' in node) || !Array.isArray(node.arguments)) {
    return false;
  }

  const propertyMatches = callee.computed
    ? isStringLiteral(callee.property, 'from')
    : isIdentifierNamed(callee.property, 'from');
  if (!propertyMatches || node.arguments.length < 2) {
    return false;
  }

  const encodingArgument: unknown = node.arguments[1];
  return isBase64EncodingLiteral(encodingArgument);
}

function isAtobCall(node: unknown): boolean {
  if (typeof node !== 'object' || node === null || !('type' in node) ||
    node.type !== 'CallExpression' || !('callee' in node) || !('arguments' in node)) {
    return false;
  }

  return isIdentifierNamed(node.callee, 'atob') &&
    Array.isArray(node.arguments) && node.arguments.length >= 1;
}

function isFromCharCodeCall(node: Node): boolean {
  if (node.type !== 'CallExpression' || !('callee' in node) || !('arguments' in node)) {
    return false;
  }

  const callee = node.callee;
  if (typeof callee !== 'object' || callee === null ||
    !('type' in callee) || callee.type !== 'MemberExpression' ||
    !('object' in callee) || !isIdentifierNamed(callee.object, 'String') ||
    !('computed' in callee) || typeof callee.computed !== 'boolean' ||
    !('property' in callee) || !Array.isArray(node.arguments) || node.arguments.length < 1) {
    return false;
  }

  return callee.computed
    ? isStringLiteral(callee.property, 'fromCharCode')
    : isIdentifierNamed(callee.property, 'fromCharCode');
}

function countStringConcatenationFragments(
  node: Node,
  workBudget?: ObfuscationWorkBudget,
): number | null {
  const stack: unknown[] = [node];
  const seen = new WeakSet<object>();
  let inspectedNodeCount = 0;
  let fragmentCount = 0;

  while (stack.length > 0) {
    workBudget?.consume(1);
    const current: unknown = stack.pop();
    inspectedNodeCount += 1;
    if (inspectedNodeCount > MAX_CONCATENATION_NODES ||
      typeof current !== 'object' || current === null || seen.has(current)) {
      return null;
    }

    seen.add(current);
    if (!('type' in current)) {
      return null;
    }

    if (current.type === 'BinaryExpression') {
      if (!('operator' in current) || current.operator !== '+' ||
        !('left' in current) || !('right' in current)) {
        return null;
      }

      stack.push(current.right, current.left);
      continue;
    }

    if (current.type === 'Literal' && 'value' in current && typeof current.value === 'string') {
      fragmentCount += 1;
      continue;
    }

    return null;
  }

  return fragmentCount;
}

function hasEnoughStringConcatenationFragments(
  node: Node,
  context: ObfuscationDetectionContext,
): number | null {
  const analyzer: ConcatenationAnalyzer | undefined = context.concatenationAnalyzer;
  if (analyzer === undefined) {
    return countStringConcatenationFragments(node, context.workBudget);
  }

  const analysis = analyzer.analyze(node);
  if (!analysis.isValidStringConcatenation || analysis.nodeCount > MAX_CONCATENATION_NODES) {
    return null;
  }

  return analysis.fragmentCount;
}

function hasDirectBase64DecodeArgument(node: Node): boolean {
  if (node.type === 'CallExpression' && 'callee' in node && 'arguments' in node &&
    isIdentifierNamed(node.callee, 'eval') && Array.isArray(node.arguments) &&
    node.arguments.length >= 1) {
    const firstArgument: unknown = node.arguments[0];
    return isBase64BufferFromCall(firstArgument) || isAtobCall(firstArgument);
  }

  if (node.type === 'NewExpression' && 'callee' in node && 'arguments' in node &&
    isIdentifierNamed(node.callee, 'Function') && Array.isArray(node.arguments) &&
    node.arguments.length >= 1) {
    const bodyArgument: unknown = node.arguments[node.arguments.length - 1];
    return isBase64BufferFromCall(bodyArgument) || isAtobCall(bodyArgument);
  }

  return false;
}

const potentialBase64StringRule: ObfuscationDetectionRule = {
  id: 'OBF-001',
  name: 'Potential Base64 string',
  description: 'JavaScript string literal matches the canonical Base64 format.',
  category: 'obfuscation',
  severity: 'low',
  match: (context: ObfuscationDetectionContext) => {
    const { node, source } = context;
    if (node.type !== 'Literal' || !('value' in node)) {
      return null;
    }

    const value = node.value;
    if (typeof value !== 'string') {
      return null;
    }

    const analysis = analyzeBase64(value);
    if (!analysis.isBase64) {
      return null;
    }

    return {
      matchedSource: source.slice(node.start, node.end),
      evidence: `Canonical Base64 candidate: ${analysis.encodedLength} encoded characters, ${analysis.decodedByteLength} decoded bytes.`,
    };
  },
};

const potentialHexEscapeObfuscationRule: ObfuscationDetectionRule = {
  id: 'OBF-002',
  name: 'Potential hex escape obfuscation',
  description: 'JavaScript string literal contains multiple hexadecimal escape sequences.',
  category: 'obfuscation',
  severity: 'low',
  match: (context: ObfuscationDetectionContext) => {
    const { node, source } = context;
    if (node.type !== 'Literal' || !('value' in node) || typeof node.value !== 'string') {
      return null;
    }

    const matchedSource = source.slice(node.start, node.end);
    const count = countHexadecimalEscapes(matchedSource);
    if (count < MIN_HEX_ESCAPE_COUNT) {
      return null;
    }

    return {
      matchedSource,
      evidence: `Hexadecimal escape sequences detected: ${count}.`,
    };
  },
};

const potentialUnicodeEscapeObfuscationRule: ObfuscationDetectionRule = {
  id: 'OBF-003',
  name: 'Potential Unicode escape obfuscation',
  description: 'JavaScript string literal contains multiple Unicode escape sequences.',
  category: 'obfuscation',
  severity: 'low',
  match: (context: ObfuscationDetectionContext) => {
    const { node, source } = context;
    if (node.type !== 'Literal' || !('value' in node) || typeof node.value !== 'string') {
      return null;
    }

    const matchedSource = source.slice(node.start, node.end);
    const count = countUnicodeEscapes(matchedSource);
    if (count < MIN_UNICODE_ESCAPE_COUNT) {
      return null;
    }

    return {
      matchedSource,
      evidence: `Unicode escape sequences detected: ${count}.`,
    };
  },
};

const potentialLargeBase64StringRule: ObfuscationDetectionRule = {
  id: 'OBF-004',
  name: 'Potential large Base64 string',
  description: 'JavaScript string literal contains a large canonical Base64 candidate.',
  category: 'obfuscation',
  severity: 'medium',
  match: (context: ObfuscationDetectionContext) => {
    const { node, source } = context;
    if (node.type !== 'Literal' || !('value' in node) || typeof node.value !== 'string') {
      return null;
    }

    const analysis = analyzeBase64(node.value);
    if (!analysis.isBase64 || !analysis.isLarge) {
      return null;
    }

    return {
      matchedSource: source.slice(node.start, node.end),
      evidence: `Large canonical Base64 candidate: ${analysis.encodedLength} encoded characters, ${analysis.decodedByteLength} decoded bytes.`,
    };
  },
};

const potentialBase64DecodingOperationRule: ObfuscationDetectionRule = {
  id: 'OBF-005',
  name: 'Potential Base64 decoding operation',
  description: 'JavaScript contains a potential Base64 decoding operation.',
  category: 'obfuscation',
  severity: 'low',
  match: (context: ObfuscationDetectionContext) => {
    const { node, source } = context;
    const isBufferFromCall = isBase64BufferFromCall(node);
    const isAtob = isAtobCall(node);
    if (!isBufferFromCall && !isAtob) {
      return null;
    }

    const evidence = isAtob
      ? 'Potential Base64 decoding operation: atob().'
      : 'Potential Base64 decoding operation: Buffer.from().';

    return {
      matchedSource: source.slice(node.start, node.end),
      evidence,
    };
  },
};

const potentialCharacterCodeObfuscationRule: ObfuscationDetectionRule = {
  id: 'OBF-006',
  name: 'Potential character code obfuscation',
  description: 'JavaScript contains a potential character code obfuscation operation using String.fromCharCode.',
  category: 'obfuscation',
  severity: 'low',
  match: (context: ObfuscationDetectionContext) => {
    const { node, source } = context;
    if (!isFromCharCodeCall(node)) {
      return null;
    }

    return {
      matchedSource: source.slice(node.start, node.end),
      evidence: 'Potential character code obfuscation operation: String.fromCharCode().',
    };
  },
};

const potentialExcessiveStringConcatenationRule: ObfuscationDetectionRule = {
  id: 'OBF-007',
  name: 'Potential excessive string concatenation',
  description: 'JavaScript contains a concatenation expression with multiple string literal fragments.',
  category: 'obfuscation',
  severity: 'medium',
  match: (context: ObfuscationDetectionContext) => {
    const { node, source } = context;
    if (node.type !== 'BinaryExpression' || !('operator' in node) || node.operator !== '+') {
      return null;
    }

    const fragmentCount = hasEnoughStringConcatenationFragments(node, context);
    if (fragmentCount === null || fragmentCount < MIN_STRING_CONCATENATION_FRAGMENTS) {
      return null;
    }

    return {
      matchedSource: source.slice(node.start, node.end),
      evidence: `String concatenation fragments detected: ${fragmentCount}.`,
    };
  },
};

const potentialEncodedContentExecutionRule: ObfuscationDetectionRule = {
  id: 'OBF-008',
  name: 'Potential encoded content execution',
  description: 'JavaScript contains a direct syntactic relationship between a potential Base64 decoding operation and dynamic code execution.',
  category: 'obfuscation',
  severity: 'high',
  match: (context: ObfuscationDetectionContext) => {
    const { node, source } = context;
    if (!hasDirectBase64DecodeArgument(node)) {
      return null;
    }

    return {
      matchedSource: source.slice(node.start, node.end),
      evidence: 'Potential Base64 decoding operation directly associated with dynamic code execution.',
    };
  },
};

export const OBFUSCATION_DETECTION_RULES: readonly ObfuscationDetectionRule[] = [
  potentialBase64StringRule,
  potentialHexEscapeObfuscationRule,
  potentialUnicodeEscapeObfuscationRule,
  potentialLargeBase64StringRule,
  potentialBase64DecodingOperationRule,
  potentialCharacterCodeObfuscationRule,
  potentialExcessiveStringConcatenationRule,
  potentialEncodedContentExecutionRule,
];
