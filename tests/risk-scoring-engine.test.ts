import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCli } from '../src/cli.js';
import type { SecurityFinding } from '../src/detection/detection.types.js';
import type { JavaScriptSecurityFinding } from '../src/detection/javascript-detection.types.js';
import type { ObfuscationSecurityFinding } from '../src/detection/obfuscation-detection.types.js';
import { normalizeRiskFindings } from '../src/risk/risk-normalizer.js';
import { correlateRiskFindings } from '../src/risk/risk-correlation.js';
import { classifyRiskScore } from '../src/risk/risk-classifier.js';
import { assessRisk } from '../src/risk/risk-scoring-engine.js';
import * as riskScoringEngine from '../src/risk/risk-scoring-engine.js';
import type { RiskAssessmentInput, RiskFinding } from '../src/risk/risk.types.js';
import {
  MAX_RISK_CORRELATION_WORK,
  MAX_RISK_EXPLANATION_ITEMS,
  MAX_RISK_EXPLANATION_TEXT_LENGTH,
  MAX_RISK_FINDINGS,
  MAX_RISK_INPUT_TEXT_LENGTH,
  RISK_WEIGHTS,
} from '../src/risk/risk.weights.js';

const emptyInput = (): RiskAssessmentInput => ({
  lifecycleFindings: [],
  javascriptFindings: [],
  obfuscationFindings: [],
});

function lifecycleFinding(
  ruleId: 'NPM-001' | 'NPM-002' = 'NPM-001',
  overrides: Partial<SecurityFinding> = {},
): SecurityFinding {
  return {
    ruleId,
    name: '',
    description: '',
    category: 'network',
    severity: 'medium',
    lifecycleScript: 'preinstall',
    command: '',
    matchedText: '',
    ...overrides,
  };
}

function javascriptFinding(
  ruleId: 'JS-001' | 'JS-002' = 'JS-001',
  overrides: Partial<JavaScriptSecurityFinding> = {},
): JavaScriptSecurityFinding {
  return {
    ruleId,
    name: `JavaScript ${ruleId}`,
    description: `Synthetic ${ruleId} finding.`,
    category: 'execution',
    severity: 'high',
    filePath: 'src/sample.js',
    nodeType: ruleId === 'JS-001' ? 'CallExpression' : 'NewExpression',
    location: { line: 1, column: 0 },
    matchedSource: ruleId === 'JS-001' ? 'eval()' : 'new Function()',
    ...overrides,
  };
}

function obfuscationFinding(
  ruleId: 'OBF-001' | 'OBF-002' | 'OBF-003' | 'OBF-004' | 'OBF-005' | 'OBF-006' | 'OBF-007' | 'OBF-008' = 'OBF-001',
  overrides: Partial<ObfuscationSecurityFinding> = {},
): ObfuscationSecurityFinding {
  return {
    ruleId,
    name: `Obfuscation ${ruleId}`,
    description: `Synthetic ${ruleId} finding.`,
    category: 'obfuscation',
    severity: 'low',
    filePath: 'src/sample.js',
    nodeType: ruleId === 'OBF-001' || ruleId === 'OBF-004' ? 'Literal' : 'CallExpression',
    location: { line: 1, column: 0 },
    matchedSource: 'inert',
    evidence: `Synthetic ${ruleId} evidence.`,
    ...overrides,
  };
}

function assessmentInput(
  options: Partial<RiskAssessmentInput> = {},
): RiskAssessmentInput {
  return { ...emptyInput(), ...options };
}

function normalizedBase64Finding(
  ruleId: 'OBF-001' | 'OBF-004',
  line: number,
): RiskFinding {
  return {
    ruleId,
    name: '',
    description: '',
    severity: 'low',
    category: 'obfuscation',
    origin: 'obfuscation',
    filePath: 'f',
    nodeType: 'L',
    location: { line, column: 0 },
    matchedText: '',
    evidence: '',
  };
}

const originalExitCode = process.exitCode;
afterEach(() => {
  process.exitCode = originalExitCode;
  vi.restoreAllMocks();
});

async function captureCli(args: readonly string[]): Promise<{
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number | undefined;
}> {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const logSpy = vi.spyOn(console, 'log').mockImplementation((...values: unknown[]) => {
    stdout.push(values.map(String).join(' '));
  });
  const errorSpy = vi.spyOn(console, 'error').mockImplementation((...values: unknown[]) => {
    stderr.push(values.map(String).join(' '));
  });
  try {
    process.exitCode = undefined;
    await runCli(args);
    return {
      stdout: stdout.join('\n'),
      stderr: stderr.join('\n'),
      exitCode: process.exitCode,
    };
  } finally {
    logSpy.mockRestore();
    errorSpy.mockRestore();
  }
}

function withTemporaryDirectory(run: (directory: string) => Promise<void>): () => Promise<void> {
  return async () => {
    const directory = mkdtempSync(join(tmpdir(), 'npm-sentinel-risk-test-'));
    try {
      await run(directory);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  };
}

describe('risk weights and classification', () => {
  it('exports all eighteen immutable heuristic rule weights', () => {
    expect(RISK_WEIGHTS).toEqual({
      'NPM-001': 15,
      'NPM-002': 15,
      'JS-001': 25,
      'JS-002': 25,
      'OBF-001': 5,
      'OBF-002': 5,
      'OBF-003': 5,
      'OBF-004': 15,
      'OBF-005': 5,
      'OBF-006': 5,
      'OBF-007': 15,
      'OBF-008': 40,
      'DEP-001': 5,
      'DEP-002': 5,
      'DEP-003': 10,
      'DEP-004': 15,
      'DEP-005': 5,
      'DEP-006': 20,
      'DEP-007': 5,
      'DEP-008': 20,
      'INT-001': 70,
      'INT-002': 15,
      'INT-003': 15,
      'INT-004': 5,
      'INT-005': 30,
      'INT-006': 15,
    });
    expect(Object.isFrozen(RISK_WEIGHTS)).toBe(true);
  });

  it.each([
    [0, 'NONE'],
    [1, 'LOW'],
    [19, 'LOW'],
    [20, 'MEDIUM'],
    [39, 'MEDIUM'],
    [40, 'HIGH'],
    [69, 'HIGH'],
    [70, 'CRITICAL'],
    [100, 'CRITICAL'],
  ] as const)('classifies score %i as %s', (score, expected) => {
    expect(classifyRiskScore(score)).toBe(expected);
  });

  it.each([-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 101])(
    'rejects invalid classification input %s',
    (score) => expect(() => classifyRiskScore(score)).toThrow('Risk score must be a finite integer'),
  );

  it('returns zero score and NONE when there are no findings', () => {
    expect(assessRisk(emptyInput())).toMatchObject({
      originalFindingCount: 0,
      uniqueFindingCount: 0,
      rawWeightedScore: 0,
      deduplicationAdjustment: 0,
      correlationAdjustment: 0,
      adjustedScore: 0,
      finalScore: 0,
      riskLevel: 'NONE',
      ruleBreakdown: [],
      explanations: [],
    });
  });

  it('caps a score above 100 and reports CRITICAL', () => {
    const findings = Array.from({ length: 3 }, (_, index) => obfuscationFinding('OBF-008', {
      location: { line: index + 1, column: 0 },
    }));
    const result = assessRisk(assessmentInput({ obfuscationFindings: findings }));
    expect(result.rawWeightedScore).toBe(120);
    expect(result.adjustedScore).toBe(120);
    expect(result.finalScore).toBe(100);
    expect(result.riskLevel).toBe('CRITICAL');
  });
});

describe('risk finding normalization', () => {
  it('preserves lifecycle, JavaScript and obfuscation metadata without fabricating lifecycle location', () => {
    const lifecycle = lifecycleFinding('NPM-002', { lifecycleScript: 'install', command: 'wget inert' });
    const javascript = javascriptFinding('JS-002', {
      filePath: 'src/a.js',
      location: { line: 3, column: 4 },
      matchedSource: 'new Function()',
    });
    const obfuscation = obfuscationFinding('OBF-005', {
      filePath: 'src/b.js',
      location: { line: 8, column: 2 },
      evidence: 'atob marker',
    });
    const normalized = normalizeRiskFindings(assessmentInput({
      lifecycleFindings: [lifecycle],
      javascriptFindings: [javascript],
      obfuscationFindings: [obfuscation],
      lifecycleFilePath: 'package.json',
    }));

    expect(normalized).toEqual([
      {
        ruleId: 'NPM-002', name: '', description: '', severity: 'medium', category: 'network',
        origin: 'lifecycle', filePath: 'package.json', lifecycleScript: 'install',
        command: 'wget inert', matchedText: '',
      },
      {
        ruleId: 'JS-002', name: 'JavaScript JS-002', description: 'Synthetic JS-002 finding.',
        severity: 'high', category: 'execution', origin: 'javascript', filePath: 'src/a.js',
        nodeType: 'NewExpression', location: { line: 3, column: 4 }, matchedText: 'new Function()',
      },
      {
        ruleId: 'OBF-005', name: 'Obfuscation OBF-005', description: 'Synthetic OBF-005 finding.',
        severity: 'low', category: 'obfuscation', origin: 'obfuscation', filePath: 'src/b.js',
        nodeType: 'CallExpression', location: { line: 8, column: 2 }, matchedText: 'inert', evidence: 'atob marker',
      },
    ] satisfies RiskFinding[]);
    expect(Object.hasOwn(normalized[0] ?? {}, 'location')).toBe(false);
  });

  it('rejects an unknown rule ID explicitly', () => {
    const unknownFinding = {
      ...lifecycleFinding(),
      ruleId: 'UNKNOWN-001',
    };
    expect(() => normalizeRiskFindings(assessmentInput({ lifecycleFindings: [unknownFinding] })))
      .toThrow('Unknown risk rule ID: UNKNOWN-001.');
  });

  it('rejects invalid input structure and finding metadata', () => {
    expect(() => normalizeRiskFindings(null)).toThrow('must be an object');
    expect(() => normalizeRiskFindings({ lifecycleFindings: [] })).toThrow('must provide lifecycle');
    expect(() => normalizeRiskFindings({
      lifecycleFindings: [],
      javascriptFindings: [{ ...javascriptFinding('JS-001'), severity: 'unknown' }],
      obfuscationFindings: [],
    })).toThrow('invalid severity');
    expect(() => normalizeRiskFindings(assessmentInput({
      javascriptFindings: [javascriptFinding('JS-001', { location: { line: 0, column: -1 } })],
    }))).toThrow('source location');
  });

  it('rejects non-string rule IDs and missing required own properties', () => {
    const nonStringId = { ...lifecycleFinding(), ruleId: 7 };
    expect(() => normalizeRiskFindings({
      lifecycleFindings: [nonStringId], javascriptFindings: [], obfuscationFindings: [],
    }))
      .toThrow('Risk finding ruleId must be a string.');

    const missingCategory: Record<string, unknown> = { ...lifecycleFinding() };
    delete missingCategory.category;
    expect(() => normalizeRiskFindings({
      lifecycleFindings: [missingCategory], javascriptFindings: [], obfuscationFindings: [],
    }))
      .toThrow('missing required own property category');
  });

  it('rejects inherited finding properties', () => {
    const inheritedFinding: object = Object.create(lifecycleFinding());
    expect(() => normalizeRiskFindings({
      lifecycleFindings: [inheritedFinding], javascriptFindings: [], obfuscationFindings: [],
    })).toThrow('ordinary plain data record');
  });

  it('rejects accessor properties without invoking getters', () => {
    let getterCalls = 0;
    const finding = lifecycleFinding();
    Object.defineProperty(finding, 'name', {
      configurable: true,
      get: () => { getterCalls += 1; return 'unexpected'; },
    });
    expect(() => normalizeRiskFindings(assessmentInput({ lifecycleFindings: [finding] })))
      .toThrow('must be a data property');
    expect(getterCalls).toBe(0);
  });

  it('rejects nested source-location accessors without invoking getters', () => {
    let getterCalls = 0;
    const location = { line: 1, column: 0 };
    Object.defineProperty(location, 'line', {
      configurable: true,
      get: () => { getterCalls += 1; return 1; },
    });
    expect(() => normalizeRiskFindings(assessmentInput({
      javascriptFindings: [javascriptFinding('JS-001', { location })],
    }))).toThrow('must be a data property');
    expect(getterCalls).toBe(0);
  });

  it('rejects custom array iterators without invoking them', () => {
    let iteratorCalls = 0;
    const lifecycleFindings = [lifecycleFinding()];
    Object.defineProperty(lifecycleFindings, Symbol.iterator, {
      configurable: true,
      get: () => { iteratorCalls += 1; return Array.prototype[Symbol.iterator]; },
    });
    expect(() => normalizeRiskFindings(assessmentInput({ lifecycleFindings })))
      .toThrow('symbol properties');
    expect(iteratorCalls).toBe(0);
  });

  it('rejects accessor-backed and sparse array elements', () => {
    let getterCalls = 0;
    const accessorArray = [lifecycleFinding()];
    Object.defineProperty(accessorArray, '0', {
      configurable: true,
      get: () => { getterCalls += 1; return lifecycleFinding(); },
    });
    expect(() => normalizeRiskFindings(assessmentInput({ lifecycleFindings: accessorArray })))
      .toThrow('elements must be data properties');
    expect(getterCalls).toBe(0);

    const sparseArray: SecurityFinding[] = [];
    sparseArray.length = 1;
    expect(() => normalizeRiskFindings(assessmentInput({ lifecycleFindings: sparseArray })))
      .toThrow('sparse indices');
  });

  it.each(['', '   \t\n'])('rejects supplied file identity %j when it is blank', (filePath) => {
    expect(() => normalizeRiskFindings(assessmentInput({
      javascriptFindings: [javascriptFinding('JS-001', { filePath })],
    }))).toThrow('filePath must not be empty or whitespace-only');
    expect(() => normalizeRiskFindings(assessmentInput({
      lifecycleFindings: [lifecycleFinding()],
      lifecycleFilePath: filePath,
    }))).toThrow('lifecycle file path must not be empty or whitespace-only');
  });

  it('preserves valid file identity text without trimming or rewriting it', () => {
    const filePath = '  src/sample.js  ';
    const normalized = normalizeRiskFindings(assessmentInput({
      javascriptFindings: [javascriptFinding('JS-001', { filePath })],
    }));
    expect(normalized[0]?.filePath).toBe(filePath);
  });

  it('accepts exactly the input finding-count limit', () => {
    const finding = lifecycleFinding('NPM-001', { severity: 'low' });
    const lifecycleFindings = Array.from({ length: MAX_RISK_FINDINGS }, () => finding);
    const result = assessRisk(assessmentInput({ lifecycleFindings, lifecycleFilePath: 'f' }));
    expect(result.originalFindingCount).toBe(MAX_RISK_FINDINGS);
    expect(result.uniqueFindingCount).toBe(1);
  });

  it('rejects a finding count beyond its limit before processing findings', () => {
    const finding = lifecycleFinding();
    const lifecycleFindings = Array.from({ length: MAX_RISK_FINDINGS + 1 }, () => finding);
    expect(() => assessRisk(assessmentInput({ lifecycleFindings })))
      .toThrow(`Risk finding count exceeds the maximum of ${MAX_RISK_FINDINGS}.`);
  });

  it('accepts exactly the cumulative input text limit', () => {
    const fixedTextLength = 'NPM-001'.length + 'medium'.length + 'network'.length + 'preinstall'.length;
    const finding = lifecycleFinding('NPM-001', {
      command: 'x'.repeat(MAX_RISK_INPUT_TEXT_LENGTH - fixedTextLength),
    });
    expect(assessRisk(assessmentInput({ lifecycleFindings: [finding] })).originalFindingCount).toBe(1);
  });

  it('rejects cumulative input text beyond the limit', () => {
    const fixedTextLength = 'NPM-001'.length + 'medium'.length + 'network'.length + 'preinstall'.length;
    const finding = lifecycleFinding('NPM-001', {
      command: 'x'.repeat(MAX_RISK_INPUT_TEXT_LENGTH - fixedTextLength + 1),
    });
    expect(() => assessRisk(assessmentInput({ lifecycleFindings: [finding] })))
      .toThrow(`Risk input text exceeds the maximum of ${MAX_RISK_INPUT_TEXT_LENGTH}`);
  });
});

describe('risk deduplication and correlation', () => {
  it('deduplicates exact repeated finding identities and applies a negative adjustment', () => {
    const duplicate = javascriptFinding('JS-001');
    const result = assessRisk(assessmentInput({ javascriptFindings: [duplicate, duplicate] }));
    expect(result).toMatchObject({
      originalFindingCount: 2,
      uniqueFindingCount: 1,
      rawWeightedScore: 50,
      deduplicationAdjustment: -25,
      correlationAdjustment: 0,
      adjustedScore: 25,
      finalScore: 25,
      riskLevel: 'MEDIUM',
    });
    expect(result.explanations[0]).toMatchObject({ kind: 'deduplication', ruleIds: ['JS-001'], groupCount: 1 });
  });

  it('keeps repeated rule findings at distinct source locations', () => {
    const first = javascriptFinding('JS-001', { location: { line: 1, column: 0 } });
    const second = javascriptFinding('JS-001', { location: { line: 2, column: 0 } });
    const result = assessRisk(assessmentInput({ javascriptFindings: [first, second] }));
    expect(result.uniqueFindingCount).toBe(2);
    expect(result.deduplicationAdjustment).toBe(0);
    expect(result.rawWeightedScore).toBe(50);
  });

  it('correlates OBF-001 and OBF-004 only at the same file location', () => {
    const result = assessRisk(assessmentInput({
      obfuscationFindings: [
        obfuscationFinding('OBF-001', { matchedSource: "'inert'" }),
        obfuscationFinding('OBF-004', { matchedSource: "'inert'" }),
      ],
    }));
    expect(result).toMatchObject({
      originalFindingCount: 2,
      rawWeightedScore: 20,
      deduplicationAdjustment: 0,
      correlationAdjustment: -5,
      adjustedScore: 15,
      finalScore: 15,
      riskLevel: 'LOW',
    });
  });

  it('does not correlate unrelated findings in the same file at different locations', () => {
    const result = assessRisk(assessmentInput({
      obfuscationFindings: [
        obfuscationFinding('OBF-001', { location: { line: 1, column: 0 } }),
        obfuscationFinding('OBF-004', { location: { line: 2, column: 0 } }),
      ],
    }));
    expect(result.correlationAdjustment).toBe(0);
    expect(result.rawWeightedScore).toBe(20);
  });

  it('does not correlate matching locations across different files', () => {
    const result = assessRisk(assessmentInput({
      obfuscationFindings: [
        obfuscationFinding('OBF-001', { filePath: 'a.js' }),
        obfuscationFinding('OBF-004', { filePath: 'b.js' }),
      ],
    }));
    expect(result.correlationAdjustment).toBe(0);
    expect(result.adjustedScore).toBe(20);
  });

  it('does not correlate unrelated rules at the same source location', () => {
    const result = assessRisk(assessmentInput({
      javascriptFindings: [javascriptFinding('JS-001')],
      obfuscationFindings: [obfuscationFinding('OBF-002')],
    }));
    expect(result.correlationAdjustment).toBe(0);
    expect(result.rawWeightedScore).toBe(30);
  });

  it('does not correlate or deduplicate findings when source identity is unavailable', () => {
    const missingIdentity: RiskFinding = {
      ruleId: 'OBF-001', name: '', description: '', severity: 'low', category: 'obfuscation',
      origin: 'obfuscation', nodeType: 'Literal', location: { line: 1, column: 0 },
      matchedText: '', evidence: '',
    };
    const missingIdentityLarge: RiskFinding = {
      ...missingIdentity,
      ruleId: 'OBF-004',
    };
    expect(correlateRiskFindings([missingIdentity, missingIdentityLarge]).adjustment).toBe(0);

    const repeatedLifecycle = lifecycleFinding();
    const result = assessRisk(assessmentInput({
      lifecycleFindings: [repeatedLifecycle, repeatedLifecycle],
    }));
    expect(result).toMatchObject({
      originalFindingCount: 2,
      uniqueFindingCount: 2,
      rawWeightedScore: 30,
      deduplicationAdjustment: 0,
      correlationAdjustment: 0,
    });
  });

  it('correlates same-node OBF-008 with JS-001 and keeps a distinct OBF-005 independent', () => {
    const result = assessRisk(assessmentInput({
      javascriptFindings: [javascriptFinding('JS-001')],
      obfuscationFindings: [
        obfuscationFinding('OBF-008'),
        obfuscationFinding('OBF-005', { location: { line: 1, column: 5 } }),
      ],
    }));
    expect(result).toMatchObject({
      rawWeightedScore: 70,
      correlationAdjustment: -25,
      adjustedScore: 45,
      finalScore: 45,
      riskLevel: 'HIGH',
    });
    expect(result.explanations.some((entry) => entry.kind === 'correlation' &&
      entry.ruleIds.includes('OBF-008') && entry.ruleIds.includes('JS-001'))).toBe(true);
    expect(result.explanations.find((entry) => entry.kind === 'correlation')?.ruleIds)
      .toEqual(['JS-001', 'OBF-008']);
  });

  it('correlates OBF-008 with JS-002 only at the same file location', () => {
    const sameLocation = assessRisk(assessmentInput({
      javascriptFindings: [javascriptFinding('JS-002')],
      obfuscationFindings: [obfuscationFinding('OBF-008')],
    }));
    const differentLocation = assessRisk(assessmentInput({
      javascriptFindings: [javascriptFinding('JS-002', { location: { line: 1, column: 8 } })],
      obfuscationFindings: [obfuscationFinding('OBF-008')],
    }));
    expect(sameLocation.correlationAdjustment).toBe(-25);
    expect(sameLocation.explanations.find((entry) => entry.kind === 'correlation')?.ruleIds)
      .toEqual(['JS-002', 'OBF-008']);
    expect(differentLocation.correlationAdjustment).toBe(0);
  });

  it('does not infer a dynamic relationship from identical text at different locations', () => {
    const result = assessRisk(assessmentInput({
      javascriptFindings: [javascriptFinding('JS-001', { matchedSource: 'eval(atob())' })],
      obfuscationFindings: [obfuscationFinding('OBF-008', {
        location: { line: 2, column: 0 },
        matchedSource: 'eval(atob())',
      })],
    }));
    expect(result.correlationAdjustment).toBe(0);
    expect(result.rawWeightedScore).toBe(65);
  });

  it('does not infer OBF-005 correlation from matching text alone', () => {
    const result = assessRisk(assessmentInput({
      obfuscationFindings: [
        obfuscationFinding('OBF-005', { matchedSource: 'atob(inert)', location: { line: 1, column: 5 } }),
        obfuscationFinding('OBF-008', { matchedSource: 'eval(atob(inert))' }),
      ],
    }));
    expect(result.correlationAdjustment).toBe(0);
    expect(result.rawWeightedScore).toBe(45);
  });

  it('produces identical assessments regardless of input finding order', () => {
    const first = obfuscationFinding('OBF-001');
    const second = obfuscationFinding('OBF-004');
    const third = javascriptFinding('JS-001');
    const fourth = obfuscationFinding('OBF-008');
    const forward = assessRisk(assessmentInput({
      javascriptFindings: [third],
      obfuscationFindings: [first, second, fourth],
    }));
    const reversed = assessRisk(assessmentInput({
      javascriptFindings: [third],
      obfuscationFindings: [fourth, second, first],
    }));
    expect(reversed).toEqual(forward);
  });

  it('does not mutate any supplied finding objects or arrays', () => {
    const lifecycle = lifecycleFinding('NPM-001', { command: 'curl inert' });
    const javascript = javascriptFinding('JS-001');
    const obfuscation = obfuscationFinding('OBF-008');
    const lifecycleFindings = [lifecycle];
    const javascriptFindings = [javascript];
    const obfuscationFindings = [obfuscation];
    const originalValues = structuredClone({ lifecycle, javascript, obfuscation });
    const input = { lifecycleFindings, javascriptFindings, obfuscationFindings };

    assessRisk(input);

    expect(input.lifecycleFindings[0]).toBe(lifecycle);
    expect(input.javascriptFindings[0]).toBe(javascript);
    expect(input.obfuscationFindings[0]).toBe(obfuscation);
    expect({ lifecycle, javascript, obfuscation }).toEqual(originalValues);
  });

  it('keeps explanation output within explicit limits', () => {
    const result = assessRisk(assessmentInput({
      obfuscationFindings: [obfuscationFinding('OBF-001'), obfuscationFinding('OBF-004')],
    }));
    expect(result.explanations.length).toBeLessThanOrEqual(MAX_RISK_EXPLANATION_ITEMS);
    expect(result.explanations.reduce((sum, entry) => sum + entry.explanation.length, 0))
      .toBeLessThanOrEqual(MAX_RISK_EXPLANATION_TEXT_LENGTH);
    expect(MAX_RISK_CORRELATION_WORK).toBe(1_000_000);
  });

  it('accepts exactly the correlation work budget for paired location groups', () => {
    const findings: RiskFinding[] = [];
    for (let line = 1; line <= MAX_RISK_CORRELATION_WORK / 8; line += 1) {
      findings.push(normalizedBase64Finding('OBF-001', line));
      findings.push(normalizedBase64Finding('OBF-004', line));
    }
    expect(correlateRiskFindings(findings).adjustment).toBe(-625_000);
  });

  it('rejects correlation work beyond its configured budget', () => {
    const findings: RiskFinding[] = [];
    for (let line = 1; line <= MAX_RISK_CORRELATION_WORK / 8 + 1; line += 1) {
      findings.push(normalizedBase64Finding('OBF-001', line));
      findings.push(normalizedBase64Finding('OBF-004', line));
    }
    expect(() => correlateRiskFindings(findings)).toThrow(
      `Risk correlation work exceeds the maximum of ${MAX_RISK_CORRELATION_WORK}.`,
    );
  });
});

describe('risk assessment CLI integration', () => {
  it('prints package lifecycle findings and a risk assessment without running scripts', withTemporaryDirectory(async (directory) => {
    const packagePath = join(directory, 'package.json');
    const markerPath = join(directory, 'lifecycle-marker');
    const command = `echo curl && node -e "require('node:fs').writeFileSync('${markerPath}', 'ran')"`;
    writeFileSync(packagePath, JSON.stringify({ scripts: { postinstall: command } }));
    const result = await captureCli([packagePath]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('NPM SENTINEL v1.1.0');
    expect(result.stdout).toContain('SECURITY FINDINGS');
    expect(result.stdout).toContain('RISK ASSESSMENT');
    expect(result.stdout).toContain('Risk score: 15/100');
    expect(result.stdout).toContain('Risk level: LOW');
    expect(result.stdout).toContain('Malware verdict: Unknown');
    expect(existsSync(markerPath)).toBe(false);
  }));

  it('prints JavaScript and obfuscation findings with the combined risk assessment', withTemporaryDirectory(async (directory) => {
    const sourcePath = join(directory, 'sample.js');
    writeFileSync(sourcePath, "eval(atob('inert'));\n");
    const result = await captureCli(['--js', sourcePath]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('NPM SENTINEL v1.1.0');
    expect(result.stdout).toContain('JAVASCRIPT SECURITY FINDINGS');
    expect(result.stdout).toContain('OBFUSCATION SECURITY FINDINGS');
    expect(result.stdout).toContain('RISK ASSESSMENT');
    expect(result.stdout).toContain('Risk score: 45/100');
    expect(result.stdout).toContain('Risk level: HIGH');
    expect(result.stdout).toContain('Malware verdict: Unknown');
  }));

  it('sanitizes terminal controls in matched source and file path', withTemporaryDirectory(async (directory) => {
    const sourcePath = join(directory, 'escape-\u001b[31m.js');
    writeFileSync(sourcePath, `const value = '\\x41\\x42\\x43\u001b[31m';`);
    const result = await captureCli(['--js', sourcePath]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).not.toContain('\u001b');
    expect(result.stdout).toContain('\ufffd[31m');
  }));

  it('does not print a partial report when risk assessment fails', withTemporaryDirectory(async (directory) => {
    const packagePath = join(directory, 'large-script-package.json');
    const command = `curl ${'x'.repeat(MAX_RISK_INPUT_TEXT_LENGTH)}`;
    writeFileSync(packagePath, JSON.stringify({ scripts: { postinstall: command } }));
    const result = await captureCli([packagePath]);
    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain('Risk input text exceeds the maximum');
    expect(result.stdout).not.toContain('SECURITY FINDINGS');
    expect(result.stdout).not.toContain('RISK ASSESSMENT');
  }));

  it('does not print a partial JavaScript report when risk assessment fails', withTemporaryDirectory(async (directory) => {
    const sourcePath = join(directory, 'sample.js');
    writeFileSync(sourcePath, 'const harmless = 1;');
    vi.spyOn(riskScoringEngine, 'assessRisk').mockImplementationOnce(() => {
      throw new Error('Synthetic risk assessment failure.');
    });

    const result = await captureCli(['--js', sourcePath]);
    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain('Synthetic risk assessment failure.');
    expect(result.stdout).not.toContain('JAVASCRIPT SECURITY FINDINGS');
    expect(result.stdout).not.toContain('OBFUSCATION SECURITY FINDINGS');
    expect(result.stdout).not.toContain('RISK ASSESSMENT');
  }));

  it('sanitizes terminal controls in risk explanations', withTemporaryDirectory(async (directory) => {
    const sourcePath = join(directory, 'sample.js');
    writeFileSync(sourcePath, 'const harmless = 1;');
    const safeAssessment = assessRisk(emptyInput());
    vi.spyOn(riskScoringEngine, 'assessRisk').mockReturnValueOnce({
      ...safeAssessment,
      explanations: [{
        kind: 'correlation',
        ruleIds: ['OBF-001', 'OBF-004'],
        groupCount: 1,
        findingCount: 2,
        scoreAdjustment: -5,
        explanation: 'synthetic\u001b[31m explanation',
      }],
    });

    const result = await captureCli(['--js', sourcePath]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).not.toContain('\u001b');
    expect(result.stdout).toContain('synthetic\ufffd[31m explanation');
  }));

  it('does not execute analyzed JavaScript or create its marker file', withTemporaryDirectory(async (directory) => {
    const sourcePath = join(directory, 'marker.js');
    const markerPath = join(directory, 'marker-created');
    writeFileSync(sourcePath,
      `import { writeFileSync } from 'node:fs';\nwriteFileSync(${JSON.stringify(markerPath)}, 'ran');\n`);
    const result = await captureCli(['--js', sourcePath]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('RISK ASSESSMENT');
    expect(existsSync(markerPath)).toBe(false);
  }));
});
