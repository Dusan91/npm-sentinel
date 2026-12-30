import { mkdtemp, open, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { baseFindingFingerprint, threatFingerprint } from './fingerprints.js';
import { renderHtmlReport } from './html-reporter.js';
import { renderJsonReport, parseJsonReport } from './json-reporter.js';
import { renderMarkdownReport } from './markdown-reporter.js';
import { REMEDIATION_CATALOG } from './remediation-catalog.js';
import { compareReports } from './report-comparison.js';
import { validateCanonicalReport } from './report-validation.js';
import { readReportFile, writeReportFile } from './secure-report-writer.js';
import { renderSarifReport } from './sarif-reporter.js';
import { assertProjectedReportBytes, stableJson } from './stable-json.js';
import { REPORT_RULE_REGISTRY, REPORT_RULE_SET_ID } from './rule-registry.js';
import { MAX_IMPORTED_REPORT_BYTES, MAX_REDACTION_WORK, MAX_REPORT_TEXT_CODE_UNITS, MAX_REPORT_MODEL_CODE_UNITS, MAX_SERIALIZED_REPORT_BYTES, MAX_FINGERPRINT_CODE_UNITS } from './report-limits.js';
import type { CanonicalReport } from './report.types.js';
import { buildModeCanonicalReport } from './mode-report-builder.js';
import { assessRisk } from '../risk/risk-scoring-engine.js';

function report(): CanonicalReport {
  return {
    schemaVersion: '1.2.0', tool: { name: 'NPM Sentinel', version: '1.0.0' }, reportIdentity: `report-v2:${'a'.repeat(64)}`,
    analysisMode: 'supply-chain-threats', scope: { packageIdentity: 'demo@1.0.0', completeness: 'complete', reasons: [], configurationIdentity: `scope-v2:${'d'.repeat(64)}`, contentIdentity: `content-v2:${'e'.repeat(64)}`, availableAnalyzers: ['dependency','integrity','lifecycle','threatCorrelation'], ruleSetIdentity: REPORT_RULE_SET_ID },
    packageIdentities: { claimed: 'demo@1.0.0', observed: 'demo@1.0.0', identityConsistency: 'consistent', installedInstances: [] }, analyzedInputs: ['package.json'],
    baseFindings: [], dependencyReachability: { available: false, sourceObservations: [], unavailableReason: 'No lockfile.' },
    integrity: { status: 'not-analyzed', findingCount: 0, results: [], limitation: 'Not supplied.' },
    analysisAvailability: { lifecycle: 'analyzed', javascript: 'not-analyzed', obfuscation: 'not-analyzed', dependencies: 'analyzed', dependencyReachability: 'unavailable', integrity: 'not-analyzed', threatCorrelation: 'analyzed' },
    lifecycleObservations: { status: 'analyzed', scripts: [] }, javascriptSources: [], dependencyDeclarations: { status: 'analyzed', items: [] },
    dependencyGraph: { status: 'unavailable', nodeCount: null, edgeCount: null, unresolvedCount: null, reachableCount: null, unreachableCount: null, records: [], edges: [] }, threats: [], unverifiedRelationships: [],
    riskAssessment: { originalFindingCount: 0, uniqueFindingCount: 0, rawWeightedScore: 0, deduplicationAdjustment: 0,
      correlationAdjustment: 0, adjustedScore: 0, finalScore: 0, riskLevel: 'NONE', ruleBreakdown: [], explanations: [] },
    riskScoreStatus: 'internally-consistent-unverified', executiveSummary: 'Safe summary', remediationGuidance: [], analysisLimitations: ['Heuristic redaction cannot guarantee removal.'], malwareVerdict: 'Unknown',
  };
}
describe('canonical reporting', () => {
  it('contains exact authoritative metadata and guidance for all 34 rules', () => {
    expect(Object.keys(REMEDIATION_CATALOG).sort()).toEqual(Object.keys(REPORT_RULE_REGISTRY).sort());
    for (const [ruleId, rule] of Object.entries(REPORT_RULE_REGISTRY)) {
      expect(REMEDIATION_CATALOG[ruleId]?.title).toBe(rule.name);
      expect(['low','medium','high','critical']).toContain(rule.severity);
      expect(REMEDIATION_CATALOG[ruleId]?.guidance.length).toBeGreaterThan(20);
    }
  });
  it('serializes record keys deterministically independent of insertion order', () => {
    expect(stableJson({ z: 1, a: { y: 2, b: 3 } })).toBe(stableJson({ a: { b: 3, y: 2 }, z: 1 }));
  });
  it('builds standalone mode reports and rejects callback and accessor inputs before processing', () => {
    const riskAssessment = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [] });
    const availability = { lifecycle: 'not-applicable', javascript: 'not-applicable', obfuscation: 'not-applicable', dependencies: 'not-applicable', dependencyReachability: 'not-applicable', integrity: 'unverified', threatCorrelation: 'not-analyzed' } as const;
    const built = buildModeCanonicalReport({ analysisMode: 'hash', analyzedInputs: ['artifact.tgz'], findings: [], riskAssessment, availability,
      integrity: { status: 'unverified', findingCount: 0, results: [], artifactSize: 0, limitation: 'Hash only.' } });
    expect(built.analysisMode).toBe('hash'); expect(built.integrity.status).toBe('unverified'); expect(built.baseFindings).toEqual([]);
    let called = false;
    const bad = { analysisMode: 'hash', analyzedInputs: ['artifact.tgz'], findings: [], riskAssessment, availability,
      toJSON() { called = true; return {}; } } as never;
    expect(() => buildModeCanonicalReport(bad)).toThrow(/unsupported value/i); expect(called).toBe(false);
    const accessor: Record<string, unknown> = { analysisMode: 'hash', analyzedInputs: [], findings: [], riskAssessment, availability };
    Object.defineProperty(accessor, 'claimedPackageIdentity', { enumerable: true, get() { called = true; return 'demo'; } });
    expect(() => buildModeCanonicalReport(accessor as never)).toThrow(/accessors/i); expect(called).toBe(false);
    expect(() => buildModeCanonicalReport({ analysisMode: 'hash', analyzedInputs: [], findings: new Array(50_001).fill({}), riskAssessment, availability } as never)).toThrow(/collection exceeds/i);
    const shared = { x: 'bounded' };
    expect(() => buildModeCanonicalReport({ analysisMode: 'hash', analyzedInputs: [], findings: [], riskAssessment, availability, limitations: [shared as never, shared as never] } as never)).toThrow(/shared object references/i);
    const custom = [] as unknown[] & { [Symbol.iterator]?: () => Iterator<unknown> };
    custom[Symbol.iterator] = () => { called = true; return [][Symbol.iterator](); };
    expect(() => buildModeCanonicalReport({ analysisMode: 'hash', analyzedInputs: custom as string[], findings: [], riskAssessment, availability } as never)).toThrow(/standard dense arrays/i);
    expect(called).toBe(false);
  });
  it('redacts standalone adapter identities and limitations consistently across formats', () => {
    const riskAssessment = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [] });
    const value = buildModeCanonicalReport({ analysisMode: 'hash', analyzedInputs: ['token=MODE-CANARY'], findings: [], riskAssessment,
      availability: { lifecycle: 'not-applicable', javascript: 'not-applicable', obfuscation: 'not-applicable', dependencies: 'not-applicable', dependencyReachability: 'not-applicable', integrity: 'unverified', threatCorrelation: 'not-analyzed' },
      limitations: ['{"api_key":"MODE-CANARY"}'], integrity: { status: 'unverified', findingCount: 0, results: [], artifactSize: 0, limitation: 'password="MODE-CANARY"' } });
    const outputs = [renderJsonReport(value), renderHtmlReport(value), renderMarkdownReport(value), renderSarifReport(value)];
    for (const output of outputs) expect(output).not.toContain('MODE-CANARY');
  });
  it('enforces exact serialized UTF-8 byte boundary and boundary plus one', () => {
    const exact = stableJson('x'.repeat(MAX_SERIALIZED_REPORT_BYTES - 3), false);
    expect(Buffer.byteLength(exact, 'utf8')).toBe(MAX_SERIALIZED_REPORT_BYTES);
    expect(() => stableJson('x'.repeat(MAX_SERIALIZED_REPORT_BYTES - 2), false)).toThrow(/configured limit/i);
  });
  it('enforces exact imported-report byte and redaction-work boundaries', () => {
    const encoded = renderJsonReport(report());
    const atLimit = `${encoded}${' '.repeat(MAX_IMPORTED_REPORT_BYTES - Buffer.byteLength(encoded, 'utf8'))}`;
    expect(Buffer.byteLength(atLimit, 'utf8')).toBe(MAX_IMPORTED_REPORT_BYTES);
    expect(parseJsonReport(atLimit).schemaVersion).toBe('1.2.0');
    expect(() => parseJsonReport(`${atLimit} `)).toThrow(/configured limit/i);
    const base = report();
    const otherUnits = Object.entries(base).filter(([key]) => key !== 'analysisLimitations').reduce((sum, [, value]) => {
      const walk = (item: unknown): number => typeof item === 'string' ? item.length : Array.isArray(item) ? item.reduce((n, child) => n + walk(child), 0) : item !== null && typeof item === 'object' ? Object.values(item).reduce((n, child) => n + walk(child), 0) : 0;
      return sum + walk(value);
    }, 0);
    const remaining = MAX_REDACTION_WORK - otherUnits;
    const pieces = Array.from({ length: 8 }, (_, index) => Math.floor(remaining / 8) + (index < remaining % 8 ? 1 : 0));
    expect(Math.max(...pieces)).toBeLessThanOrEqual(MAX_REPORT_TEXT_CODE_UNITS);
    const exact = { ...base, analysisLimitations: pieces.map((length) => 'x'.repeat(length)) };
    expect(validateCanonicalReport(exact).analysisLimitations.reduce((sum, value) => sum + value.length, otherUnits)).toBe(MAX_REDACTION_WORK);
    const over = { ...exact, analysisLimitations: [...exact.analysisLimitations.slice(0, 7), 'x'.repeat(pieces[7]! + 1)] };
    expect(() => validateCanonicalReport(over)).toThrow(/redaction work/i);
  });
  it('enforces the exact imported-file byte ceiling and rejects plus one before reading content', async () => {
    const dir = await mkdtemp('/private/tmp/npm-sentinel-import-boundary-');
    const exactPath = join(dir, 'exact.json'); const overPath = join(dir, 'over.json');
    try {
      const encoded = renderJsonReport(report());
      const exact = `${encoded}${' '.repeat(MAX_IMPORTED_REPORT_BYTES - Buffer.byteLength(encoded, 'utf8'))}`;
      await writeFile(exactPath, exact);
      expect((await readReportFile(exactPath)).length).toBe(exact.length);
      await writeFile(overPath, `${exact} `);
      await expect(readReportFile(overPath)).rejects.toThrow(/oversized|exceeds/i);
    } finally { await rm(dir, { recursive: true, force: true }); }
  });
  it('enforces the canonical model UTF-8 byte boundary before normalization', () => {
    const base = report();
    const byteCount = (value: unknown): number => typeof value === 'string' ? Buffer.byteLength(value, 'utf8')
      : Array.isArray(value) ? value.reduce((sum, item) => sum + byteCount(item), 0)
      : value !== null && typeof value === 'object' ? Object.entries(value).reduce((sum, [key, item]) => sum + Buffer.byteLength(key, 'utf8') + byteCount(item), 0) : 0;
    const fixedBytes = byteCount({ ...base, analysisLimitations: [] });
    const remaining = MAX_REPORT_MODEL_CODE_UNITS - fixedBytes;
    const tripleByteUnits = Math.floor(remaining / 3);
    const tailBytes = remaining - tripleByteUnits * 3;
    const pieces: string[] = [];
    let left = tripleByteUnits;
    while (left > 0) { const count = Math.min(left, MAX_REPORT_TEXT_CODE_UNITS); pieces.push('中'.repeat(count)); left -= count; }
    if (tailBytes > 0) pieces.push('x'.repeat(tailBytes));
    expect(validateCanonicalReport({ ...base, analysisLimitations: pieces }).malwareVerdict).toBe('Unknown');
    const over = [...pieces]; over[over.length - 1] = `${over.at(-1)}x`;
    expect(() => validateCanonicalReport({ ...base, analysisLimitations: over })).toThrow(/model UTF-8 byte budget/i);
  });
  it('enforces HTML and Markdown projected expansion boundaries before rendering allocation', () => {
    const htmlText = 'x'.repeat(1_000); const htmlOverhead = MAX_SERIALIZED_REPORT_BYTES - htmlText.length * 6;
    expect(() => assertProjectedReportBytes(htmlText, 6, htmlOverhead)).not.toThrow();
    expect(() => assertProjectedReportBytes(`${htmlText}x`, 6, htmlOverhead)).toThrow(/projected report output/i);
    const markdownText = 'x'.repeat(1_000); const markdownOverhead = MAX_SERIALIZED_REPORT_BYTES - markdownText.length * 5;
    expect(() => assertProjectedReportBytes(markdownText, 5, markdownOverhead)).not.toThrow();
    expect(() => assertProjectedReportBytes(`${markdownText}x`, 5, markdownOverhead)).toThrow(/projected report output/i);
  });
  it('enforces the fingerprint material exact threshold and plus one', () => {
    const materialSize = Math.floor((MAX_FINGERPRINT_CODE_UNITS - 14 * 8) / 6) - 27;
    const identity = { evidenceIdentity: 'x'.repeat(materialSize), originalIdentity: 'id', evidenceKind: 'base-finding', category: 'javascript', provenance: 'inspected-javascript', sourceIdentity: 'unavailable', ruleId: 'JS-001' } as const;
    expect(() => baseFindingFingerprint(identity)).not.toThrow();
    expect(() => baseFindingFingerprint({ ...identity, evidenceIdentity: `${identity.evidenceIdentity}x` })).toThrow(/configured limit/i);
  });
  it('rejects accessors, sparse arrays, unsupported schemas and malformed scores', () => {
    const accessor = report() as unknown as Record<string, unknown>;
    Object.defineProperty(accessor, 'executiveSummary', { enumerable: true, get: () => 'called' });
    expect(() => validateCanonicalReport(accessor)).toThrow(/accessor/i);
    const sparse = report(); const bad = { ...sparse, analyzedInputs: new Array(1) };
    expect(() => validateCanonicalReport(bad)).toThrow(/dense/i);
    let iteratorCalled = false;
    const custom = ['package.json'] as string[] & { extra?: () => void };
    custom.extra = () => { iteratorCalled = true; };
    expect(() => validateCanonicalReport({ ...report(), analyzedInputs: custom })).toThrow(/unsupported properties/i);
    expect(iteratorCalled).toBe(false);
    expect(() => validateCanonicalReport({ ...report(), schemaVersion: '2.0.0' })).toThrow(/schema/i);
    expect(() => validateCanonicalReport({ ...report(), riskAssessment: { ...report().riskAssessment, finalScore: 101 } })).toThrow(/Risk assessment/i);
  });
  it('rejects semantic report contradictions and forged fingerprint formats', () => {
    const base = report();
    expect(() => validateCanonicalReport({ ...base, riskAssessment: { ...base.riskAssessment, originalFindingCount: 1 } })).toThrow(/inconsistent|reconcile/i);
    expect(() => validateCanonicalReport({ ...base, scope: { ...base.scope, completeness: 'partial' } })).toThrow(/reasons/i);
    const rule = REPORT_RULE_REGISTRY['INT-001']!;
    const finding = { fingerprint: baseFindingFingerprint({ evidenceIdentity: 'x', originalIdentity: 'x', evidenceKind: 'base-finding', category: 'integrity', provenance: 'integrity-verification', sourceIdentity: 'unavailable', ruleId: 'INT-001' }), kind: 'base' as const, ruleId: 'INT-001', name: rule.name, description: 'x', severity: rule.severity, category: rule.category, evidenceCategory: 'integrity', identity: 'x', evidence: 'x', remediation: REMEDIATION_CATALOG['INT-001']!.guidance };
    expect(() => validateCanonicalReport({ ...base, baseFindings: [{ ...finding, fingerprint: 'forged' }] })).toThrow(/metadata|fingerprint/i);
    const threatIdentity = { ruleId: 'SCT-003', packageIdentity: 'demo@1.0.0' };
    const threat = { ...threatIdentity, threatIdentity: 'synthetic', fingerprint: `threat-v1:${'f'.repeat(64)}`, kind: 'threat' as const,
      name: REPORT_RULE_REGISTRY['SCT-003']!.name, description: 'synthetic', severity: 'high', indicatorConfidence: 'limited', packageAttributionConfidence: 'limited', evidenceConfidence: 'limited', confidenceExplanation: 'synthetic', supportingEvidence: [], unverifiedRelationships: [], explanation: 'synthetic', remediation: REMEDIATION_CATALOG['SCT-003']!.guidance };
    expect(() => validateCanonicalReport({ ...base, threats: [threat] })).toThrow(/threat fingerprint/i);
  });
  it('rejects custom serialization callbacks and accessors through direct exported APIs', () => {
    let called = false;
    const withToJson = { a: 1, toJSON() { called = true; return {}; } };
    expect(() => stableJson(withToJson)).toThrow(/unsupported/i);
    const accessor: Record<string, unknown> = {};
    Object.defineProperty(accessor, 'a', { enumerable: true, get() { called = true; return 'x'; } });
    expect(() => assertProjectedReportBytes(accessor, 2)).toThrow(/accessor/i);
    const multiplier = (() => { called = true; return 2; }) as unknown as number;
    expect(() => assertProjectedReportBytes({}, multiplier)).toThrow(/parameters/i);
    expect(called).toBe(false);
  });
  it('redacts secrets before JSON, HTML, Markdown and SARIF rendering', () => {
    const input = { ...report(), executiveSummary: 'token=CANARY-SECRET <script>alert(1)</script> | ![remote](https://x.invalid/a)' };
    const json = renderJsonReport(input); const html = renderHtmlReport(input); const markdown = renderMarkdownReport(input); const sarif = renderSarifReport(input);
    for (const output of [json, html, markdown, sarif]) expect(output).not.toContain('CANARY-SECRET');
    expect(html).toContain('&lt;script&gt;'); expect(html).not.toContain('<script>');
    expect(html).not.toMatch(/<script\b|<iframe\b|<form\b/i);
    expect(markdown).not.toContain('<script>'); expect(markdown).toContain('\\|');
    expect(markdown).not.toContain('https://x.invalid');
    expect(JSON.parse(json).malwareVerdict).toBe('Unknown');
    expect(JSON.parse(sarif).version).toBe('2.1.0');
    expect(parseJsonReport(json).schemaVersion).toBe('1.2.0');
  });
  it('redacts quoted, multiline, encoded URL and nested canaries consistently in all formats', () => {
    const canary = '{"api_key": "quoted with spaces CANARY-JSON", "token":"escaped \\" CANARY-ESCAPED",\npassword = "multi line\nCANARY-MULTI", url=https://user:CANARY-USER@host.invalid/?%74oken=CANARY-URL&x=ok, secret: CANARY-PLAIN, home=/Users/canary-user/file}';
    const input = { ...report(), executiveSummary: canary, unverifiedRelationships: [canary], analysisLimitations: [canary] };
    const outputs = [renderJsonReport(input), renderHtmlReport(input), renderMarkdownReport(input), renderSarifReport(input)];
    for (const output of outputs) for (const marker of ['CANARY-JSON','CANARY-ESCAPED','CANARY-MULTI','CANARY-USER','CANARY-URL','CANARY-PLAIN','canary-user']) expect(output).not.toContain(marker);
  });
  it('maps SARIF severity and source columns without inventing unsafe artifact URIs', () => {
    const rule = REPORT_RULE_REGISTRY['JS-001']!;
    const finding = { fingerprint: baseFindingFingerprint({ evidenceIdentity: 'evidence-1', originalIdentity: 'evidence-1', evidenceKind: 'base-finding', category: 'javascript', provenance: 'inspected-javascript', sourceIdentity: 'src/sample file.js', ruleId: 'JS-001', location: { line: 3, column: 0 } }), kind: 'base' as const, ruleId: 'JS-001', name: rule.name, description: 'Indicator', severity: rule.severity, category: rule.category, evidenceCategory: 'javascript', identity: 'evidence-1', evidenceKind: 'base-finding' as const, provenance: 'inspected-javascript' as const, sourceIdentity: 'src/sample file.js', sourceType: 'script' as const, location: { line: 3, column: 0 }, evidence: 'eval indicator', remediation: REMEDIATION_CATALOG['JS-001']!.guidance };
    const value = { ...report(), baseFindings: [finding], riskAssessment: { ...report().riskAssessment, originalFindingCount: 1, uniqueFindingCount: 1, rawWeightedScore: 25, adjustedScore: 25, finalScore: 25, riskLevel: 'MEDIUM' as const, ruleBreakdown: [{ ruleId: 'JS-001' as const, findingCount: 1, weightPerFinding: 25, rawWeightedScore: 25 }] } };
    const result = JSON.parse(renderSarifReport(value)).runs[0].results[0];
    expect(result.level).toBe('error');
    expect(result.locations[0].physicalLocation.artifactLocation.uri).toBe('src/sample%20file.js');
    expect(result.locations[0].physicalLocation.region.startColumn).toBe(1);
    const unsafeSourceIdentity = 'https://attacker.invalid/file.js';
    const unsafe = { ...value, baseFindings: [{ ...finding, sourceIdentity: unsafeSourceIdentity,
      fingerprint: baseFindingFingerprint({ evidenceIdentity: finding.identity, originalIdentity: finding.identity, evidenceKind: 'base-finding', category: 'javascript', provenance: 'inspected-javascript', sourceIdentity: unsafeSourceIdentity, ruleId: 'JS-001', location: finding.location }) }] };
    expect(JSON.parse(renderSarifReport(unsafe)).runs[0].results[0].locations).toBeUndefined();
  });
  it('compares reports deterministically and qualifies incompatible scopes', () => {
    const before = report(); const after = { ...report(), scope: { ...report().scope, completeness: 'partial' as const, reasons: ['synthetic incomplete fixture'] } };
    expect(compareReports(before, after).compatibleScope).toBe(false);
    expect(compareReports(before, after).riskScoreChange.available).toBe(false);
    expect(compareReports(before, before).riskScoreChange.available).toBe(false);
    expect(compareReports(before, before).riskScoreChange.explanation).toMatch(/omit raw analyzer inputs/i);
    const policyChanged = { ...before, scope: { ...before.scope, configurationIdentity: `scope-v2:${'f'.repeat(64)}` } };
    expect(compareReports(before, policyChanged).compatibleScope).toBe(false);
    const contentChanged = { ...before, scope: { ...before.scope, contentIdentity: `content-v2:${'f'.repeat(64)}` } };
    expect(compareReports(before, contentChanged).compatibleScope).toBe(true);
    expect(compareReports(before, contentChanged).inputContentChanged).toBe(true);
    expect(compareReports(before, before).inputContentChanged).toBe(false);
  });
  it('marks unavailable input content separately and keeps cross-mode comparisons incompatible', () => {
    const standalone = { ...report(), analysisMode: 'hash' as const, scope: { ...report().scope, contentIdentity: null },
      analysisAvailability: { ...report().analysisAvailability, lifecycle: 'not-applicable' as const, javascript: 'not-applicable' as const, obfuscation: 'not-applicable' as const, dependencies: 'not-applicable' as const, dependencyReachability: 'not-applicable' as const, integrity: 'unverified' as const, threatCorrelation: 'not-analyzed' as const },
      lifecycleObservations: { status: 'not-applicable' as const, scripts: [] }, dependencyDeclarations: { status: 'not-applicable' as const, items: [] },
      dependencyGraph: { status: 'not-applicable' as const, nodeCount: null, edgeCount: null, unresolvedCount: null, reachableCount: null, unreachableCount: null, records: [], edges: [] },
      integrity: { status: 'unverified' as const, findingCount: 0, results: [], limitation: 'Hash only.' } };
    const comparison = compareReports(standalone, standalone);
    expect(comparison.inputContentStatus).toBe('unavailable'); expect(comparison.inputContentChanged).toBe(false);
    expect(compareReports(report(), standalone).compatibleScope).toBe(false);
  });
  it('classifies persistent, changed, new and not-observed findings separately', () => {
    const fingerprint = baseFindingFingerprint({ evidenceIdentity: 'artifact:a', originalIdentity: 'artifact:a', evidenceKind: 'base-finding', category: 'integrity', provenance: 'integrity-verification', sourceIdentity: 'artifact.bin', ruleId: 'INT-001', integrityStatus: 'mismatch' });
    const baseFinding = { fingerprint, kind: 'base' as const, ruleId: 'INT-001', name: REPORT_RULE_REGISTRY['INT-001']!.name, description: 'old', severity: REPORT_RULE_REGISTRY['INT-001']!.severity, category: REPORT_RULE_REGISTRY['INT-001']!.category, evidenceCategory: 'integrity', identity: 'artifact:a', evidenceKind: 'base-finding' as const, provenance: 'integrity-verification' as const, sourceIdentity: 'artifact.bin', integrityStatus: 'mismatch' as const, evidence: 'mismatch', remediation: REMEDIATION_CATALOG['INT-001']!.guidance };
    const baseline = { ...report(), baseFindings: [baseFinding], integrity: { status: 'analyzed' as const, findingCount: 1, results: [{ identity: 'artifact:a', verificationStatus: 'mismatch' as const, ruleId: 'INT-001' }] }, riskAssessment: { ...report().riskAssessment, originalFindingCount: 1, uniqueFindingCount: 1, rawWeightedScore: 70, adjustedScore: 70, finalScore: 70, riskLevel: 'CRITICAL' as const, ruleBreakdown: [{ ruleId: 'INT-001' as const, findingCount: 1, weightPerFinding: 70, rawWeightedScore: 70 }] } };
    const currentFinding = { ...baseFinding, description: 'changed' };
    const current = { ...baseline, baseFindings: [currentFinding], threats: [] };
    expect(compareReports(baseline, current).findings[0]?.status).toBe('changed');
    expect(compareReports(baseline, baseline).findings[0]?.status).toBe('persistent');
    const empty = { ...report(), scope: { ...report().scope, completeness: 'partial' as const, reasons: ['synthetic incomplete fixture'] } };
    expect(compareReports(baseline, empty).findings[0]?.status).toBe('not-observed');
    expect(compareReports(empty, baseline).findings[0]?.status).toBe('new');
  });
  it('fingerprints preserve source and location identity', () => {
    const base = { evidenceIdentity: 'e1', originalIdentity: 'id', evidenceKind: 'base-finding' as const, category: 'javascript' as const,
      provenance: 'inspected-javascript' as const, sourceIdentity: 'a.js', location: { line: 1, column: 2 } };
    expect(baseFindingFingerprint(base)).toBe(baseFindingFingerprint({ ...base }));
    expect(baseFindingFingerprint(base)).not.toBe(baseFindingFingerprint({ ...base, sourceIdentity: 'b.js' }));
    expect(baseFindingFingerprint(base)).not.toBe(baseFindingFingerprint({ ...base, location: { line: 2, column: 2 } }));
    expect(baseFindingFingerprint({ ...base, packageInstanceIdentity: 'node_modules/p@1' })).not.toBe(baseFindingFingerprint({ ...base, packageInstanceIdentity: 'node_modules/p@2' }));
    expect(baseFindingFingerprint({ ...base, dependencyScope: 'reachable-lockfile' })).not.toBe(baseFindingFingerprint({ ...base, dependencyScope: 'unreachable-lockfile' }));
    expect(baseFindingFingerprint({ ...base, dependencySpecifier: '1.0.0' })).not.toBe(baseFindingFingerprint({ ...base, dependencySpecifier: '2.0.0' }));
  });
  it('bounds threat fingerprint work before sorting and is stable under reference permutations', () => {
    const threat = { ruleId: 'SCT-006', packageIdentity: 'demo@1', supportingEvidence: [] } as never;
    const a = 'base-v1:' + '1'.repeat(64); const b = 'base-v1:' + '2'.repeat(64);
    expect(threatFingerprint(threat, [a,b])).toBe(threatFingerprint(threat, [b,a]));
    expect(() => threatFingerprint(threat, new Array(10_001).fill(a))).toThrow(/bounded/i);
  });
  it('fingerprint APIs reject accessors and custom array properties without invoking them', () => {
    let called = false;
    const bad = { evidenceIdentity: 'e1', evidenceKind: 'base-finding', category: 'javascript', provenance: 'inspected-javascript', sourceIdentity: 'a.js' } as Record<string, unknown>;
    Object.defineProperty(bad, 'originalIdentity', { enumerable: true, get: () => { called = true; return 'x'; } });
    expect(() => baseFindingFingerprint(bad as never)).toThrow(/accessor/i);
    expect(called).toBe(false);
    const fingerprints = ['base-v1:' + 'a'.repeat(64)] as string[] & { extra?: string };
    fingerprints.extra = 'ignored';
    expect(() => threatFingerprint({ ruleId: 'SCT-006', packageIdentity: 'demo', supportingEvidence: [] } as never, fingerprints)).toThrow(/ordinary dense array/i);
  });
  it('writes exclusively and rejects existing, symlink and input-collision paths', async () => {
    const dir = await mkdtemp('/private/tmp/npm-sentinel-report-');
    try {
      const target = join(dir, 'report.json');
      await writeReportFile(target, report(), 'json');
      expect(JSON.parse(await readFile(target, 'utf8')).schemaVersion).toBe('1.2.0');
      await expect(writeReportFile(target, report(), 'json')).rejects.toThrow(/already exists/i);
      await expect(writeReportFile(join(dir, 'input.json'), report(), 'json', [join(dir, 'input.json')])).rejects.toThrow(/matches/i);
      const link = join(dir, 'link.json'); await symlink(target, link);
      await expect(writeReportFile(link, report(), 'json')).rejects.toThrow();
      const parentLink = join(dir, 'linked-parent'); await symlink(dir, parentLink);
      await expect(writeReportFile(join(parentLink, 'report.json'), report(), 'json')).rejects.toThrow(/parent/i);
      await expect(writeReportFile(join(dir, 'missing-parent', 'report.json'), report(), 'json')).rejects.toThrow();
      await expect(writeReportFile(dir, report(), 'json')).rejects.toThrow(/exists|regular/i);
    } finally { await rm(dir, { recursive: true, force: true }); }
  });
  it('handles short writes and preserves a replacement file during failure cleanup', async () => {
    const dir = await mkdtemp('/private/tmp/npm-sentinel-write-');
    const probePath = join(dir, 'probe');
    const probe = await open(probePath, 'w');
    const prototype = Object.getPrototypeOf(probe) as any;
    const originalWrite = prototype.write;
    await probe.close();
    const descriptorDirectory = existsSync('/proc/self/fd') ? '/proc/self/fd' : '/dev/fd';
    const descriptorCount = () => readdirSync(descriptorDirectory).length;
    try {
      const baseline = descriptorCount();
      prototype.write = async function (this: unknown, ...args: any[]) {
        const [buffer, offset, length, position] = args as [Buffer, number, number, number];
        return originalWrite.call(this, buffer, offset, Math.max(1, Math.floor(length / 2)), position);
      };
      const shortPath = join(dir, 'short.json');
      await writeReportFile(shortPath, report(), 'json');
      expect(JSON.parse(await readFile(shortPath, 'utf8')).schemaVersion).toBe('1.2.0');
      expect(descriptorCount()).toBe(baseline);
      prototype.write = async function () {
        const replacement = join(dir, 'replacement.tmp');
        await rm(failingPath, { force: true });
        await writeFile(replacement, 'replacement', { flag: 'wx' });
        const { rename } = await import('node:fs/promises');
        await rename(replacement, failingPath);
        throw new Error('controlled write failure');
      };
      const failingPath = join(dir, 'failure.json');
      await expect(writeReportFile(failingPath, report(), 'json')).rejects.toThrow(/controlled write failure/);
      expect(descriptorCount()).toBe(baseline);
      expect(await readFile(failingPath, 'utf8')).toBe('replacement');
      prototype.write = async function () { throw new Error('controlled incomplete write failure'); };
      const incompletePath = join(dir, 'incomplete.json');
      await expect(writeReportFile(incompletePath, report(), 'json')).rejects.toThrow(/controlled incomplete write failure/);
      expect(existsSync(incompletePath)).toBe(false); expect(descriptorCount()).toBe(baseline);
    } finally {
      prototype.write = originalWrite;
      await rm(dir, { recursive: true, force: true });
    }
  });
  it('closes imported-report descriptors after successful and failed reads', async () => {
    const dir = await mkdtemp('/private/tmp/npm-sentinel-read-report-');
    const path = join(dir, 'input.json');
    await writeFile(path, renderJsonReport(report()));
    const probe = await open(path, 'r'); const prototype = Object.getPrototypeOf(probe) as any; await probe.close();
    const originalRead = prototype.read;
    const descriptorDirectory = existsSync('/proc/self/fd') ? '/proc/self/fd' : '/dev/fd';
    const descriptorCount = () => readdirSync(descriptorDirectory).length;
    try {
      const baseline = descriptorCount();
      expect((await readReportFile(path)).length).toBeGreaterThan(0);
      expect(descriptorCount()).toBe(baseline);
      const shortRead = vi.spyOn(prototype, 'read').mockImplementation(function (this: any, ...args: unknown[]) {
        const [buffer, offset, length, position] = args as [Buffer, number, number, number | null];
        return originalRead.call(this, buffer, offset, Math.min(length, 7), position);
      });
      expect((await readReportFile(path)).length).toBeGreaterThan(0); expect(descriptorCount()).toBe(baseline); shortRead.mockRestore();
      const readSpy = vi.spyOn(prototype, 'read').mockRejectedValueOnce(new Error('controlled read failure'));
      await expect(readReportFile(path)).rejects.toThrow(/controlled read failure/);
      expect(readSpy).toHaveBeenCalledOnce(); expect(descriptorCount()).toBe(baseline);
      readSpy.mockRestore();
    } finally { prototype.read = originalRead; await rm(dir, { recursive: true, force: true }); }
  });
});
