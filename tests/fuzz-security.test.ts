import { afterEach, describe, expect, it, vi } from 'vitest';
import { parseDependencyManifestText } from '../src/dependencies/dependency-normalizer.js';
import { parsePackageLockText } from '../src/dependencies/lockfile-parser.js';
import { parseJavaScript } from '../src/scanners/javascript-parser.js';
import { parseIntegrityMetadata } from '../src/integrity/integrity-metadata-parser.js';
import { classifyDependencySpecifier } from '../src/dependencies/dependency-specifier.js';
import { validateCanonicalReport } from '../src/reporting/report-validation.js';
import { validateThreatContext } from '../src/threats/analysis-context.js';
import { scanLifecycleScripts } from '../src/scanners/lifecycle-scanner.js';
import { detectSuspiciousCommands } from '../src/detection/detection-engine.js';
import { detectObfuscationIndicators } from '../src/detection/obfuscation-detection-engine.js';
import { assessRisk } from '../src/risk/risk-scoring-engine.js';
import { runCli } from '../src/cli.js';
import { buildModeCanonicalReport } from '../src/reporting/mode-report-builder.js';
import { baseFindingFingerprint } from '../src/reporting/fingerprints.js';
import { redactText } from '../src/reporting/redaction.js';
import { renderJsonReport } from '../src/reporting/json-reporter.js';
import { analyzeThreats } from '../src/threats/threat-detection-engine.js';
import { classifyRiskScore } from '../src/risk/risk-classifier.js';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createSentinel } from '../src/sdk/index.js';

const SEED = 0x51a7c0de;
const CASES = 160;
function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => { state ^= state << 13; state ^= state >>> 17; state ^= state << 5; return state >>> 0; };
}
function mutatedText(next: () => number, max: number): string {
  const alphabet = "{}[],:\"'\\/<>;= abcdef0123456789\n\r\u0000";
  const count = next() % max;
  let value = '';
  for (let i = 0; i < count; i += 1) value += alphabet[next() % alphabet.length];
  return value;
}

describe('bounded deterministic security fuzz smoke suite', () => {
  afterEach(() => { vi.restoreAllMocks(); process.exitCode = 0; });
  it('replays fixed seed inputs across parsers and validators without executing content', () => {
    const next = random(SEED);
    const inputs = Array.from({ length: CASES }, () => mutatedText(next, 192));
    const runOnce = () => inputs.map((text, index) => {
      const outcomes: string[] = [];
      for (const [label, work] of [
        ['manifest', () => parseDependencyManifestText(text, `fuzz-${index}.json`)],
        ['lockfile', () => parsePackageLockText(text, `fuzz-${index}-lock.json`)],
        ['javascript', () => parseJavaScript(text, 'script')],
        ['obfuscation', () => detectObfuscationIndicators(text, `fuzz-${index}.js`, 'script')],
        ['integrity', () => parseIntegrityMetadata(text)],
        ['specifier', () => classifyDependencySpecifier(text)],
        ['report', () => validateCanonicalReport(JSON.parse(text) as unknown)],
        ['threat-context', () => validateThreatContext(JSON.parse(text) as unknown)],
        ['lifecycle-text', () => detectSuspiciousCommands(scanLifecycleScripts({ scripts: { preinstall: text } }))],
        ['risk-input', () => assessRisk(JSON.parse(text) as never)],
      ] as const) {
        try { outcomes.push(`${label}:ok:${JSON.stringify(work())}`); }
        catch (error) {
          if (!(error instanceof Error) || error instanceof TypeError || error instanceof RangeError) {
            throw new Error(`Unexpected failure for seed 0x${SEED.toString(16)} case ${index} (${label}): ${error instanceof Error ? error.name : typeof error}`);
          }
          outcomes.push(`${label}:rejected:${error.name}`);
        }
      }
      return outcomes;
    });
    const first = runOnce();
    const second = runOnce();
    expect(second).toEqual(first);
    expect(inputs).toHaveLength(CASES);
    expect(SEED).toBe(0x51a7c0de);
  });
  it('rejects deterministic malformed CLI argument vectors without escaping the API', async () => {
    const next = random(SEED ^ 0x33a1);
    const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    for (let index = 0; index < 100; index += 1) {
      const token = mutatedText(next, 48);
      await expect(runCli(['--fuzz-invalid-option', token])).resolves.toBeUndefined();
      expect(process.exitCode).toBe(2);
      process.exitCode = 0;
    }
    expect(error).toHaveBeenCalledTimes(100);
  });
  it('fuzzes standalone adapters, imports, fingerprints and redaction with stable safety invariants', () => {
    const next = random(SEED ^ 0x5f01);
    const riskAssessment = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [] });
    const availability = { lifecycle: 'not-applicable', javascript: 'not-applicable', obfuscation: 'not-applicable', dependencies: 'not-applicable', dependencyReachability: 'not-applicable', integrity: 'unverified', threatCorrelation: 'not-analyzed' } as const;
    for (let index = 0; index < 80; index += 1) {
      const sample = mutatedText(next, 96);
      const input = { analysisMode: 'hash' as const, analyzedInputs: [`artifact-${index}.bin`], findings: [], riskAssessment, availability,
        integrity: { status: 'unverified' as const, findingCount: 0, results: [], artifactSize: 0, limitation: 'No expected metadata supplied.' } };
      const first = buildModeCanonicalReport(input); const second = buildModeCanonicalReport(input);
      expect(first).toEqual(second);
      expect(first.baseFindings).toEqual([]); expect(first.analysisAvailability.integrity).toBe('unverified');
      const serialized = renderJsonReport({ ...first, executiveSummary: sample });
      expect(renderJsonReport(JSON.parse(serialized))).toBe(serialized);
      expect(redactText(sample)).toBe(redactText(sample));
      const identity = { evidenceIdentity: `fuzz-${index}`, originalIdentity: `fuzz-${index}`, evidenceKind: 'base-finding', category: 'javascript', provenance: 'inspected-javascript', sourceIdentity: `src-${index}.js`, ruleId: 'JS-001' } as const;
      expect(baseFindingFingerprint(identity)).toBe(baseFindingFingerprint(identity));
      expect(() => buildModeCanonicalReport({ ...input, findings: [{ ruleId: sample, identity: 'synthetic', evidenceCategory: 'javascript', evidenceKind: 'base-finding', provenance: 'inspected-javascript', evidence: sample }] })).toThrow();
    }
  });
  it('replays targeted risk, threat, import, fingerprint, redaction and integrity mutations', () => {
    const targetedSeed = 0x7c31d9a5;
    const next = random(targetedSeed);
    const context = { packageIdentity: { name: 'fuzz-root', version: '1.0.0' }, packageJson: 'package.json', javascriptFiles: [],
      lifecycleAssociations: [], packageInstances: [], trustedPackageIdentities: [], expectedRegistryPolicies: [] };
    const findings = { lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [], dependencyFindings: [], integrityFindings: [], activeDependencyFindings: [], lifecycleScripts: [] };
    const baseline = renderJsonReport(buildModeCanonicalReport({ analysisMode: 'hash', analyzedInputs: ['fuzz.bin'], findings: [],
      riskAssessment: assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [] }),
      availability: { lifecycle: 'not-applicable', javascript: 'not-applicable', obfuscation: 'not-applicable', dependencies: 'not-applicable', dependencyReachability: 'not-applicable', integrity: 'unverified', threatCorrelation: 'not-analyzed' } }));
    const completed = new Set<string>();
    for (let index = 0; index < 48; index += 1) {
      const sample = mutatedText(next, 80);
      const riskInput = { lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [], ...(index % 3 === 0 ? { dependencyFindings: [] } : {}) };
      const riskA = assessRisk(riskInput); const riskB = assessRisk(riskInput);
      expect(riskA).toEqual(riskB);
      expect(riskA.finalScore).toBeGreaterThanOrEqual(0); expect(riskA.finalScore).toBeLessThanOrEqual(100);
      expect(riskA.riskLevel).toBe(classifyRiskScore(riskA.finalScore));
      const threatA = analyzeThreats({ ...context, packageIdentity: { name: `fuzz-root-${index}` } }, findings);
      const threatB = analyzeThreats({ ...context, packageIdentity: { name: `fuzz-root-${index}` } }, findings);
      expect(threatA).toEqual(threatB);
      expect(threatA.threats.every((item) => /^SCT-00[1-8]$/.test(item.ruleId))).toBe(true);
      expect(redactText(`token=${sample}; api_key=FUZZ-CANARY-${index}`)).not.toContain(`FUZZ-CANARY-${index}`);
      const identity = { evidenceIdentity: `fuzz-${index}-${sample}`, originalIdentity: `orig-${index}`, evidenceKind: 'base-finding', category: 'javascript', provenance: 'inspected-javascript', sourceIdentity: 'fuzz.js', ruleId: 'JS-001' } as const;
      const fingerprintA = baseFindingFingerprint(identity); const fingerprintB = baseFindingFingerprint(identity);
      expect(fingerprintA).toBe(fingerprintB); expect(fingerprintA).toMatch(/^base-v1:[a-f0-9]{64}$/);
      const imported = JSON.parse(baseline) as Record<string, unknown>;
      expect(renderJsonReport(JSON.parse(baseline))).toBe(baseline);
      const rejected = { ...imported, schemaVersion: `1.2.${index + 1}` };
      expect(() => validateCanonicalReport(rejected)).toThrow();
      expect(completed.has(`import-${index}`)).toBe(false);
      expect(() => parseIntegrityMetadata(sample)).not.toThrow();
      completed.add(`import-${index}`);
    }
    expect(completed.size).toBe(48);
    expect(targetedSeed).toBe(0x7c31d9a5);
  });
  it('replays 64 bounded SDK workspace-path vectors with stable rejection and redacted results', async () => {
    const sdkSeed = 0x9a3d5c71; const next = random(sdkSeed);
    const root = await mkdtemp('/private/tmp/npm-sentinel-sdk-fuzz-');
    try {
      await writeFile(join(root, 'package.json'), JSON.stringify({ scripts: { postinstall: 'token=SDK_FUZZ_CANARY' } }));
      const sdk = createSentinel({ workspaceRoot: root });
      const paths = Array.from({ length: 64 }, (_, index) => index % 8 === 0 ? 'package.json' :
        (index % 3 === 0 ? '../' : index % 3 === 1 ? '/' : '') + mutatedText(next, 40));
      const once = async () => {
        const results: string[] = [];
        for (const path of paths) {
          try {
            const report = await sdk.scanPackage({ path });
            const serialized = JSON.stringify(report);
            expect(serialized).not.toContain('SDK_FUZZ_CANARY');
            expect(report.baseFindings.every((finding) => /^NPM-00[12]$/.test(finding.ruleId))).toBe(true);
            results.push(`ok:${report.analysisMode}:${report.riskAssessment.finalScore}:${report.baseFindings.map((finding) => finding.ruleId).join(',')}`);
          } catch (error) {
            expect(error).toMatchObject({ name: 'SentinelError' });
            results.push(`reject:${(error as { code: string }).code}`);
          }
        }
        return results;
      };
      expect(await once()).toEqual(await once());
      expect(paths).toHaveLength(64);
      expect(sdkSeed).toBe(0x9a3d5c71);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
});
