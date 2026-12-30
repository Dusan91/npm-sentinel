import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const root = new URL('..', import.meta.url).pathname;
const cli = join(root, 'dist', 'cli.js');
const temporary = await mkdtemp('/private/tmp/npm-sentinel-terminal-check-');
const sensitiveDirectory = join(temporary, 'password=PATH_CANARY_81c2');
await mkdir(sensitiveDirectory);

function invoke(args) {
  const result = spawnSync(process.execPath, [cli, ...args], { cwd: sensitiveDirectory, encoding: 'utf8', timeout: 30_000 });
  if (result.error) throw result.error;
  return { exitCode: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

const assertNoCanaries = (result, canaries) => {
  for (const canary of canaries) {
    assert.equal(result.stdout.includes(canary), false, `stdout leaked ${canary}`);
    assert.equal(result.stderr.includes(canary), false, `stderr leaked ${canary}`);
  }
};

try {
  const canaries = [
    'UNQUOTED_CANARY_11a1', 'QUOTED_CANARY_22b2', 'JSON_CANARY_33c3', 'MULTILINE_CANARY_44d4',
    'URL_CANARY_55e5', 'ENCODED_URL_CANARY_66f6', 'USERINFO_CANARY_77a7', 'PATH_CANARY_81c2',
    'JS_CANARY_88b8', 'DEP_CANARY_99c9', 'INT_CANARY_a0d0', 'THREAT_CANARY_b1e1',
  ];
  const packagePath = join(sensitiveDirectory, 'package.json');
  const javascriptPath = join(sensitiveDirectory, 'setup.js');
  const lockfilePath = join(sensitiveDirectory, 'package-lock.json');
  const artifactPath = join(sensitiveDirectory, 'artifact.tgz');
  const contextPath = join(sensitiveDirectory, 'context.json');
  const threatJavaScriptName = `token=${canaries[11]}.js`;
  const threatJavaScriptPath = join(sensitiveDirectory, threatJavaScriptName);
  const lifecycle = [
    `token=${canaries[0]}`,
    `password='${canaries[1]}'`,
    `{"secret":"${canaries[2]}"}`,
    `authorization="Bearer ${canaries[3]}\ncontinued"`,
    `https://example.invalid/x?token=${canaries[4]}`,
    `https://example.invalid/x?%61pi%5Fkey=${canaries[5]}`,
    `https://${canaries[6]}@example.invalid/x`,
    '\u001b[31mterminal-control-canary\u001b[0m',
  ].join(' ');
  await writeFile(packagePath, JSON.stringify({ name: 'terminal-audit-app', version: '1.0.0', scripts: { postinstall: `curl ${lifecycle}` },
    dependencies: { 'safe-name': `https://registry.invalid/safe-name.tgz?token=${canaries[9]}` } }));
  await writeFile(javascriptPath, `eval("token=${canaries[8]}");`);
  await writeFile(lockfilePath, JSON.stringify({ name: 'terminal-audit-app', version: '1.0.0', lockfileVersion: 3,
    packages: { '': { name: 'terminal-audit-app', version: '1.0.0', dependencies: { 'safe-name': `https://registry.invalid/safe-name.tgz?token=${canaries[9]}` } },
      'node_modules/safe-name': { name: 'safe-name', version: '1.0.0', resolved: `https://registry.invalid/safe-name.tgz?token=${canaries[9]}` } } }));
  await writeFile(artifactPath, 'harmless synthetic artifact');
  await writeFile(threatJavaScriptPath, 'eval("inert");');
  await writeFile(contextPath, JSON.stringify({ packageIdentity: { name: 'terminal-audit-app', version: '1.0.0' }, packageJson: 'package.json',
    javascriptFiles: [{ path: threatJavaScriptName }] }));

  const expectedBadMetadata = `token=${canaries[10]} sha512-${createHash('sha512').update('different harmless bytes').digest('base64')}`;
  const cases = [
    ['package', [packagePath], ['SECURITY FINDINGS', 'Risk score:', 'Malware verdict: Unknown']],
    ['javascript', ['--js', javascriptPath, '--script'], ['JAVASCRIPT SECURITY FINDINGS', 'Risk score:', 'Malware verdict: Unknown']],
    ['dependencies', ['--deps', packagePath, '--lockfile', lockfilePath], ['ACTIVE DEPENDENCY SECURITY FINDINGS', 'Risk score:', 'Malware verdict: Unknown']],
    ['hash', ['--hash', artifactPath], ['Artifact Hash', 'unverified', 'Malware verdict: Unknown']],
    ['integrity', ['--integrity', artifactPath, '--expected', expectedBadMetadata], ['Package Integrity', 'Verification status:', 'Malware verdict: Unknown']],
    ['threat-context', ['--threats', '--context', contextPath], ['THREAT PATTERNS', 'Threat assessment:', 'Malware verdict: Unknown']],
  ];
  const formats = ['json', 'html', 'markdown', 'sarif'];
  for (const [mode, args, markers] of cases) {
    const result = invoke(args);
    assert.equal(result.exitCode, 0, `${mode} should succeed: ${result.stderr}`);
    for (const marker of markers) assert.ok((result.stdout + result.stderr).includes(marker), `${mode} missing ${marker}`);
    assert.equal((result.stdout + result.stderr).includes('\u001b'), false, `${mode} leaked terminal control characters`);
    assertNoCanaries(result, canaries);

    let jsonReport;
    for (const format of formats) {
      const outputPath = join(sensitiveDirectory, `report-${mode}.${format}`);
      const reportResult = invoke([...args, '--format', format, '--output', outputPath]);
      assert.equal(reportResult.exitCode, 0, `${mode}/${format} report failed: ${reportResult.stderr}`);
      assertNoCanaries(reportResult, canaries);
      assert.equal((reportResult.stdout + reportResult.stderr).includes('\u001b'), false, `${mode}/${format} leaked terminal control characters`);
      const output = await readFile(outputPath, 'utf8');
      assert.ok(output.length > 0, `${mode}/${format} report is empty`);
      assert.equal(canaries.some((canary) => output.includes(canary)), false, `${mode}/${format} report leaked a canary`);
      const reportMode = mode === 'threat-context' ? 'supply-chain-threats' : mode;
      if (format === 'json') {
        jsonReport = JSON.parse(output);
        assert.equal(jsonReport.analysisMode, reportMode);
        assert.equal(jsonReport.malwareVerdict, 'Unknown');
      } else if (format === 'sarif') {
        const sarif = JSON.parse(output);
        assert.equal(sarif.runs[0].properties.analysisMode, reportMode);
        assert.equal(sarif.runs[0].properties.malwareVerdict, 'Unknown');
        assert.equal(sarif.runs[0].properties.riskScore, jsonReport.riskAssessment.finalScore);
        for (const finding of jsonReport.baseFindings) assert.ok(sarif.runs[0].results.some((item) => item.ruleId === finding.ruleId));
      } else {
        const modeMarker = format === 'markdown' ? reportMode.replace(/[\\`*_{}\[\]()#+.!|~^-]/g, '\\$&') : reportMode;
        assert.ok(output.includes(modeMarker), `${mode}/${format} missing analysis mode`);
        assert.ok(output.includes('Unknown'), `${mode}/${format} missing malware verdict`);
        assert.ok(output.includes(`Risk score${format === 'markdown' ? ':' : ''} ${jsonReport.riskAssessment.finalScore}/100`), `${mode}/${format} risk score changed`);
        for (const finding of jsonReport.baseFindings) {
          const ruleMarker = format === 'markdown' ? finding.ruleId.replace(/[\\`*_{}\[\]()#+.!|~^-]/g, '\\$&') : finding.ruleId;
          assert.ok(output.includes(ruleMarker), `${mode}/${format} missing finding ${finding.ruleId}`);
        }
      }
    }
    const reportRisk = jsonReport.riskAssessment.finalScore;
    const terminalRisk = result.stdout.match(/Risk score: (\d+)\/100/);
    assert.equal(terminalRisk === null ? 0 : Number(terminalRisk[1]), reportRisk, `${mode} terminal risk score changed`);
    if (mode === 'hash') assert.ok(result.stdout.includes(jsonReport.integrity.status), `${mode} integrity state changed`);
    if (mode === 'integrity') for (const entry of jsonReport.integrity.results) {
      assert.ok(result.stdout.includes(entry.verificationStatus), 'integrity verification status changed');
    }
  }

  const missing = invoke([join(sensitiveDirectory, `missing-token=${canaries[0]}.json`)]);
  assert.equal(missing.exitCode, 1);
  assert.equal(missing.stdout.includes('RISK ASSESSMENT'), false, 'failed analysis printed a successful result');
  assertNoCanaries(missing, canaries);

  const invalid = invoke(['--format', 'json', packagePath]);
  assert.equal(invalid.exitCode, 2);
  assertNoCanaries(invalid, canaries);

  const reportA = join(sensitiveDirectory, 'baseline.json');
  const reportB = join(sensitiveDirectory, 'current.json');
  assert.equal(invoke([packagePath, '--format', 'json', '--output', reportA]).exitCode, 0);
  assert.equal(invoke([packagePath, '--format', 'json', '--output', reportB]).exitCode, 0);
  const comparison = invoke(['--compare', reportA, reportB]);
  assert.equal(comparison.exitCode, 0);
  assert.ok(comparison.stdout.includes('persistent'));
  assertNoCanaries(comparison, canaries);
  const comparisonError = invoke(['--compare', join(sensitiveDirectory, `missing-token=${canaries[0]}.json`), reportB]);
  assert.equal(comparisonError.exitCode, 1);
  assertNoCanaries(comparisonError, canaries);

  const oversizedOutputPath = join(sensitiveDirectory, 'oversized-output-package.json');
  const limitCanary = 'LIMIT_CANARY_c2f2';
  await writeFile(oversizedOutputPath, JSON.stringify({ scripts: { postinstall: `token=${limitCanary}${'x'.repeat(1_048_600)}` } }));
  const oversizedOutput = invoke([oversizedOutputPath]);
  assert.equal(oversizedOutput.exitCode, 1, 'redaction-limit rejection must fail analysis output');
  assert.equal(oversizedOutput.stdout, '', 'redaction-limit rejection must not flush partial success');
  assert.equal(oversizedOutput.stderr, '', 'redaction-limit rejection must not use a raw fallback');
  assert.equal(oversizedOutput.stdout.includes(limitCanary) || oversizedOutput.stderr.includes(limitCanary), false);
  console.log('Compiled terminal redaction and report checks passed (6 terminal modes, 24 report combinations, comparison, error paths, and fail-closed limit rejection).');
} finally {
  await rm(temporary, { recursive: true, force: true });
}
