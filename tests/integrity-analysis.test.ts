import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { open as openFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { runCli } from '../src/cli.js';
import { readBoundedArtifact, MAX_INTEGRITY_ARTIFACT_BYTES, INTEGRITY_STREAM_CHUNK_BYTES } from '../src/integrity/artifact-reader.js';
import { hashArtifact } from '../src/integrity/integrity-hasher.js';
import { parseIntegrityMetadata, MAX_INTEGRITY_METADATA_LENGTH, MAX_INTEGRITY_METADATA_TOKENS } from '../src/integrity/integrity-metadata-parser.js';
import { analyzeIntegrity, MAX_INTEGRITY_FINDINGS, MAX_INTEGRITY_FINDING_TEXT_LENGTH } from '../src/integrity/integrity-detection-engine.js';
import { verifyIntegrity, MAX_INTEGRITY_METADATA_SOURCES } from '../src/integrity/integrity-verifier.js';
import { INTEGRITY_RULES } from '../src/integrity/integrity-detection.rules.js';
import { assessRisk } from '../src/risk/risk-scoring-engine.js';
import { RISK_WEIGHTS } from '../src/risk/risk.weights.js';
import { parsePackageLockText } from '../src/dependencies/lockfile-parser.js';

const originalExitCode = process.exitCode;
afterEach(() => { process.exitCode = originalExitCode; vi.restoreAllMocks(); });

interface TestFileHandlePrototype {
  read(buffer: Buffer, offset: number, length: number, position: number | null): Promise<{ bytesRead: number; buffer: Buffer }>;
}

async function inTempDirectory(run: (directory: string) => Promise<void> | void): Promise<void> {
  const directory = mkdtempSync(join(tmpdir(), 'npm-sentinel-integrity-'));
  try { await run(directory); } finally { rmSync(directory, { recursive: true, force: true }); }
}

async function captureCli(args: readonly string[]): Promise<{ stdout: string; stderr: string; exitCode: number | undefined }> {
  const stdout: string[] = [];
  const stderr: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...values: unknown[]) => stdout.push(values.map(String).join(' ')));
  vi.spyOn(console, 'error').mockImplementation((...values: unknown[]) => stderr.push(values.map(String).join(' ')));
  process.exitCode = undefined;
  await runCli(args);
  return { stdout: stdout.join('\n'), stderr: stderr.join('\n'), exitCode: process.exitCode };
}

function sri(algorithm: string, data: Buffer | string): string {
  return `${algorithm}-${createHash(algorithm).update(data).digest('base64')}`;
}

describe('streaming artifact reader and hashing', () => {
  it('matches the standard SHA-256, SHA-384, and SHA-512 abc vectors', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'abc.tgz');
      writeFileSync(path, 'abc');
      const result = await hashArtifact(path);
      expect(result.digests.map(({ algorithm, hex }) => [algorithm, hex])).toEqual([
        ['sha256', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
        ['sha384', 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7'],
        ['sha512', 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f'],
      ]);
    });
  });

  it('hashes empty, binary, modified, and multi-chunk artifacts as raw bytes', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'binary.tgz');
      writeFileSync(path, Buffer.alloc(0));
      const empty = await hashArtifact(path);
      expect(empty.artifactSize).toBe(0);
      expect(empty.digests[0]?.hex).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
      const binary = Buffer.from([0, 255, 128, 10, 13, 0xc3, 0x28]);
      writeFileSync(path, binary);
      const first = await hashArtifact(path);
      expect(first.digests[0]?.hex).toBe(createHash('sha256').update(binary).digest('hex'));
      writeFileSync(path, Buffer.from([0, 255, 128, 10, 13, 0xc3, 0x29]));
      expect((await hashArtifact(path)).digests[0]?.hex).not.toBe(first.digests[0]?.hex);
      const multiChunk = Buffer.alloc(INTEGRITY_STREAM_CHUNK_BYTES * 3 + 17, 0xa5);
      writeFileSync(path, multiChunk);
      expect((await hashArtifact(path)).digests[2]?.hex).toBe(createHash('sha512').update(multiChunk).digest('hex'));
    });
  });

  it('accepts the exact artifact byte ceiling and rejects one byte over', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'sparse.tgz');
      writeFileSync(path, '');
      truncateSync(path, MAX_INTEGRITY_ARTIFACT_BYTES);
      expect(await readBoundedArtifact(path, () => undefined)).toBe(MAX_INTEGRITY_ARTIFACT_BYTES);
      truncateSync(path, MAX_INTEGRITY_ARTIFACT_BYTES + 1);
      await expect(readBoundedArtifact(path, () => undefined)).rejects.toThrow('size limit');
    });
  }, 20_000);

  it('detects growth after opening and closes descriptors on success and failure paths', async () => {
    await inTempDirectory(async (directory) => {
      const growing = join(directory, 'growing.tgz');
      writeFileSync(growing, Buffer.from([1]));
      let grew = false;
      const descriptorDirectory = existsSync('/proc/self/fd') ? '/proc/self/fd' : '/dev/fd';
      const descriptorCount = () => readdirSync(descriptorDirectory).length;
      await expect(readBoundedArtifact(growing, () => {
        if (!grew) { grew = true; truncateSync(growing, MAX_INTEGRITY_ARTIFACT_BYTES + 1); }
      })).rejects.toThrow('size limit');

      const callbackFailure = join(directory, 'callback.tgz');
      writeFileSync(callbackFailure, 'bytes');
      const baseline = descriptorCount();
      expect(await readBoundedArtifact(callbackFailure, () => undefined)).toBe(5);
      expect(descriptorCount()).toBe(baseline);
      await expect(readBoundedArtifact(callbackFailure, () => { throw new Error('synthetic callback failure'); }))
        .rejects.toThrow('Unable to read artifact');
      expect(descriptorCount()).toBe(baseline);

      const probe = await openFile(callbackFailure, 'r');
      const fileHandlePrototype = Object.getPrototypeOf(probe) as TestFileHandlePrototype;
      await probe.close();
      const readSpy = vi.spyOn(fileHandlePrototype, 'read').mockRejectedValueOnce(new Error('forced read failure'));
      await expect(readBoundedArtifact(callbackFailure, () => undefined)).rejects.toThrow('Unable to read artifact');
      expect(readSpy).toHaveBeenCalledOnce();
      expect(descriptorCount()).toBe(baseline);
      readSpy.mockRestore();

      const oversized = join(directory, 'oversized.tgz');
      writeFileSync(oversized, '');
      truncateSync(oversized, MAX_INTEGRITY_ARTIFACT_BYTES + 1);
      await expect(readBoundedArtifact(oversized, () => undefined)).rejects.toThrow('size limit');
      expect(descriptorCount()).toBe(baseline);
    });
  }, 20_000);

  it('accounts for forced short reads and hashes all algorithms over multiple chunks', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'short-read.tgz');
      const input = Buffer.alloc(INTEGRITY_STREAM_CHUNK_BYTES + 31, 0xa7);
      writeFileSync(path, input);
      const probe = await openFile(path, 'r');
      const prototype = Object.getPrototypeOf(probe) as TestFileHandlePrototype;
      await probe.close();
      const originalRead = prototype.read;
      const shortReads = vi.spyOn(prototype, 'read').mockImplementation(function (
        this: TestFileHandlePrototype,
        buffer: Buffer,
        offset: number,
        length: number,
        position: number | null,
      ) {
        return originalRead.call(this, buffer, offset, Math.min(length, 7), position);
      });
      try {
        const chunks: Buffer[] = [];
        const size = await readBoundedArtifact(path, (chunk) => chunks.push(Buffer.from(chunk)));
        expect(size).toBe(input.length);
        expect(Buffer.concat(chunks)).toEqual(input);
        const hashes = await hashArtifact(path);
        for (const digest of hashes.digests) {
          expect(digest.hex).toBe(createHash(digest.algorithm).update(input).digest('hex'));
          expect(digest.base64).toBe(createHash(digest.algorithm).update(input).digest('base64'));
        }
      } finally {
        shortReads.mockRestore();
      }
    });
  });

  it('rejects missing files, directories, and final-component symlinks', async () => {
    await inTempDirectory(async (directory) => {
      const target = join(directory, 'target.tgz');
      const link = join(directory, 'link.tgz');
      writeFileSync(target, 'x');
      mkdirSync(join(directory, 'dir'));
      symlinkSync(target, link);
      await expect(readBoundedArtifact(join(directory, 'missing'), () => undefined)).rejects.toThrow('Unable to inspect artifact');
      await expect(readBoundedArtifact(join(directory, 'dir'), () => undefined)).rejects.toThrow('not a regular file');
      await expect(readBoundedArtifact(link, () => undefined)).rejects.toThrow('symbolic link');
      expect(existsSync(target)).toBe(true);
    });
  });
});

describe('SRI metadata parsing and verification', () => {
  it('validates SHA-256, SHA-384, and SHA-512 tokens and deduplicates identical tokens', () => {
    const metadata = `${sri('sha256', 'abc')} ${sri('sha384', 'abc')} ${sri('sha512', 'abc')} ${sri('sha256', 'abc')}`;
    const parsed = parseIntegrityMetadata(metadata);
    expect(parsed.invalidTokens).toEqual([]);
    expect(parsed.tokens.map((token) => token.algorithm)).toEqual(['sha256', 'sha384', 'sha512']);
    expect(parseIntegrityMetadata(`${sri('sha256', 'abc')} ${sri('sha256', 'xyz')}`).tokens).toHaveLength(2);
  });

  it('rejects invalid and noncanonical Base64 and algorithm-specific digest lengths', () => {
    const parsed = parseIntegrityMetadata('sha256-!!!! sha256-YWJj sha256-YWJj=');
    expect(parsed.invalidTokens).toHaveLength(3);
    expect(parseIntegrityMetadata(`sha256-${Buffer.alloc(33).toString('base64')}`).invalidTokens).toHaveLength(1);
  });

  it('recognizes weak algorithms, unsupported algorithms, and unsupported SRI option syntax', () => {
    const weak = parseIntegrityMetadata(sri('sha1', 'abc'));
    const md5 = parseIntegrityMetadata(sri('md5', 'abc'));
    const unsupported = parseIntegrityMetadata(`sha224-${Buffer.alloc(28).toString('base64')}`);
    const syntax = parseIntegrityMetadata(`${sri('sha256', 'abc')}?option`);
    expect(weak.tokens[0]?.strength).toBe('weak');
    expect(md5.tokens[0]?.strength).toBe('weak');
    expect(unsupported.tokens[0]?.strength).toBe('unsupported');
    expect(syntax.unsupportedSyntax).toHaveLength(1);
  });

  it('enforces exact metadata length and token count boundaries', () => {
    expect(parseIntegrityMetadata('x'.repeat(MAX_INTEGRITY_METADATA_LENGTH)).invalidTokens).toHaveLength(1);
    expect(() => parseIntegrityMetadata('x'.repeat(MAX_INTEGRITY_METADATA_LENGTH + 1))).toThrow('code-unit limit');
    const token = sri('sha256', 'abc');
    expect(parseIntegrityMetadata(Array(MAX_INTEGRITY_METADATA_TOKENS).fill(token).join(' ')).tokens).toHaveLength(1);
    expect(() => parseIntegrityMetadata(Array(MAX_INTEGRITY_METADATA_TOKENS + 1).fill(token).join(' '))).toThrow('token limit');
  });

  it('preserves bounded integrity metadata from an explicitly parsed lockfile record', () => {
    const accepted = parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {}, 'node_modules/example': { integrity: 'x'.repeat(MAX_INTEGRITY_METADATA_LENGTH) },
    } }), 'synthetic-lock');
    expect(accepted.packages[0]?.integrity).toHaveLength(MAX_INTEGRITY_METADATA_LENGTH);
    expect(() => parsePackageLockText(JSON.stringify({ lockfileVersion: 3, packages: {
      '': {}, 'node_modules/example': { integrity: 'x'.repeat(MAX_INTEGRITY_METADATA_LENGTH + 1) },
    } }), 'synthetic-lock')).toThrow('text length limit');
  });

  it('verifies matching and mismatching digests with strongest-supported semantics', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'abc.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      for (const algorithm of ['sha256', 'sha384', 'sha512']) {
        expect(verifyIntegrity(hashes, [{ identity: `expected-${algorithm}`, metadata: sri(algorithm, 'abc') }]).status).toBe('match');
      }
      expect(verifyIntegrity(hashes, [{ identity: 'expected', metadata: sri('sha256', 'different') }]).status).toBe('mismatch');
      const strongestWrong = `${sri('sha256', 'abc')} ${sri('sha512', 'different')}`;
      expect(verifyIntegrity(hashes, [{ identity: 'expected', metadata: strongestWrong }]).status).toBe('mismatch');
      const alternative = `${sri('sha256', 'different')} ${sri('sha256', 'abc')}`;
      expect(verifyIntegrity(hashes, [{ identity: 'expected', metadata: alternative }]).status).toBe('match');
    });
  });

  it('fails closed for malformed or unsupported tokens without weakening supported digest selection', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'abc.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      const sha256Match = sri('sha256', 'abc');
      const sha256Wrong = sri('sha256', 'different');
      const sha512Match = sri('sha512', 'abc');
      const sha512Wrong = sri('sha512', 'different');
      const sha384Short = `sha384-${Buffer.from('short').toString('base64')}`;
      const sha512Short = `sha512-${Buffer.from('short').toString('base64')}`;

      for (const malformed of [sha512Short, sha384Short]) {
        const result = analyzeIntegrity(verifyIntegrity(hashes, [{ identity: 'malformed-strong', metadata: `${malformed} ${sha256Match}` }]));
        expect(result.verification.status).toBe('invalid-metadata');
        expect(result.verification.entries[0]?.selectedAlgorithm).toBe('sha256');
        expect(result.findings.map((finding) => finding.ruleId)).toContain('INT-002');
      }
      const unsupportedSyntax = analyzeIntegrity(verifyIntegrity(hashes, [{
        identity: 'unsupported-options', metadata: `${sha512Wrong}?unsupported-option ${sha256Match}`,
      }]));
      expect(unsupportedSyntax.verification.status).toBe('unsupported-syntax');
      expect(unsupportedSyntax.findings.map((finding) => finding.ruleId)).toContain('INT-004');

      const mixedMalformed = verifyIntegrity(hashes, [{ identity: 'mixed-invalid', metadata: `${sha256Match} sha256-!!!!` }]);
      expect(mixedMalformed.status).toBe('invalid-metadata');
      const malformedAndMismatch = analyzeIntegrity(verifyIntegrity(hashes, [{
        identity: 'invalid-and-mismatch', metadata: `${sha512Short} ${sha256Wrong}`,
      }]));
      expect(malformedAndMismatch.verification.status).toBe('invalid-metadata');
      expect(malformedAndMismatch.findings.map((finding) => finding.ruleId)).toEqual(['INT-001', 'INT-002']);
      const mixedUnsupported = verifyIntegrity(hashes, [{
        identity: 'mixed-unsupported', metadata: `${sha256Match} sha224-${Buffer.alloc(28).toString('base64')}`,
      }]);
      expect(mixedUnsupported.status).toBe('unsupported-algorithm');

      expect(verifyIntegrity(hashes, [{ identity: 'stronger-mismatch', metadata: `${sha512Wrong} ${sha256Match}` }]).status)
        .toBe('mismatch');
      expect(verifyIntegrity(hashes, [{ identity: 'stronger-match', metadata: `${sha512Match} ${sha256Wrong}` }]).status)
        .toBe('match');
      expect(verifyIntegrity(hashes, [{ identity: 'alternatives-match', metadata: `${sha512Wrong} ${sha512Match}` }]).status)
        .toBe('match');
      expect(verifyIntegrity(hashes, [{ identity: 'alternatives-mismatch', metadata: `${sha512Wrong} ${sri('sha512', 'other')}` }]).status)
        .toBe('mismatch');

      const weakAndSupported = analyzeIntegrity(verifyIntegrity(hashes, [{
        identity: 'weak-and-supported', metadata: `${sri('sha1', 'abc')} ${sha256Match}`,
      }]));
      expect(weakAndSupported.verification.status).toBe('match');
      expect(weakAndSupported.findings.map((finding) => finding.ruleId)).toContain('INT-003');
    });
  });

  it('does not let a successful source hide an invalid or unsupported required source', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'abc.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      const success = { identity: 'source-a-success', metadata: sri('sha256', 'abc') };
      for (const failed of [
        { identity: 'source-b-invalid', metadata: 'sha512-!!!!' },
        { identity: 'source-b-unsupported', metadata: `sha224-${Buffer.alloc(28).toString('base64')}` },
      ]) {
        const result = verifyIntegrity(hashes, [success, failed]);
        expect(result.entries.map((entry) => entry.status)).toContain('match');
        expect(result.status).not.toBe('match');
      }
    });
  });

  it('validates the programmatic calculated-hash object and does not invoke accessors', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'abc.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      const expected = [{ identity: 'expected', metadata: sri('sha256', 'abc') }];
      for (const digests of [
        hashes.digests.slice(0, 2),
        hashes.digests.map((digest, index) => index === 0 ? { ...digest, algorithm: 'sha224' } : digest),
        hashes.digests.map((digest, index) => index === 0 ? { ...digest, bytes: 31 } : digest),
        hashes.digests.map((digest, index) => index === 0 ? { ...digest, hex: digest.hex.toUpperCase() } : digest),
        hashes.digests.map((digest, index) => index === 0 ? { ...digest, base64: `${digest.base64}!` } : digest),
        hashes.digests.map((digest, index) => index === 0 ? { ...digest, base64: 'A'.repeat(1_000_000) } : digest),
        hashes.digests.map((digest, index) => index === 0 ? { ...digest, hex: '00'.repeat(32) } : digest),
      ]) {
        expect(() => verifyIntegrity({ ...hashes, digests } as never, expected)).toThrow();
      }
      expect(() => verifyIntegrity({ ...hashes, artifactSize: MAX_INTEGRITY_ARTIFACT_BYTES + 1 }, expected)).toThrow('artifact size');
      expect(() => verifyIntegrity({ ...hashes, artifactIdentity: 'x'.repeat(4_097) }, expected)).toThrow('artifact identity');

      let invoked = false;
      const getterDigest = Object.defineProperty({ ...hashes.digests[0]! }, 'base64', {
        get() { invoked = true; return hashes.digests[0]!.base64; },
      });
      expect(() => verifyIntegrity({ ...hashes, digests: [getterDigest, ...hashes.digests.slice(1)] } as never, expected))
        .toThrow('own data property');
      expect(invoked).toBe(false);
      const getterArtifact = Object.defineProperty({ ...hashes }, 'artifactIdentity', {
        get() { invoked = true; return hashes.artifactIdentity; },
      });
      expect(() => verifyIntegrity(getterArtifact as never, expected)).toThrow('own data property');
      expect(invoked).toBe(false);
    });
  });

  it('returns distinct missing, invalid, unsupported, weak, and unverified states', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'abc.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      const cases = [
        [{ identity: 'missing' }, 'missing-metadata'],
        [{ identity: 'invalid', metadata: 'sha256-!!!!' }, 'invalid-metadata'],
        [{ identity: 'unsupported', metadata: `sha224-${Buffer.alloc(28).toString('base64')}` }, 'unsupported-algorithm'],
        [{ identity: 'weak', metadata: sri('sha1', 'abc') }, 'weak-algorithm'],
      ] as const;
      for (const [source, expected] of cases) expect(verifyIntegrity(hashes, [source]).status).toBe(expected);
      expect(verifyIntegrity(hashes, []).status).toBe('unverified');
    });
  });

  it('reports incompatible independent constraints but accepts overlapping alternatives', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'abc.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      const conflict = verifyIntegrity(hashes, [
        { identity: 'lock-a', metadata: sri('sha256', 'abc') },
        { identity: 'lock-b', metadata: sri('sha256', 'different') },
      ]);
      expect(conflict.hasConflictingMetadata).toBe(true);
      expect(conflict.status).toBe('conflicting-metadata');
      const alternatives = verifyIntegrity(hashes, [
        { identity: 'source-a', metadata: `${sri('sha256', 'abc')} ${sri('sha256', 'other')}` },
        { identity: 'source-b', metadata: `${sri('sha256', 'third')} ${sri('sha256', 'abc')}` },
      ]);
      expect(alternatives.hasConflictingMetadata).toBe(false);
      const immutableSources = [{ identity: 'source', metadata: sri('sha256', 'abc') }];
      const before = JSON.stringify(immutableSources);
      verifyIntegrity(hashes, immutableSources);
      expect(JSON.stringify(immutableSources)).toBe(before);
    });
  });

  it('bounds metadata identities and source count', async () => {
    const artifact = { artifactIdentity: 'a', artifactSize: 1, digests: [
      { algorithm: 'sha256' as const, hex: '00'.repeat(32), base64: Buffer.alloc(32).toString('base64'), bytes: 32 },
      { algorithm: 'sha384' as const, hex: '00'.repeat(48), base64: Buffer.alloc(48).toString('base64'), bytes: 48 },
      { algorithm: 'sha512' as const, hex: '00'.repeat(64), base64: Buffer.alloc(64).toString('base64'), bytes: 64 },
    ] };
    expect(verifyIntegrity(artifact, Array.from({ length: MAX_INTEGRITY_METADATA_SOURCES }, (_, index) => ({ identity: `id-${index}` }))).entries).toHaveLength(MAX_INTEGRITY_METADATA_SOURCES);
    expect(() => verifyIntegrity(artifact, Array.from({ length: MAX_INTEGRITY_METADATA_SOURCES + 1 }, (_, index) => ({ identity: `id-${index}` }))))
      .toThrow('source count');
    expect(() => verifyIntegrity(artifact, [{ identity: 'x'.repeat(4_097) }])).toThrow('identity');
    let invoked = false;
    const accessorSource = Object.defineProperty({ metadata: sri('sha256', 'abc') }, 'identity', {
      get() { invoked = true; return 'source'; },
    });
    expect(() => verifyIntegrity(artifact, [accessorSource as never])).toThrow('own data property');
    expect(invoked).toBe(false);
  });
});

describe('integrity findings and risk integration', () => {
  it('defines all six integrity rules with the specified severity and weights', () => {
    expect(Object.values(INTEGRITY_RULES).map(({ id, severity, weight }) => [id, severity, weight])).toEqual([
      ['INT-001', 'critical', 70], ['INT-002', 'medium', 15], ['INT-003', 'medium', 15],
      ['INT-004', 'low', 5], ['INT-005', 'high', 30], ['INT-006', 'medium', 15],
    ]);
  });

  it('emits all applicable rules with specified weights and stable order', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'empty.tgz');
      writeFileSync(path, '');
      const hashes = await hashArtifact(path);
      const verification = verifyIntegrity(hashes, [
        { identity: 'bad', metadata: `sha256-!!!! ${sri('sha1', '')} sha224-${Buffer.alloc(28).toString('base64')}` },
      ]);
      const analysis = analyzeIntegrity(verification);
      expect(analysis.findings.map((finding) => finding.ruleId)).toEqual(['INT-002', 'INT-003', 'INT-004', 'INT-006']);
      expect(RISK_WEIGHTS).toMatchObject({ 'INT-001': 70, 'INT-002': 15, 'INT-003': 15,
        'INT-004': 5, 'INT-005': 30, 'INT-006': 15 });
      expect(analysis.findings).toEqual(analyzeIntegrity(verification).findings);
      expect(MAX_INTEGRITY_FINDINGS).toBe(512);
      expect(MAX_INTEGRITY_FINDING_TEXT_LENGTH).toBe(1_048_576);
    });
  });

  it('keeps distinct artifact identities independent in deterministic risk scoring', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'artifact.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      const findings = analyzeIntegrity(verifyIntegrity(hashes, [
        { identity: 'expected', metadata: sri('sha256', 'different') },
      ])).findings;
      const duplicateArtifact = findings.map((finding) => ({ ...finding, artifactIdentity: `${finding.artifactIdentity}-copy` }));
      const score = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [],
        integrityFindings: [...findings, ...duplicateArtifact] });
      expect(score.originalFindingCount).toBe(2);
      expect(score.uniqueFindingCount).toBe(2);
      expect(score.rawWeightedScore).toBe(140);
      let invoked = false;
      const accessorFinding = Object.defineProperty({ ...findings[0]! }, 'artifactIdentity', {
        get() { invoked = true; return 'unsafe'; },
      });
      expect(() => assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [],
        integrityFindings: [accessorFinding as never] })).toThrow('data property');
      expect(invoked).toBe(false);
    });
  });

  it('reports independent conflicts without treating same-source alternative digests as conflicts', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'artifact.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      const result = analyzeIntegrity(verifyIntegrity(hashes, [
        { identity: 'first', metadata: sri('sha256', 'abc') },
        { identity: 'second', metadata: sri('sha256', 'different') },
      ]));
      expect(result.findings.map((finding) => finding.ruleId)).toEqual(['INT-001', 'INT-005']);
      expect(result.findings.find((finding) => finding.ruleId === 'INT-005')?.conflictEvidence).toEqual([
        { algorithm: 'sha256', sourceIdentities: ['first', 'second'] },
      ]);
      expect(assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [],
        integrityFindings: result.findings }).rawWeightedScore).toBe(100);
      const noMetadata = analyzeIntegrity(verifyIntegrity(hashes, [{ identity: 'missing' }]));
      expect(noMetadata.verification.status).toBe('missing-metadata');
      expect(noMetadata.findings).toEqual([]);
    });
  });

  it('attributes global three-source conflicts deterministically and bounds conflict evidence', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'artifact.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      const constraint = (value: string) => sri('sha256', value);
      const sources = [
        { identity: 'source-c', metadata: `${constraint('a')} ${constraint('c')}` },
        { identity: 'source-a', metadata: `${constraint('a')} ${constraint('b')}` },
        { identity: 'source-b', metadata: `${constraint('b')} ${constraint('c')}` },
      ];
      const first = analyzeIntegrity(verifyIntegrity(hashes, sources));
      const reordered = analyzeIntegrity(verifyIntegrity(hashes, [...sources].reverse()));
      const conflict = first.findings.find((finding) => finding.ruleId === 'INT-005');
      expect(conflict?.conflictEvidence).toEqual([{
        algorithm: 'sha256', sourceIdentities: ['source-a', 'source-b', 'source-c'],
      }]);
      expect(first.findings).toEqual(reordered.findings);
      expect(first.findings.filter((finding) => finding.ruleId === 'INT-005')).toHaveLength(1);
      expect(assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [],
        integrityFindings: first.findings }).ruleBreakdown.find((rule) => rule.ruleId === 'INT-005')?.weightPerFinding).toBe(30);

      const manySources = Array.from({ length: MAX_INTEGRITY_METADATA_SOURCES }, (_, index) => ({
        identity: `source-${index.toString().padStart(2, '0')}`,
        metadata: constraint(`unique-${index}`),
      }));
      const boundedConflict = analyzeIntegrity(verifyIntegrity(hashes, manySources)).findings
        .find((finding) => finding.ruleId === 'INT-005');
      expect(boundedConflict?.conflictEvidence?.[0]?.sourceIdentities).toHaveLength(MAX_INTEGRITY_METADATA_SOURCES);
      expect(() => verifyIntegrity(hashes, [manySources[0]!, manySources[0]!])).toThrow('Duplicate integrity metadata identity');

      const twoAlgorithmConflicts = analyzeIntegrity(verifyIntegrity(hashes, [
        { identity: 'alpha-256', metadata: sri('sha256', 'one') },
        { identity: 'beta-256', metadata: sri('sha256', 'two') },
        { identity: 'alpha-512', metadata: sri('sha512', 'one') },
        { identity: 'beta-512', metadata: sri('sha512', 'two') },
      ])).findings.filter((finding) => finding.ruleId === 'INT-005');
      expect(twoAlgorithmConflicts).toHaveLength(1);
      expect(twoAlgorithmConflicts[0]?.conflictEvidence?.map((evidence) => evidence.algorithm)).toEqual(['sha256', 'sha512']);
      const conflictScore = assessRisk({ lifecycleFindings: [], javascriptFindings: [], obfuscationFindings: [],
        integrityFindings: twoAlgorithmConflicts });
      expect(conflictScore.ruleBreakdown.find((rule) => rule.ruleId === 'INT-005')).toMatchObject({ findingCount: 1, weightPerFinding: 30 });

      const differentAlgorithms = verifyIntegrity(hashes, [
        { identity: 'sha256-source', metadata: sri('sha256', 'one') },
        { identity: 'sha512-source', metadata: sri('sha512', 'two') },
      ]);
      expect(differentAlgorithms.hasConflictingMetadata).toBe(false);
    });
  });

  it('accepts an exact metadata identity ceiling and rejects one code unit over', async () => {
    await inTempDirectory(async (directory) => {
      const path = join(directory, 'artifact.tgz');
      writeFileSync(path, 'abc');
      const hashes = await hashArtifact(path);
      expect(verifyIntegrity(hashes, [{ identity: 'i'.repeat(4_096) }]).entries).toHaveLength(1);
      expect(() => verifyIntegrity(hashes, [{ identity: 'i'.repeat(4_097) }])).toThrow('identity');
    });
  });
});

describe('integrity CLI', () => {
  it('supports hash-only, matching, mismatch, invalid, unsupported, and selected lockfile modes', async () => {
    await inTempDirectory(async (directory) => {
      const artifact = join(directory, 'pkg.tgz');
      const lockfile = join(directory, 'package-lock.json');
      writeFileSync(artifact, 'safe synthetic bytes');
      const matching = sri('sha256', 'safe synthetic bytes');
      const hash = await captureCli(['--hash', artifact]);
      expect(hash.exitCode).toBe(0);
      expect(hash.stdout).toContain('Verification status: unverified (hash-only');
      expect(hash.stdout).toContain('Artifact size: 20 bytes');
      expect(hash.stdout).toContain('Malware verdict: Unknown');

      const match = await captureCli(['--integrity', artifact, '--expected', matching]);
      expect(match.exitCode).toBe(0);
      expect(match.stdout).toContain('Verification status: match');
      for (const algorithm of ['sha384', 'sha512']) {
        const strongMatch = await captureCli(['--integrity', artifact, '--expected', sri(algorithm, 'safe synthetic bytes')]);
        expect(strongMatch.exitCode).toBe(0);
        expect(strongMatch.stdout).toContain('Verification status: match');
      }
      const mismatch = await captureCli(['--integrity', artifact, '--expected', sri('sha256', 'changed')]);
      expect(mismatch.exitCode).toBe(0);
      expect(mismatch.stdout).toContain('INT-001');
      expect(mismatch.stdout).toContain('Risk score: 70/100');
      const invalid = await captureCli(['--integrity', artifact, '--expected', 'sha256-!!!!']);
      expect(invalid.exitCode).toBe(0);
      expect(invalid.stdout).toContain('invalid-metadata');
      expect(invalid.stdout).toContain('INT-002');
      const unsupported = await captureCli(['--integrity', artifact, '--expected', `sha224-${Buffer.alloc(28).toString('base64')}`]);
      expect(unsupported.exitCode).toBe(0);
      expect(unsupported.stdout).toContain('unsupported-algorithm');
      expect(unsupported.stdout).toContain('INT-004');
      expect(unsupported.stdout).toContain('Risk score: 5/100');

      const downgraded = await captureCli(['--integrity', artifact, '--expected',
        `sha512-${Buffer.from('short').toString('base64')} ${matching}`]);
      expect(downgraded.exitCode).toBe(0);
      expect(downgraded.stdout).toContain('Verification status: invalid-metadata');
      expect(downgraded.stdout).not.toContain('Verification status: match');
      expect(downgraded.stdout).toContain('INT-002');
      expect(downgraded.stdout).toContain('Risk score: 15/100');
      const unsupportedSyntax = await captureCli(['--integrity', artifact, '--expected',
        `${sri('sha512', 'different')}?option ${matching}`]);
      expect(unsupportedSyntax.stdout).toContain('Verification status: unsupported-syntax');
      expect(unsupportedSyntax.stdout).toContain('INT-004');
      const weakOnly = await captureCli(['--integrity', artifact, '--expected', sri('sha1', 'safe synthetic bytes')]);
      expect(weakOnly.stdout).toContain('Verification status: weak-algorithm');
      expect(weakOnly.stdout).toContain('Risk score: 15/100');

      writeFileSync(lockfile, JSON.stringify({ lockfileVersion: 3, packages: {
        '': {}, 'node_modules/example': { version: '1.0.0', integrity: matching },
      } }));
      const fromLock = await captureCli(['--integrity', artifact, '--lockfile', lockfile,
        '--package-path', 'node_modules/example']);
      expect(fromLock.exitCode).toBe(0);
      expect(fromLock.stdout).toContain('Expected metadata source: lockfile:');
      expect(fromLock.stdout).toContain('Verification status: match');
      writeFileSync(lockfile, '{"lockfileVersion":3,"packages":{"":{},"node_modules/example":{"version":"1.0.0"}}}');
      const missing = await captureCli(['--integrity', artifact, '--lockfile', lockfile,
        '--package-path', 'node_modules/example']);
      expect(missing.exitCode).toBe(0);
      expect(missing.stdout).toContain('Verification status: missing-metadata');
      expect(missing.stdout).toContain('Integrity findings: 0');
    });
  });

  it('rejects malformed arguments and emits no successful partial report after operational failure', async () => {
    await inTempDirectory(async (directory) => {
      const invalidArgs = await captureCli(['--integrity', join(directory, 'missing.tgz'), '--expected']);
      expect(invalidArgs.exitCode).toBe(2);
      expect(invalidArgs.stdout).toBe('');
      const missingFile = await captureCli(['--hash', join(directory, 'missing.tgz')]);
      expect(missingFile.exitCode).toBe(1);
      expect(missingFile.stdout).toBe('');
      const badLock = join(directory, 'bad-lock.json');
      const artifact = join(directory, 'artifact.tgz');
      writeFileSync(artifact, 'x');
      writeFileSync(badLock, '{');
      const failure = await captureCli(['--integrity', artifact, '--lockfile', badLock, '--package-path', 'node_modules/x']);
      expect(failure.exitCode).toBe(1);
      expect(failure.stdout).toBe('');
      const validLock = join(directory, 'valid-lock.json');
      writeFileSync(validLock, '{"lockfileVersion":3,"packages":{"":{}}}');
      const absentRecord = await captureCli(['--integrity', artifact, '--lockfile', validLock, '--package-path', 'node_modules/nope']);
      expect(absentRecord.exitCode).toBe(1);
      expect(absentRecord.stdout).toBe('');
    });
  });

  it('sanitizes terminal-control metadata and never executes artifact content', async () => {
    await inTempDirectory(async (directory) => {
      const artifact = join(directory, 'inert.tgz');
      const marker = join(directory, 'executed');
      writeFileSync(artifact, `writeFileSync(${JSON.stringify(marker)})`);
      const result = await captureCli(['--integrity', artifact, '--expected', `bad\u001b[31m`]);
      expect(result.exitCode).toBe(0);
      expect(result.stdout).not.toContain('\u001b');
      expect(existsSync(marker)).toBe(false);
    });
  });

  it('accepts the exact selected package-path limit and rejects limit plus one', async () => {
    await inTempDirectory(async (directory) => {
      const artifact = join(directory, 'artifact.tgz');
      const lockfile = join(directory, 'package-lock.json');
      writeFileSync(artifact, 'abc');
      const targetLength = 2_048;
      let selectedPath: string | undefined;
      for (let initialNameLength = 1; initialNameLength <= 214 && selectedPath === undefined; initialNameLength += 1) {
        let prefix = `node_modules/${'a'.repeat(initialNameLength)}`;
        while (prefix.length < targetLength) {
          const finalNameLength = targetLength - prefix.length - '/node_modules/'.length;
          if (finalNameLength >= 1 && finalNameLength <= 214) {
            selectedPath = `${prefix}/node_modules/${'a'.repeat(finalNameLength)}`;
            break;
          }
          prefix += '/node_modules/a';
        }
      }
      if (selectedPath === undefined || selectedPath.length !== targetLength) throw new Error('Unable to construct exact package path boundary.');
      writeFileSync(lockfile, JSON.stringify({ lockfileVersion: 3, packages: {
        '': {}, [selectedPath]: { version: '1.0.0', integrity: sri('sha256', 'abc') },
      } }));
      const accepted = await captureCli(['--integrity', artifact, '--lockfile', lockfile, '--package-path', selectedPath]);
      expect(accepted.exitCode).toBe(0);
      expect(accepted.stdout).toContain('Verification status: match');
      const rejected = await captureCli(['--integrity', artifact, '--lockfile', lockfile, '--package-path', `${selectedPath}x`]);
      expect(rejected.exitCode).toBe(1);
      expect(rejected.stdout).toBe('');
    });
  });

  it('scores a matching empty artifact with INT-006 and does not change matching digest scores', async () => {
    await inTempDirectory(async (directory) => {
      const artifact = join(directory, 'empty.tgz');
      writeFileSync(artifact, '');
      const result = await captureCli(['--integrity', artifact, '--expected', sri('sha256', Buffer.alloc(0))]);
      expect(result.exitCode).toBe(0);
      expect(result.stdout).toContain('Verification status: match');
      expect(result.stdout).toContain('INT-006');
      expect(result.stdout).toContain('Risk score: 15/100');
    });
  });
});
