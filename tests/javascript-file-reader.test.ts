import { mkdtemp, readFile, rm, symlink, writeFile, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  MAX_JAVASCRIPT_FILE_SIZE,
  readJavaScriptFile,
} from '../src/scanners/javascript-file-reader.js';

describe('readJavaScriptFile', () => {
  let temporaryDirectory: string | undefined;

  beforeEach(async () => {
    temporaryDirectory = undefined;
    temporaryDirectory = await mkdtemp(join(tmpdir(), 'npm-sentinel-reader-'));
  });

  afterEach(async () => {
    if (temporaryDirectory !== undefined) {
      await rm(temporaryDirectory, { recursive: true, force: true });
      temporaryDirectory = undefined;
    }
  });

  function pathInTemporaryDirectory(name: string): string {
    if (temporaryDirectory === undefined) {
      throw new Error('Temporary directory was not created.');
    }
    return join(temporaryDirectory, name);
  }

  it('T01 — reads a valid JavaScript file and returns its exact content', async () => {
    const source = 'const value = 42;\n';
    const filePath = pathInTemporaryDirectory('valid.js');
    await writeFile(filePath, source, 'utf8');

    await expect(readJavaScriptFile(filePath)).resolves.toBe(source);
  });

  it('T02 — reads an empty file as an empty string', async () => {
    const filePath = pathInTemporaryDirectory('empty.js');
    await writeFile(filePath, '');

    await expect(readJavaScriptFile(filePath)).resolves.toBe('');
  });

  it('T03 — preserves Serbian characters and emoji in UTF-8 content', async () => {
    const source = 'Zdravo, čćžšđ! 🌍🙂';
    const filePath = pathInTemporaryDirectory('utf8.js');
    await writeFile(filePath, source, 'utf8');

    await expect(readJavaScriptFile(filePath)).resolves.toBe(source);
  });

  it('T04 — accepts a file of MAX_JAVASCRIPT_FILE_SIZE minus one bytes', async () => {
    const filePath = pathInTemporaryDirectory('limit-minus-one.js');
    await writeFile(filePath, Buffer.alloc(MAX_JAVASCRIPT_FILE_SIZE - 1, 0x61));

    await expect(readJavaScriptFile(filePath)).resolves.toHaveLength(MAX_JAVASCRIPT_FILE_SIZE - 1);
  });

  it('T05 — accepts a file of exactly MAX_JAVASCRIPT_FILE_SIZE bytes', async () => {
    const filePath = pathInTemporaryDirectory('limit.js');
    await writeFile(filePath, Buffer.alloc(MAX_JAVASCRIPT_FILE_SIZE, 0x61));

    await expect(readJavaScriptFile(filePath)).resolves.toHaveLength(MAX_JAVASCRIPT_FILE_SIZE);
  });

  it('T06 — rejects a file of MAX_JAVASCRIPT_FILE_SIZE plus one bytes', async () => {
    const filePath = pathInTemporaryDirectory('limit-plus-one.js');
    await writeFile(filePath, Buffer.alloc(MAX_JAVASCRIPT_FILE_SIZE + 1, 0x61));

    await expect(readJavaScriptFile(filePath)).rejects.toThrow(
      `JavaScript file exceeds the ${MAX_JAVASCRIPT_FILE_SIZE}-byte size limit`,
    );
  });

  it('T07 — rejects a file of twice MAX_JAVASCRIPT_FILE_SIZE bytes', async () => {
    const filePath = pathInTemporaryDirectory('twice-limit.js');
    await writeFile(filePath, Buffer.alloc(MAX_JAVASCRIPT_FILE_SIZE * 2, 0x61));

    await expect(readJavaScriptFile(filePath)).rejects.toThrow(
      `JavaScript file exceeds the ${MAX_JAVASCRIPT_FILE_SIZE}-byte size limit`,
    );
  });

  it('T08 — rejects a symbolic link to a valid JavaScript file', async () => {
    const targetPath = pathInTemporaryDirectory('target.js');
    const linkPath = pathInTemporaryDirectory('linked.js');
    await writeFile(targetPath, 'const value = 1;');
    await symlink(targetPath, linkPath);

    await expect(readJavaScriptFile(linkPath)).rejects.toThrow('JavaScript file must not be a symbolic link');
  });

  it('T09 — rejects a dangling symbolic link', async () => {
    const targetPath = pathInTemporaryDirectory('missing-target.js');
    const linkPath = pathInTemporaryDirectory('dangling.js');
    await symlink(targetPath, linkPath);

    await expect(readJavaScriptFile(linkPath)).rejects.toThrow('JavaScript file must not be a symbolic link');
  });

  it('T10 — rejects a directory instead of a regular file', async () => {
    const directoryPath = pathInTemporaryDirectory('directory');
    await mkdir(directoryPath);

    await expect(readJavaScriptFile(directoryPath)).rejects.toThrow('JavaScript path is not a regular file');
  });

  it('T11 — rejects a nonexistent file', async () => {
    const filePath = pathInTemporaryDirectory('does-not-exist.js');

    await expect(readJavaScriptFile(filePath)).rejects.toThrow('Unable to inspect JavaScript file');
  });

  it('T12 — does not modify the original file content while reading', async () => {
    const source = 'const untouched = "original";';
    const filePath = pathInTemporaryDirectory('unchanged.js');
    await writeFile(filePath, source, 'utf8');

    await readJavaScriptFile(filePath);

    await expect(readFile(filePath, 'utf8')).resolves.toBe(source);
  });

  it('T13 — returns synthetic throw source exactly without executing it', async () => {
    const source = 'throw new Error("Execution detected");';
    const filePath = pathInTemporaryDirectory('throw-source.js');
    await writeFile(filePath, source, 'utf8');

    await expect(readJavaScriptFile(filePath)).resolves.toBe(source);
  });

  it('T14 — returns identical results when the same file is read twice', async () => {
    const source = 'const repeated = true;';
    const filePath = pathInTemporaryDirectory('repeated.js');
    await writeFile(filePath, source, 'utf8');

    const firstResult = await readJavaScriptFile(filePath);
    const secondResult = await readJavaScriptFile(filePath);

    expect(secondResult).toBe(firstResult);
  });

  it('T15 — enforces the size limit in UTF-8 bytes rather than string length', async () => {
    const repeatedCharacter = 'é';
    const source = repeatedCharacter.repeat(Math.floor(MAX_JAVASCRIPT_FILE_SIZE / 2) + 1);
    const filePath = pathInTemporaryDirectory('multibyte-over-limit.js');

    expect(source.length).toBeLessThan(MAX_JAVASCRIPT_FILE_SIZE);
    expect(Buffer.byteLength(source, 'utf8')).toBeGreaterThan(MAX_JAVASCRIPT_FILE_SIZE);
    await writeFile(filePath, source, 'utf8');

    await expect(readJavaScriptFile(filePath)).rejects.toThrow(
      `JavaScript file exceeds the ${MAX_JAVASCRIPT_FILE_SIZE}-byte size limit`,
    );
  });
});
