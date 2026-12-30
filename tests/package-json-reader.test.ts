import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtemp, readFile, rm, writeFile, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { scanLifecycleScripts } from '../src/scanners/lifecycle-scanner.js';
import { readPackageJson } from '../src/scanners/package-json-reader.js';
import { MAX_PACKAGE_JSON_BYTES } from '../src/scanners/package-json-reader.js';

describe('readPackageJson', () => {
  let testDirectory: string | undefined;

  beforeEach(async () => {
    testDirectory = undefined;
    testDirectory = await mkdtemp(path.join(tmpdir(), 'npm-sentinel-'));
  });

  afterEach(async () => {
    if (testDirectory !== undefined) {
      await rm(testDirectory, { recursive: true, force: true });
    }
  });

  function getTestDirectory(): string {
    if (testDirectory === undefined) {
      throw new Error('Test directory was not created');
    }

    return testDirectory;
  }

  it('reads a valid package.json and returns its exact content as an object', async () => {
    const packageJson = {
      name: 'example-package',
      version: '1.2.3',
      scripts: { postinstall: 'node setup.js' },
    };
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, JSON.stringify(packageJson), 'utf8');

    await expect(readPackageJson(filePath)).resolves.toEqual(packageJson);
  });

  it('reads a package without scripts', async () => {
    const packageJson = { name: 'no-scripts-package', version: '1.0.0' };
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, JSON.stringify(packageJson), 'utf8');

    await expect(readPackageJson(filePath)).resolves.toEqual(packageJson);
  });

  it('accepts an empty JSON object', async () => {
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, '{}', 'utf8');

    await expect(readPackageJson(filePath)).resolves.toEqual({});
  });

  it('accepts the exact bounded manifest size and rejects one byte over', async () => {
    const exactPath = path.join(getTestDirectory(), 'exact.json');
    const exact = `{}${' '.repeat(MAX_PACKAGE_JSON_BYTES - 2)}`;
    await writeFile(exactPath, exact, 'utf8');
    await expect(readPackageJson(exactPath)).resolves.toEqual({});
    const overPath = path.join(getTestDirectory(), 'over.json');
    await writeFile(overPath, `${exact} `, 'utf8');
    await expect(readPackageJson(overPath)).rejects.toThrow(/Unable to read Package JSON/);
  });

  it('rejects a final-component symlink', async () => {
    const realPath = path.join(getTestDirectory(), 'real.json');
    const linkPath = path.join(getTestDirectory(), 'link.json');
    await writeFile(realPath, '{}', 'utf8');
    await symlink(realPath, linkPath);
    await expect(readPackageJson(linkPath)).rejects.toThrow(/Unable to read Package JSON/);
  });

  it('preserves non-string script values for the scanner to validate', async () => {
    const packageJson = {
      scripts: {
        preinstall: 42,
        install: null,
        postinstall: { command: 'node setup.js' },
      },
    };
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, JSON.stringify(packageJson), 'utf8');

    await expect(readPackageJson(filePath)).resolves.toEqual(packageJson);
  });

  it('reports a missing file with the expected message and original cause', async () => {
    const filePath = path.join(getTestDirectory(), 'missing-package.json');

    await expect(readPackageJson(filePath)).rejects.toMatchObject({
      message: `Package JSON file not found: ${filePath}`,
      cause: expect.objectContaining({ code: 'ENOENT' }),
    });
  });

  it('reports malformed JSON with the expected message and parse error cause', async () => {
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, '{"name":', 'utf8');

    await expect(readPackageJson(filePath)).rejects.toMatchObject({
      message: `Invalid JSON in Package JSON file: ${filePath}`,
      cause: expect.any(SyntaxError),
    });
  });

  it('reports an empty file as invalid JSON with the parse error cause', async () => {
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, '', 'utf8');

    await expect(readPackageJson(filePath)).rejects.toMatchObject({
      message: `Invalid JSON in Package JSON file: ${filePath}`,
      cause: expect.any(SyntaxError),
    });
  });

  it('rejects null as the root value', async () => {
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, 'null', 'utf8');

    await expect(readPackageJson(filePath)).rejects.toThrow(
      'Package JSON must contain a JSON object',
    );
  });

  it('rejects an array as the root value', async () => {
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, '[]', 'utf8');

    await expect(readPackageJson(filePath)).rejects.toThrow(
      'Package JSON must contain a JSON object',
    );
  });

  it.each([
    ['a string', '"package"'],
    ['a number', '42'],
    ['a boolean', 'true'],
  ])('rejects a primitive root value (%s)', async (_description, content) => {
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, content, 'utf8');

    await expect(readPackageJson(filePath)).rejects.toThrow(
      'Package JSON must contain a JSON object',
    );
  });

  it('rejects null as the scripts value', async () => {
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, '{"scripts":null}', 'utf8');

    await expect(readPackageJson(filePath)).rejects.toThrow(
      'Package JSON "scripts" field must be an object',
    );
  });

  it('rejects an array as the scripts value', async () => {
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, '{"scripts":[]}', 'utf8');

    await expect(readPackageJson(filePath)).rejects.toThrow(
      'Package JSON "scripts" field must be an object',
    );
  });

  it.each([
    ['a string', '"scripts":"install"'],
    ['a number', '"scripts":7'],
    ['a boolean', '"scripts":false'],
  ])('rejects a primitive scripts value (%s)', async (_description, content) => {
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, `{${content}}`, 'utf8');

    await expect(readPackageJson(filePath)).rejects.toThrow(
      'Package JSON "scripts" field must be an object',
    );
  });

  it('leaves the file content unchanged', async () => {
    const originalContent = '{\n  "name": "unchanged-package",\n  "scripts": {\n    "postinstall": "node setup.js"\n  }\n}\n';
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, originalContent, 'utf8');

    await readPackageJson(filePath);

    await expect(readFile(filePath, 'utf8')).resolves.toBe(originalContent);
  });

  it('integrates with scanLifecycleScripts and returns exact lifecycle findings', async () => {
    const packageJson = {
      name: 'lifecycle-package',
      scripts: {
        postinstall: 'node post.js',
        test: 'echo test',
        preinstall: 'node pre.js',
        install: 'node install.js',
      },
    };
    const filePath = path.join(getTestDirectory(), 'package.json');
    await writeFile(filePath, JSON.stringify(packageJson), 'utf8');

    const loadedPackageJson = await readPackageJson(filePath);

    expect(scanLifecycleScripts(loadedPackageJson)).toEqual([
      { name: 'preinstall', command: 'node pre.js' },
      { name: 'install', command: 'node install.js' },
      { name: 'postinstall', command: 'node post.js' },
    ]);
  });
});
