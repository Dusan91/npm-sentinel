import { describe, expect, it } from 'vitest';
import { scanLifecycleScripts } from '../src/scanners/lifecycle-scanner.js';

describe('scanLifecycleScripts', () => {
  it('returns an empty array when the package has no scripts property', () => {
    expect(scanLifecycleScripts({})).toEqual([]);
  });

  it('returns an empty array when scripts is an empty object', () => {
    expect(scanLifecycleScripts({ scripts: {} })).toEqual([]);
  });

  it('ignores scripts unrelated to the npm lifecycle', () => {
    expect(
      scanLifecycleScripts({
        scripts: {
          test: 'echo test',
          build: 'tsc',
          start: 'node index.js',
        },
      }),
    ).toEqual([]);
  });

  it('detects a preinstall script and returns its exact name and command', () => {
    expect(
      scanLifecycleScripts({
        scripts: { preinstall: 'node check.js' },
      }),
    ).toEqual([{ name: 'preinstall', command: 'node check.js' }]);
  });

  it('detects an install script and returns its exact name and command', () => {
    expect(
      scanLifecycleScripts({
        scripts: { install: 'node-gyp rebuild' },
      }),
    ).toEqual([{ name: 'install', command: 'node-gyp rebuild' }]);
  });

  it('detects a postinstall script and returns its exact name and command', () => {
    expect(
      scanLifecycleScripts({
        scripts: { postinstall: 'node setup.js' },
      }),
    ).toEqual([{ name: 'postinstall', command: 'node setup.js' }]);
  });

  it('returns all lifecycle scripts in lifecycle order with exact commands', () => {
    expect(
      scanLifecycleScripts({
        scripts: {
          postinstall: 'node post.js',
          install: 'node install.js',
          preinstall: 'node pre.js',
          test: 'echo test',
        },
      }),
    ).toEqual([
      { name: 'preinstall', command: 'node pre.js' },
      { name: 'install', command: 'node install.js' },
      { name: 'postinstall', command: 'node post.js' },
    ]);
  });

  it('ignores lifecycle values that are not strings', () => {
    expect(
      scanLifecycleScripts({
        scripts: {
          preinstall: 42,
          install: null,
          postinstall: { command: 'node setup.js' },
        },
      }),
    ).toEqual([]);
  });

  it('includes lifecycle commands that are empty strings', () => {
    expect(
      scanLifecycleScripts({
        scripts: { preinstall: '', install: '', postinstall: '' },
      }),
    ).toEqual([
      { name: 'preinstall', command: '' },
      { name: 'install', command: '' },
      { name: 'postinstall', command: '' },
    ]);
  });

  it('does not mutate the input package object', () => {
    const packageJson = {
      name: 'example-package',
      scripts: {
        postinstall: 'node post.js',
        preinstall: 'node pre.js',
        test: 'echo test',
      },
    };
    const originalPackageJson = structuredClone(packageJson);

    scanLifecycleScripts(packageJson);

    expect(packageJson).toEqual(originalPackageJson);
  });

  it('rejects accessor-backed package and lifecycle values without invoking them', () => {
    let calls = 0;
    const packageJson = {};
    Object.defineProperty(packageJson, 'scripts', { enumerable: true, get: () => { calls += 1; return {}; } });
    expect(() => scanLifecycleScripts(packageJson)).toThrow(/own data property/);
    const scripts = {};
    Object.defineProperty(scripts, 'install', { enumerable: true, get: () => { calls += 1; return 'echo inert'; } });
    expect(() => scanLifecycleScripts({ scripts })).toThrow(/own data property/);
    expect(calls).toBe(0);
  });
});
