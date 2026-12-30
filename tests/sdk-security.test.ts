import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createSentinel } from '../src/sdk/index.js';
import { SentinelError } from '../src/sdk/sdk.errors.js';
import { OperationManager } from '../src/sdk/operation-manager.js';

describe('Sentinel SDK security boundaries', () => {
  const roots: string[] = [];
  afterEach(async () => { await Promise.all(roots.splice(0).map((path) => rm(path, { recursive: true, force: true }))); });
  async function root(): Promise<string> { const path = await mkdtemp('/private/tmp/npm-sentinel-sdk-security-'); roots.push(path); return path; }

  it('rejects absolute, traversing, empty, null-byte, missing and nonregular requests', async () => {
    const workspace = await root(); await mkdir(join(workspace, 'directory'));
    await mkdir(join(workspace, 'nested')); await writeFile(join(workspace, 'nested', 'package.json'), '{"name":"nested"}');
    const sdk = createSentinel({ workspaceRoot: workspace });
    for (const path of ['', '../outside.json', '/private/tmp/outside.json', 'bad\0name']) {
      await expect(sdk.scanPackage({ path })).rejects.toBeInstanceOf(SentinelError);
    }
    await expect(sdk.scanPackage({ path: 'missing.json' })).rejects.toMatchObject({ code: 'IO_ERROR' });
    await expect(sdk.scanPackage({ path: 'directory' })).rejects.toMatchObject({ code: 'ACCESS_DENIED' });
    await expect(sdk.scanPackage({ path: 'nested//package.json' })).resolves.toMatchObject({ analysisMode: 'package', packageIdentities: { observed: 'nested' } });
  });

  it('rejects symlinked workspace roots and input components', async () => {
    const workspace = await root(); const alias = `${workspace}-alias`; await symlink(workspace, alias); roots.push(alias);
    expect(() => createSentinel({ workspaceRoot: alias })).toThrow(SentinelError);
    await writeFile(join(workspace, 'package.json'), '{"name":"safe"}');
    await symlink(join(workspace, 'package.json'), join(workspace, 'linked.json'));
    const sdk = createSentinel({ workspaceRoot: workspace });
    await expect(sdk.scanPackage({ path: 'linked.json' })).rejects.toMatchObject({ code: 'ACCESS_DENIED' });
  });

  it('keeps threat-context references inside the authorized outer workspace', async () => {
    const workspace = await root(); const outside = await root();
    await writeFile(join(workspace, 'package.json'), '{"name":"root-app"}');
    await writeFile(join(outside, 'outside.js'), 'eval("inert");');
    await writeFile(join(workspace, 'escape-context.json'), JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: '../outside/package.json' }));
    await symlink(join(outside, 'outside.js'), join(workspace, 'linked.js'));
    await writeFile(join(workspace, 'link-context.json'), JSON.stringify({ packageIdentity: { name: 'root-app' }, packageJson: 'package.json', javascriptFiles: [{ path: 'linked.js' }] }));
    const sdk = createSentinel({ workspaceRoot: workspace });
    await expect(sdk.scanThreats({ path: 'escape-context.json' })).rejects.toMatchObject({ code: 'ACCESS_DENIED' });
    await expect(sdk.scanThreats({ path: 'link-context.json' })).rejects.toMatchObject({ code: 'ACCESS_DENIED' });
  });

  it('rejects getters, unsupported prototypes, custom array properties and invalid signals without invoking callbacks', async () => {
    const workspace = await root(); await writeFile(join(workspace, 'package.json'), '{"name":"safe"}');
    const sdk = createSentinel({ workspaceRoot: workspace }); let calls = 0;
    const accessor = {}; Object.defineProperty(accessor, 'path', { enumerable: true, get: () => { calls += 1; return 'package.json'; } });
    await expect(sdk.scanPackage(accessor as never)).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    const custom = [{ identity: 'a' }]; Object.defineProperty(custom, Symbol.iterator, { value: () => { calls += 1; return [][Symbol.iterator](); } });
    await expect(sdk.verifyIntegrity({ path: 'package.json', expected: custom as never })).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    await expect(sdk.scanPackage(Object.create({ path: 'package.json' }))).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    await expect(sdk.scanPackage({ path: 'package.json', extra: true } as never)).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    await expect(sdk.scanPackage({ path: 'package.json', signal: { aborted: false } as never })).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    expect(calls).toBe(0);
  });

  it('rejects modified and fake AbortSignals without invoking state accessors or re-entering', async () => {
    const workspace = await root(); await writeFile(join(workspace, 'package.json'), '{"name":"safe"}');
    const sdk = createSentinel({ workspaceRoot: workspace, maxConcurrentOperations: 1 });
    let getterCalls = 0; const reentrant: Promise<unknown>[] = [];
    let entered = false;
    const shadowed = new AbortController().signal;
    Object.defineProperty(shadowed, 'aborted', { get: () => {
      getterCalls += 1;
      if (!entered) { entered = true; reentrant.push(sdk.scanPackage({ path: 'package.json', signal: shadowed })); }
      return false;
    } });
    const rejected = await Promise.allSettled([sdk.scanPackage({ path: 'package.json', signal: shadowed })]);
    expect(rejected[0]).toMatchObject({ status: 'rejected', reason: { code: 'INVALID_INPUT' } });
    expect(reentrant).toHaveLength(0);
    expect(getterCalls).toBe(0);

    const shadowedReason = new AbortController().signal;
    Object.defineProperty(shadowedReason, 'reason', { get: () => { getterCalls += 1; return 'SHADOWED_REASON_CANARY'; } });
    await expect(sdk.scanPackage({ path: 'package.json', signal: shadowedReason })).rejects.toMatchObject({ code: 'INVALID_INPUT' });

    const symbolAccessor = new AbortController().signal;
    const internalSymbol = Reflect.ownKeys(symbolAccessor).find((key) => typeof key === 'symbol');
    expect(typeof internalSymbol).toBe('symbol');
    Object.defineProperty(symbolAccessor, internalSymbol!, { get: () => { getterCalls += 1; return false; } });
    await expect(sdk.scanPackage({ path: 'package.json', signal: symbolAccessor })).rejects.toMatchObject({ code: 'INVALID_INPUT' });

    const modifiedPrototype = new AbortController().signal;
    Object.setPrototypeOf(modifiedPrototype, Object.create(AbortSignal.prototype));
    await expect(sdk.scanPackage({ path: 'package.json', signal: modifiedPrototype })).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    const fakeNative = Object.create(AbortSignal.prototype) as AbortSignal;
    await expect(sdk.scanPackage({ path: 'package.json', signal: fakeNative })).rejects.toMatchObject({ code: 'INVALID_INPUT' });
    expect(getterCalls).toBe(0);
    await expect(sdk.scanPackage({ path: 'package.json' })).resolves.toMatchObject({ analysisMode: 'package' });
  });

  it('accepts ordinary native controller, timeout and composite signals and hides abort reasons', async () => {
    const workspace = await root(); await writeFile(join(workspace, 'package.json'), '{"name":"safe"}');
    const sdk = createSentinel({ workspaceRoot: workspace, maxConcurrentOperations: 1 });
    const ordinary = new AbortController().signal;
    await expect(sdk.scanPackage({ path: 'package.json', signal: ordinary })).resolves.toMatchObject({ analysisMode: 'package' });
    if (typeof AbortSignal.timeout === 'function') {
      await expect(sdk.scanPackage({ path: 'package.json', signal: AbortSignal.timeout(30_000) })).resolves.toMatchObject({ analysisMode: 'package' });
    }
    if (typeof AbortSignal.any === 'function') {
      await expect(sdk.scanPackage({ path: 'package.json', signal: AbortSignal.any([new AbortController().signal]) })).resolves.toMatchObject({ analysisMode: 'package' });
    }
    const aborted = new AbortController(); aborted.abort('SDK_ABORT_REASON_CANARY');
    try { await sdk.scanPackage({ path: 'package.json', signal: aborted.signal }); throw new Error('expected cancellation'); }
    catch (error) {
      expect(error).toMatchObject({ code: 'CANCELLED' });
      expect(JSON.stringify((error as SentinelError).toJSON())).not.toContain('SDK_ABORT_REASON_CANARY');
    }
    await expect(sdk.scanPackage({ path: 'package.json' })).resolves.toMatchObject({ analysisMode: 'package' });
  });

  it('enforces exact public SDK capacity across all operation methods and cleans up failures', async () => {
    const workspace = await root();
    await writeFile(join(workspace, 'package.json'), '{"name":"safe"}');
    await writeFile(join(workspace, 'setup.js'), 'const value = 1;');
    await writeFile(join(workspace, 'package-lock.json'), '{"name":"safe","lockfileVersion":3,"packages":{"":{"name":"safe"}}}');
    await writeFile(join(workspace, 'artifact.tgz'), 'safe bytes');
    await writeFile(join(workspace, 'context.json'), JSON.stringify({ packageIdentity: { name: 'safe' }, packageJson: 'package.json' }));
    const sdk = createSentinel({ workspaceRoot: workspace, maxConcurrentOperations: 1 });
    const report = await sdk.scanPackage({ path: 'package.json' });
    const active = sdk.scanPackage({ path: 'package.json' });
    const contenders = [
      sdk.scanJavaScript({ path: 'setup.js' }),
      sdk.scanDependencies({ path: 'package.json', lockfilePath: 'package-lock.json' }),
      sdk.hashArtifact({ path: 'artifact.tgz' }),
      sdk.verifyIntegrity({ path: 'artifact.tgz', expected: [] }),
      sdk.scanThreats({ path: 'context.json' }),
      sdk.generateReport({ report, format: 'json' }),
      sdk.compareReports({ baseline: report, current: report }),
    ];
    const rejected = await Promise.allSettled(contenders);
    expect(rejected.every((item) => item.status === 'rejected' && item.reason.code === 'CAPACITY_EXCEEDED')).toBe(true);
    await expect(active).resolves.toMatchObject({ analysisMode: 'package' });
    await expect(sdk.scanPackage({ path: 'package.json' })).resolves.toMatchObject({ analysisMode: 'package' });

    const two = createSentinel({ workspaceRoot: workspace, maxConcurrentOperations: 2 });
    const exact = [two.scanPackage({ path: 'package.json' }), two.scanPackage({ path: 'package.json' })];
    await expect(two.hashArtifact({ path: 'artifact.tgz' })).rejects.toMatchObject({ code: 'CAPACITY_EXCEEDED' });
    await expect(Promise.all(exact)).resolves.toHaveLength(2);
    await expect(two.hashArtifact({ path: 'artifact.tgz' })).resolves.toMatchObject({ analysisMode: 'hash' });

    await writeFile(join(workspace, 'invalid.json'), '{');
    const single = createSentinel({ workspaceRoot: workspace, maxConcurrentOperations: 1 });
    await expect(single.scanPackage({ path: 'invalid.json' })).rejects.toMatchObject({ code: 'PARSE_ERROR' });
    await expect(single.scanPackage({ path: 'package.json' })).resolves.toMatchObject({ analysisMode: 'package' });
  });

  it('releases a reserved slot after active and post-work cancellation', async () => {
    const manager = new OperationManager(1);
    const activeController = new AbortController();
    let finish!: (value: string) => void;
    const pending = manager.run('active-cancel', activeController.signal, () => new Promise<string>((resolve) => { finish = resolve; }));
    await Promise.resolve();
    activeController.abort('ACTIVE_CANCEL_REASON_CANARY');
    finish('done');
    await expect(pending).rejects.toMatchObject({ code: 'CANCELLED' });
    await expect(manager.run('after-active-cancel', undefined, async () => 'ok')).resolves.toBe('ok');

    const afterController = new AbortController();
    await expect(manager.run('post-work-cancel', afterController.signal, async () => {
      afterController.abort('POST_CANCEL_REASON_CANARY'); return 'completed';
    })).rejects.toMatchObject({ code: 'CANCELLED' });
    await expect(manager.run('after-post-cancel', undefined, async () => 'ok')).resolves.toBe('ok');
  });

  it('redacts public results and serializes only safe public error fields', async () => {
    const workspace = await root(); await writeFile(join(workspace, 'package.json'), JSON.stringify({ scripts: { postinstall: 'token=SDK_PUBLIC_CANARY' } }));
    const sdk = createSentinel({ workspaceRoot: workspace });
    const result = await sdk.scanPackage({ path: 'package.json' });
    expect(JSON.stringify(result)).not.toContain('SDK_PUBLIC_CANARY');
    expect((new SentinelError('IO_ERROR', 'scanPackage')).toJSON()).toEqual({ name: 'SentinelError', code: 'IO_ERROR', operation: 'scanPackage', message: 'A required local file operation failed.' });
  });

  it('rejects oversized analysis and releases capacity after failure or cancellation', async () => {
    const workspace = await root(); await writeFile(join(workspace, 'large.js'), ' '.repeat(1_048_577));
    const sdk = createSentinel({ workspaceRoot: workspace, maxConcurrentOperations: 1 });
    await expect(sdk.scanJavaScript({ path: 'large.js' })).rejects.toMatchObject({ code: 'RESOURCE_LIMIT' });

    const manager = new OperationManager(1); let release!: (value: number) => void;
    const running = manager.run('first', undefined, () => new Promise<number>((resolve) => { release = resolve; }));
    await Promise.resolve();
    await expect(manager.run('second', undefined, async () => 2)).rejects.toMatchObject({ code: 'CAPACITY_EXCEEDED' });
    release(1); await expect(running).resolves.toBe(1);
    await expect(manager.run('third', undefined, async () => 3)).resolves.toBe(3);

    const controller = new AbortController(); controller.abort();
    await expect(manager.run('cancelled', controller.signal, async () => 4)).rejects.toMatchObject({ code: 'CANCELLED' });
    await expect(manager.run('after-cancel', undefined, async () => 5)).resolves.toBe(5);
  });
});
