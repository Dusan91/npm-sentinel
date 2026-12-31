import { EventEmitter } from 'node:events';
import { closeSync, openSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import type { spawn } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { WorkerManager, validateWorkerResponse } from '../src/mcp/worker-manager.js';
import { MAX_OUTGOING_RESPONSE_BYTES } from '../src/mcp/mcp.types.js';

class SyntheticChild extends EventEmitter {
  readonly stderr = new PassThrough();
  exitCode: number | null = null;
  signalCode: NodeJS.Signals | null = null;
  readonly kills: NodeJS.Signals[] = [];
  send(_message: unknown, callback: (error: Error | null) => void): void { callback(null); }
  kill(signal: NodeJS.Signals): boolean {
    this.kills.push(signal);
    setImmediate(() => this.finish(null, signal));
    return true;
  }
  finish(code: number | null, signal: NodeJS.Signals | null = null): void {
    this.exitCode = code;
    this.signalCode = signal;
    this.emit('close', code, signal);
  }
  respond(value: unknown): void { this.emit('message', value); }
  disconnectIpc(): void { this.emit('disconnect'); }
}

function fakeSpawner(child: SyntheticChild): typeof spawn {
  return (() => child) as unknown as typeof spawn;
}

describe('MCP worker response and lifecycle controls', () => {
  it('rejects malformed and oversized IPC responses before forwarding', () => {
    expect(() => validateWorkerResponse(null)).toThrow('WORKER_PROTOCOL');
    expect(() => validateWorkerResponse({ ok: 'yes', value: {} })).toThrow('WORKER_PROTOCOL');
    expect(() => validateWorkerResponse({ ok: true })).toThrow('WORKER_PROTOCOL');
    expect(() => validateWorkerResponse({ ok: false })).toThrow('WORKER_PROTOCOL');
    expect(() => validateWorkerResponse({ ok: true, value: {}, code: 'extra' })).toThrow('WORKER_PROTOCOL');
    expect(() => validateWorkerResponse({ ok: false, code: 'ACCESS_DENIED', value: 'extra' })).toThrow('WORKER_PROTOCOL');
    expect(validateWorkerResponse({ ok: false, code: 'ACCESS_DENIED' })).toEqual({ ok: false, code: 'ACCESS_DENIED' });
    const specialText = 'quote:" slash:\\ control:\u0001 unicode:ø emoji:😀 lone:\ud800';
    const specialWireBytes = Buffer.byteLength(JSON.stringify({ ok: true, value: specialText }), 'utf8');
    const atLimit = `${specialText}${'x'.repeat(MAX_OUTGOING_RESPONSE_BYTES - specialWireBytes)}`;
    const exactResponse = validateWorkerResponse({ ok: true, value: atLimit });
    expect(exactResponse.ok === true ? exactResponse.value : undefined).toBe(atLimit);
    expect(() => validateWorkerResponse({ ok: true, value: `${atLimit}x` })).toThrow('RESPONSE_TOO_LARGE');
    expect(() => validateWorkerResponse({ ok: true, value: 'x'.repeat(MAX_OUTGOING_RESPONSE_BYTES + 1) })).toThrow('RESPONSE_TOO_LARGE');
    expect(validateWorkerResponse({ ok: true, value: 'quote:" control:\u0001 unicode:ø emoji:😀 lone:\ud800' })).toEqual({ ok: true, value: 'quote:" control:\u0001 unicode:ø emoji:😀 lone:\ud800' });
  });

  it('rejects unexpected worker IPC properties on both response variants', () => {
    expect(() => validateWorkerResponse({ ok: true, value: 'safe result', unexpected: 'not part of WorkerResponse' })).toThrow('WORKER_PROTOCOL');
    expect(() => validateWorkerResponse({ ok: false, code: 'ACCESS_DENIED', unexpected: 'not part of WorkerResponse' })).toThrow('WORKER_PROTOCOL');
  });

  it('rejects accessors without invoking them, including nested accessors', () => {
    let calls = 0;
    const top: Record<string, unknown> = { ok: true };
    Object.defineProperty(top, 'value', { enumerable: true, get: () => { calls += 1; return 'secret'; } });
    expect(() => validateWorkerResponse(top)).toThrow('WORKER_PROTOCOL');
    const nested = {};
    Object.defineProperty(nested, 'secret', { enumerable: true, get: () => { calls += 1; return 'secret'; } });
    expect(() => validateWorkerResponse({ ok: true, value: nested })).toThrow('WORKER_PROTOCOL');
    expect(calls).toBe(0);
  });

  it('rejects symbol keys, inherited required fields and unsupported prototypes', () => {
    const symbolKey = Symbol('extra');
    const withSymbol = { ok: true, value: 'result', [symbolKey]: 'extra' };
    expect(() => validateWorkerResponse(withSymbol)).toThrow('WORKER_PROTOCOL');
    const nestedSymbol = { [symbolKey]: 'extra' };
    expect(() => validateWorkerResponse({ ok: true, value: nestedSymbol })).toThrow('WORKER_PROTOCOL');
    const inherited = Object.create({ value: 'inherited' }) as Record<string, unknown>;
    Object.defineProperty(inherited, 'ok', { value: true, enumerable: true });
    expect(() => validateWorkerResponse(inherited)).toThrow('WORKER_PROTOCOL');
    expect(() => validateWorkerResponse(Object.assign(Object.create(null) as object, { ok: true, value: 'result' }))).toThrow('WORKER_PROTOCOL');
    expect(() => validateWorkerResponse(Object.assign(new Date() as object, { ok: true, value: 'result' }))).toThrow('WORKER_PROTOCOL');
  });

  it('rejects duplicate IPC messages and releases worker capacity', async () => {
    const first = new SyntheticChild(); const second = new SyntheticChild(); let index = 0;
    const manager = new WorkerManager('/tmp', 1_000, (() => [first, second][index++]!) as unknown as typeof spawn);
    const pending = manager.run('scan_package', { path: 'a.json' }, new AbortController().signal);
    first.respond({ ok: true, value: { analysisMode: 'package' } });
    first.respond({ ok: true, value: { analysisMode: 'package' } });
    const rejected = expect(pending).rejects.toThrow('WORKER_PROTOCOL');
    first.finish(null, 'SIGTERM');
    await rejected;
    expect(manager.activeCount).toBe(0);
    const recovered = manager.run('scan_package', { path: 'b.json' }, new AbortController().signal);
    second.respond({ ok: true, value: { analysisMode: 'package' } }); second.finish(0);
    await expect(recovered).resolves.toEqual({ analysisMode: 'package' });
    await manager.close();
  });

  it('releases worker capacity after a controlled process startup failure', async () => {
    const manager = new WorkerManager('/private/tmp/npm-sentinel-nonexistent-cwd-for-test', 1_000);
    await expect(manager.run('scan_package', { path: 'package.json' }, new AbortController().signal)).rejects.toThrow('WORKER_FAILURE');
    expect(manager.activeCount).toBe(0);
    await manager.close();
  });

  it('holds capacity through IPC completion, rejects the third worker and releases on normal close', async () => {
    const children = [new SyntheticChild(), new SyntheticChild()];
    let index = 0;
    const manager = new WorkerManager('/tmp', 1_000, (() => children[index++]!) as unknown as typeof spawn);
    const first = manager.run('scan_package', { path: 'a.json' }, new AbortController().signal);
    const second = manager.run('scan_package', { path: 'b.json' }, new AbortController().signal);
    await expect(manager.run('scan_package', { path: 'c.json' }, new AbortController().signal)).rejects.toThrow('CAPACITY_EXCEEDED');
    expect(manager.activeCount).toBe(2);
    children[0]!.respond({ ok: true, value: { analysisMode: 'package' } });
    children[0]!.finish(0);
    await expect(first).resolves.toEqual({ analysisMode: 'package' });
    expect(manager.activeCount).toBe(1);
    children[1]!.finish(1);
    await expect(second).rejects.toThrow('WORKER_FAILURE');
    expect(manager.activeCount).toBe(0);
    await manager.close();
  });

  it('discards results after cancellation and deadline races and releases capacity after close', async () => {
    const child = new SyntheticChild();
    const manager = new WorkerManager('/tmp', 1_000, fakeSpawner(child));
    const controller = new AbortController();
    const pending = manager.run('scan_package', { path: 'a.json' }, controller.signal);
    child.respond({ ok: true, value: 'late result' });
    controller.abort();
    child.finish(0);
    await expect(pending).rejects.toThrow('CANCELLED');
    expect(manager.activeCount).toBe(0);
    await manager.close();

    const deadlineChild = new SyntheticChild();
    const deadlineManager = new WorkerManager('/tmp', 5, fakeSpawner(deadlineChild));
    const deadline = deadlineManager.run('scan_package', { path: 'a.json' }, new AbortController().signal);
    const deadlineResult = expect(deadline).rejects.toThrow('DEADLINE_EXCEEDED');
    await new Promise((resolve) => setTimeout(resolve, 10));
    deadlineChild.finish(null, 'SIGTERM');
    await deadlineResult;
    expect(deadlineManager.activeCount).toBe(0);
    await deadlineManager.close();
  });

  it('terminates on IPC disconnect and shuts down active children', async () => {
    const disconnected = new SyntheticChild();
    const manager = new WorkerManager('/tmp', 1_000, fakeSpawner(disconnected));
    const pending = manager.run('scan_package', { path: 'a.json' }, new AbortController().signal);
    disconnected.disconnectIpc();
    await expect(pending).rejects.toThrow('WORKER_FAILURE');
    expect(disconnected.kills).toContain('SIGTERM');
    expect(manager.activeCount).toBe(0);
    await manager.close();

    const active = new SyntheticChild();
    const shutdownManager = new WorkerManager('/tmp', 1_000, fakeSpawner(active));
    const activeWork = shutdownManager.run('scan_package', { path: 'a.json' }, new AbortController().signal);
    await shutdownManager.close();
    await expect(activeWork).rejects.toThrow('WORKER_FAILURE');
    expect(active.kills).toContain('SIGTERM');
    expect(shutdownManager.activeCount).toBe(0);
  });

  it('passes a trusted lock descriptor only in a dedicated stdio slot', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'sentinel-lock-fd-'));
    const fd = openSync(join(directory, 'lock'), 'w+');
    let stdio: unknown;
    const child = new SyntheticChild();
    const manager = new WorkerManager(directory, 1_000, ((...args: unknown[]) => {
      stdio = (args[2] as { stdio?: unknown }).stdio;
      return child;
    }) as unknown as typeof spawn, fd);
    try {
      const pending = manager.run('scan_package', { path: 'package.json' }, new AbortController().signal);
      expect(stdio).toEqual(['ignore', 'ignore', 'pipe', 'ipc', fd]);
      child.respond({ ok: true, value: { analysisMode: 'package' } }); child.finish(0);
      await expect(pending).resolves.toEqual({ analysisMode: 'package' });
      await manager.close();
    } finally { closeSync(fd); rmSync(directory, { recursive: true, force: true }); }
  });

  it('waits for confirmed close after escalating shutdown to SIGKILL', async () => {
    class StubbornChild extends SyntheticChild {
      override kill(signal: NodeJS.Signals): boolean { this.kills.push(signal); return true; }
    }
    const child = new StubbornChild();
    const manager = new WorkerManager('/tmp', 10_000, fakeSpawner(child));
    const running = manager.run('scan_package', { path: 'package.json' }, new AbortController().signal);
    let closeCompleted = false;
    const closing = manager.close().then(() => { closeCompleted = true; });
    await new Promise((resolve) => setTimeout(resolve, 760));
    expect(child.kills).toContain('SIGTERM');
    expect(child.kills).toContain('SIGKILL');
    expect(closeCompleted).toBe(false);
    child.finish(null, 'SIGKILL');
    await closing;
    await expect(running).rejects.toThrow('WORKER_FAILURE');
    expect(closeCompleted).toBe(true);
  });
});
