import { EventEmitter } from 'node:events';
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
    expect(validateWorkerResponse({ ok: false, code: 'ACCESS_DENIED' })).toEqual({ ok: false, code: 'ACCESS_DENIED' });
    expect(() => validateWorkerResponse({ ok: true, value: 'x'.repeat(MAX_OUTGOING_RESPONSE_BYTES + 1) })).toThrow('RESPONSE_TOO_LARGE');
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
});
