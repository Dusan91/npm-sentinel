import { afterEach, describe, expect, it, vi } from 'vitest';

const workerState = vi.hoisted(() => ({ run: vi.fn<(...args: unknown[]) => Promise<unknown>>(), close: vi.fn<() => Promise<void>>() }));
vi.mock('../src/mcp/worker-manager.js', () => ({
  WorkerManager: class {
    run(...args: unknown[]): Promise<unknown> { return workerState.run(...args); }
    async close(): Promise<void> { await workerState.close(); }
  },
}));

import { createApiServer } from '../src/api/server.js';

const token = 'a'.repeat(43);
const instances: Array<Awaited<ReturnType<typeof createApiServer>>> = [];
const headers = { host: '127.0.0.1:3201', authorization: `Bearer ${token}`, 'content-type': 'application/json' };
afterEach(async () => { for (const instance of instances.splice(0)) await instance.close(); workerState.run.mockReset(); workerState.close.mockReset(); });

describe('REST worker failure response boundary', () => {
  it('returns only a sanitized error and never a partial worker result', async () => {
    workerState.run.mockRejectedValueOnce(new Error('WORKER_PROTOCOL: private path /sensitive/path and token abcdefghijklmnop'));
    const instance = createApiServer({ workspaceRoot: process.cwd(), token, allowedOperations: ['scanPackage'] }); instances.push(instance);
    const response = await instance.app.inject({ method: 'POST', url: '/api/v1/scan/package', headers, payload: { path: 'package.json' } });
    expect(response.statusCode).toBe(500);
    expect(response.json()).toEqual({ error: { code: 'ANALYSIS_FAILED' } });
    expect(response.body).not.toMatch(/sensitive|token|package\.json|worker protocol/i);
  });

  it('maps worker deadlines to 504 without returning malformed partial values', async () => {
    workerState.run.mockRejectedValueOnce(new Error('DEADLINE_EXCEEDED'));
    const instance = createApiServer({ workspaceRoot: process.cwd(), token, allowedOperations: ['scanPackage'] }); instances.push(instance);
    const timedOut = await instance.app.inject({ method: 'POST', url: '/api/v1/scan/package', headers, payload: { path: 'package.json' } });
    expect(timedOut.statusCode).toBe(504);
    expect(timedOut.json()).toEqual({ error: { code: 'DEADLINE_EXCEEDED' } });
    workerState.run.mockResolvedValueOnce({ malformed: 'partial result' });
    const malformed = await instance.app.inject({ method: 'POST', url: '/api/v1/scan/package', headers, payload: { path: 'package.json' } });
    expect(malformed.statusCode).toBe(500);
    expect(malformed.json()).toEqual({ error: { code: 'ANALYSIS_FAILED' } });
    expect(malformed.body).not.toContain('partial result');
  });

  it('closes the worker manager during graceful server close', async () => {
    const instance = createApiServer({ workspaceRoot: process.cwd(), token, allowedOperations: [] }); instances.push(instance);
    await instance.close();
    expect(workerState.close).toHaveBeenCalledTimes(1);
  });
});
