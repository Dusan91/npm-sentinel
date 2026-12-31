import { spawn, type ChildProcess } from 'node:child_process';
import { fstatSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { MAX_OUTGOING_RESPONSE_BYTES, MAX_WORKER_LIMIT, MAX_WORKER_REQUEST_BYTES, WORKER_OLD_SPACE_MB, type WorkerRequest, type WorkerResponse } from './mcp.types.js';

export class WorkerManager {
  readonly #workspaceRoot: string;
  readonly #deadlineMs: number;
  readonly #spawnWorker: typeof spawn;
  readonly #lockFd: number | undefined;
  readonly #active = new Set<ChildProcess>();
  #closed = false;

  constructor(workspaceRoot: string, deadlineMs: number, spawnWorker: typeof spawn = spawn, lockFd?: number) {
    this.#workspaceRoot = workspaceRoot;
    this.#deadlineMs = deadlineMs;
    this.#spawnWorker = spawnWorker;
    if (lockFd !== undefined) {
      if (!Number.isSafeInteger(lockFd) || lockFd < 3) throw new Error('INVALID_LOCK_DESCRIPTOR');
      try { if (!fstatSync(lockFd).isFile()) throw new Error(); }
      catch { throw new Error('INVALID_LOCK_DESCRIPTOR'); }
    }
    this.#lockFd = lockFd;
  }

  get activeCount(): number { return this.#active.size; }

  async run(operation: WorkerRequest['operation'], input: unknown, signal: AbortSignal): Promise<unknown> {
    if (this.#closed) throw new Error('WORKER_CLOSED');
    if (signal.aborted) throw new Error('CANCELLED');
    if (this.#active.size >= MAX_WORKER_LIMIT) throw new Error('CAPACITY_EXCEEDED');
    const request: WorkerRequest = { operation, workspaceRoot: this.#workspaceRoot, input };
    let requestBytes: number;
    try { requestBytes = Buffer.byteLength(JSON.stringify(request), 'utf8'); }
    catch { throw new Error('INVALID_INPUT'); }
    if (requestBytes > MAX_WORKER_REQUEST_BYTES) throw new Error('RESOURCE_LIMIT');
    const workerPath = fileURLToPath(new URL('./analysis-worker.js', import.meta.url));
    const child = this.#spawnWorker(process.execPath, [`--max-old-space-size=${WORKER_OLD_SPACE_MB}`, workerPath], {
      cwd: this.#workspaceRoot,
      env: {},
      shell: false,
      stdio: this.#lockFd === undefined ? ['ignore', 'ignore', 'pipe', 'ipc'] : ['ignore', 'ignore', 'pipe', 'ipc', this.#lockFd],
    });
    this.#active.add(child);
    let response: WorkerResponse | undefined;
    let failure: Error | undefined;
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let escalation: ReturnType<typeof setTimeout> | undefined;
    const stop = (reason: string): void => {
      if (settled || failure !== undefined) return;
      failure = new Error(reason);
      try { child.kill('SIGTERM'); } catch { /* retain capacity until confirmed close */ }
      escalation = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          try { child.kill('SIGKILL'); } catch { /* retain capacity until confirmed close */ }
        }
      }, 500);
      escalation.unref();
    };
    return await new Promise<unknown>((resolve, reject) => {
      const onAbort = (): void => stop('CANCELLED');
      signal.addEventListener('abort', onAbort, { once: true });
      timer = setTimeout(() => stop('DEADLINE_EXCEEDED'), this.#deadlineMs);
      timer.unref();
      child.stderr?.on('data', () => { /* Worker diagnostics are intentionally discarded. */ });
      child.on('message', (value: unknown) => {
        if (response !== undefined) { stop('WORKER_PROTOCOL'); return; }
        try {
          response = validateWorkerResponse(value);
        } catch (error) {
          const code = error instanceof Error && error.message === 'RESPONSE_TOO_LARGE' ? 'RESPONSE_TOO_LARGE' : 'WORKER_PROTOCOL';
          stop(code);
        }
      });
      child.once('error', () => { failure ??= new Error('WORKER_FAILURE'); });
      child.once('disconnect', () => { if (response === undefined) stop('WORKER_FAILURE'); });
      child.once('close', () => {
        settled = true;
        if (timer) clearTimeout(timer);
        if (escalation) clearTimeout(escalation);
        signal.removeEventListener('abort', onAbort);
        this.#active.delete(child);
        if (failure) reject(failure);
        else if (response?.ok === true) resolve(response.value);
        else if (response?.ok === false) reject(new Error(response.code));
        else reject(new Error('WORKER_FAILURE'));
      });
      child.send(request, (error) => { if (error) stop('WORKER_FAILURE'); });
    });
  }

  async close(): Promise<void> {
    this.#closed = true;
    const children = [...this.#active];
    await Promise.all(children.map((child) => new Promise<void>((resolve) => {
      let finished = false;
      let escalation: ReturnType<typeof setTimeout> | undefined;
      const onClose = (): void => {
        if (finished) return;
        finished = true;
        if (escalation) clearTimeout(escalation);
        child.off('close', onClose);
        resolve();
      };
      child.once('close', onClose);
      if (child.exitCode !== null || child.signalCode !== null) { onClose(); return; }
      try { child.kill('SIGTERM'); } catch { /* fail closed: wait for observed close */ }
      if (finished) return;
      escalation = setTimeout(() => {
        if (finished) return;
        if (child.exitCode !== null || child.signalCode !== null) { onClose(); return; }
        try { child.kill('SIGKILL'); } catch { /* fail closed: wait for observed close */ }
      }, 700);
      escalation.unref();
    })));
  }
}

/**
 * Node IPC delivers JSON-decoded data objects; this check also accepts direct in-process test inputs.
 * Accessors are inspected through descriptors and never invoked. Reflection on an arbitrary Proxy can
 * execute Proxy traps, which cannot be detected reliably; Proxy instances are outside the IPC data model.
 */
export function validateWorkerResponse(value: unknown): WorkerResponse {
  const budget = { bytes: 0, nodes: 0, seen: new WeakSet<object>() };
  try {
    if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) throw new Error('WORKER_PROTOCOL');
    const keys = Reflect.ownKeys(value);
    const descriptors = Object.getOwnPropertyDescriptors(value);
    const okDescriptor = descriptors.ok;
    if (!okDescriptor || !('value' in okDescriptor) || okDescriptor.enumerable !== true) throw new Error('WORKER_PROTOCOL');
    const discriminator: unknown = okDescriptor.value;
    const expected = discriminator === true ? ['ok', 'value'] : discriminator === false ? ['ok', 'code'] : undefined;
    if (!expected || keys.length !== expected.length || keys.some((key) => typeof key !== 'string' || !expected.includes(key))) throw new Error('WORKER_PROTOCOL');
    for (const key of expected) {
      const descriptor = descriptors[key];
      if (!descriptor || !('value' in descriptor) || descriptor.enumerable !== true) throw new Error('WORKER_PROTOCOL');
    }
    if (discriminator === true) {
      addBytes(budget, 1); // opening object brace
      addStringBytes(budget, 'ok'); addBytes(budget, 1); addJsonValueBytes(budget, true, 1);
      addBytes(budget, 1); addStringBytes(budget, 'value'); addBytes(budget, 1);
      addJsonValueBytes(budget, descriptors.value!.value, 1);
      addBytes(budget, 1); // closing object brace
      return { ok: true, value: descriptors.value!.value };
    }
    const code = descriptors.code!.value;
    if (typeof code !== 'string' || code.length > 64) throw new Error('WORKER_PROTOCOL');
    addBytes(budget, 1); addStringBytes(budget, 'ok'); addBytes(budget, 1); addJsonValueBytes(budget, false, 1);
    addBytes(budget, 1); addStringBytes(budget, 'code'); addBytes(budget, 1); addStringBytes(budget, code); addBytes(budget, 1);
    return { ok: false, code };
  } catch (error) {
    if (error instanceof Error && error.message === 'RESPONSE_TOO_LARGE') throw error;
    throw new Error('WORKER_PROTOCOL');
  }
}

const MAX_IPC_DEPTH = 64;
const MAX_IPC_NODES = 500_000;

interface ResponseBudget { bytes: number; nodes: number; seen: WeakSet<object>; }

function addBytes(budget: ResponseBudget, count: number): void {
  budget.bytes += count;
  if (budget.bytes > MAX_OUTGOING_RESPONSE_BYTES) throw new Error('RESPONSE_TOO_LARGE');
}

function addStringBytes(budget: ResponseBudget, value: string): void {
  addBytes(budget, 2); // JSON string quotes
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit === 0x22 || unit === 0x5c || unit === 0x08 || unit === 0x09 || unit === 0x0a || unit === 0x0c || unit === 0x0d) addBytes(budget, 2);
    else if (unit < 0x20) addBytes(budget, 6);
    else if (unit >= 0xd800 && unit <= 0xdbff) {
      const low = value.charCodeAt(index + 1);
      if (low >= 0xdc00 && low <= 0xdfff) { addBytes(budget, 4); index += 1; }
      else addBytes(budget, 6);
    } else if (unit >= 0xdc00 && unit <= 0xdfff) addBytes(budget, 6);
    else if (unit <= 0x7f) addBytes(budget, 1);
    else if (unit <= 0x7ff) addBytes(budget, 2);
    else addBytes(budget, 3);
  }
}

function addJsonValueBytes(budget: ResponseBudget, value: unknown, depth: number): void {
  budget.nodes += 1;
  if (budget.nodes > MAX_IPC_NODES || depth > MAX_IPC_DEPTH) throw new Error('WORKER_PROTOCOL');
  if (value === null) { addBytes(budget, 4); return; }
  if (typeof value === 'boolean') { addBytes(budget, value ? 4 : 5); return; }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('WORKER_PROTOCOL');
    addBytes(budget, Buffer.byteLength(JSON.stringify(value), 'utf8')); return;
  }
  if (typeof value === 'string') { addStringBytes(budget, value); return; }
  if (typeof value !== 'object') throw new Error('WORKER_PROTOCOL');
  if (budget.seen.has(value)) throw new Error('WORKER_PROTOCOL');
  budget.seen.add(value);
  const keys = Reflect.ownKeys(value);
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || keys.some((key) => typeof key === 'symbol' || (key !== 'length' && (!/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length))) || keys.length !== value.length + 1) throw new Error('WORKER_PROTOCOL');
    addBytes(budget, 1);
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = descriptors[String(index)];
      if (!descriptor || !('value' in descriptor) || descriptor.enumerable !== true) throw new Error('WORKER_PROTOCOL');
      if (index > 0) addBytes(budget, 1);
      addJsonValueBytes(budget, descriptor.value, depth + 1);
    }
    addBytes(budget, 1); return;
  }
  if (Object.getPrototypeOf(value) !== Object.prototype || keys.some((key) => typeof key !== 'string')) throw new Error('WORKER_PROTOCOL');
  addBytes(budget, 1);
  let first = true;
  for (const key of keys as string[]) {
    const descriptor = descriptors[key];
    if (!descriptor || !('value' in descriptor) || descriptor.enumerable !== true) throw new Error('WORKER_PROTOCOL');
    if (!first) addBytes(budget, 1);
    first = false;
    addStringBytes(budget, key); addBytes(budget, 1); addJsonValueBytes(budget, descriptor.value, depth + 1);
  }
  addBytes(budget, 1);
}
