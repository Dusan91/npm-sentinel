import { spawn, type ChildProcess } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { MAX_OUTGOING_RESPONSE_BYTES, MAX_WORKER_LIMIT, WORKER_OLD_SPACE_MB, type WorkerRequest, type WorkerResponse } from './mcp.types.js';

export class WorkerManager {
  readonly #workspaceRoot: string;
  readonly #deadlineMs: number;
  readonly #spawnWorker: typeof spawn;
  readonly #active = new Set<ChildProcess>();
  #closed = false;

  constructor(workspaceRoot: string, deadlineMs: number, spawnWorker: typeof spawn = spawn) {
    this.#workspaceRoot = workspaceRoot;
    this.#deadlineMs = deadlineMs;
    this.#spawnWorker = spawnWorker;
  }

  get activeCount(): number { return this.#active.size; }

  async run(operation: WorkerRequest['operation'], input: unknown, signal: AbortSignal): Promise<unknown> {
    if (this.#closed) throw new Error('WORKER_CLOSED');
    if (signal.aborted) throw new Error('CANCELLED');
    if (this.#active.size >= MAX_WORKER_LIMIT) throw new Error('CAPACITY_EXCEEDED');
    const workerPath = fileURLToPath(new URL('./analysis-worker.js', import.meta.url));
    const child = this.#spawnWorker(process.execPath, [`--max-old-space-size=${WORKER_OLD_SPACE_MB}`, workerPath], {
      cwd: this.#workspaceRoot,
      env: {},
      shell: false,
      stdio: ['ignore', 'ignore', 'pipe', 'ipc'],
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
      child.kill('SIGTERM');
      escalation = setTimeout(() => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); }, 500);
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
      const request: WorkerRequest = { operation, workspaceRoot: this.#workspaceRoot, input };
      child.send(request, (error) => { if (error) stop('WORKER_FAILURE'); });
    });
  }

  async close(): Promise<void> {
    this.#closed = true;
    const children = [...this.#active];
    for (const child of children) child.kill('SIGTERM');
    await Promise.all(children.map((child) => new Promise<void>((resolve) => {
      if (child.exitCode !== null || child.signalCode !== null) { resolve(); return; }
      const onClose = (): void => { clearTimeout(timer); resolve(); };
      const timer = setTimeout(() => { child.off('close', onClose); child.kill('SIGKILL'); resolve(); }, 700);
      timer.unref();
      child.once('close', onClose);
    })));
  }
}

export function validateWorkerResponse(value: unknown): WorkerResponse {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('WORKER_PROTOCOL');
  let bytes: number;
  try { bytes = Buffer.byteLength(JSON.stringify(value), 'utf8'); }
  catch { throw new Error('WORKER_PROTOCOL'); }
  if (bytes > MAX_OUTGOING_RESPONSE_BYTES) throw new Error('RESPONSE_TOO_LARGE');
  const candidate = value as Partial<WorkerResponse>;
  if (candidate.ok === true && 'value' in candidate) return candidate as WorkerResponse;
  if (candidate.ok === false && typeof candidate.code === 'string' && candidate.code.length <= 64) return candidate as WorkerResponse;
  throw new Error('WORKER_PROTOCOL');
}
