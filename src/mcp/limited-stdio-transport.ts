import { JSONRPCMessageSchema, type JSONRPCMessage, type RequestId } from '@modelcontextprotocol/sdk/types.js';
import type { Transport, TransportSendOptions } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { Readable, Writable } from 'node:stream';
import { MAX_INCOMING_MESSAGE_BYTES, MAX_OUTGOING_RESPONSE_BYTES } from './mcp.types.js';

/** Bounded newline framed STDIO adapter. JSON parsing happens only after a complete bounded frame. */
export class LimitedStdioTransport implements Transport {
  readonly #stdin: Readable;
  readonly #stdout: Writable;
  #buffer = Buffer.alloc(0);
  #pendingBytes = 0;
  #started = false;
  #closed = false;
  onclose?: () => void;
  onerror?: (error: Error) => void;
  onmessage?: Transport['onmessage'];
  sessionId?: string;
  setProtocolVersion?: (version: string) => void;

  constructor(stdin: Readable = process.stdin, stdout: Writable = process.stdout) {
    this.#stdin = stdin;
    this.#stdout = stdout;
  }

  start(): Promise<void> {
    if (this.#started) return Promise.reject(new Error('STDIO transport already started'));
    this.#started = true;
    this.#stdin.on('data', this.#onData);
    this.#stdin.on('end', this.#onEnd);
    this.#stdin.on('error', this.#onInputError);
    this.#stdout.on('error', this.#onOutputError);
    return Promise.resolve();
  }

  async send(message: JSONRPCMessage, _options?: TransportSendOptions): Promise<void> {
    if (this.#closed) throw new Error('STDIO transport closed');
    let wire: string;
    try { wire = `${JSON.stringify(message)}\n`; }
    catch { throw new Error('Invalid response'); }
    const bytes = Buffer.byteLength(wire, 'utf8');
    this.assertOutputBudget(bytes, this.#pendingBytes);
    this.#pendingBytes += bytes;
    try {
      await new Promise<void>((resolve, reject) => {
        try { this.#stdout.write(wire, (error) => error ? reject(new Error('STDIO write failed')) : resolve()); }
        catch { reject(new Error('STDIO write failed')); }
      });
    } finally {
      this.#pendingBytes -= bytes;
    }
  }

  close(): Promise<void> {
    if (this.#closed) return Promise.resolve();
    this.#closed = true;
    this.#buffer = Buffer.alloc(0);
    this.#stdin.off('data', this.#onData);
    this.#stdin.off('end', this.#onEnd);
    this.#stdin.off('error', this.#onInputError);
    this.#stdout.off('error', this.#onOutputError);
    this.onclose?.();
    return Promise.resolve();
  }

  get pendingBytes(): number { return this.#pendingBytes; }

  private assertOutputBudget(bytes: number, pending: number): void {
    assertOutputBudget(bytes, pending);
  }

  readonly #onData = (chunk: Buffer | string): void => {
    if (this.#closed) return;
    const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    if (this.#buffer.length + incoming.length > MAX_INCOMING_MESSAGE_BYTES) {
      this.onerror?.(new Error('STDIO receive limit exceeded'));
      void this.close();
      return;
    }
    this.#buffer = this.#buffer.length === 0 ? Buffer.from(incoming) : Buffer.concat([this.#buffer, incoming]);
    while (!this.#closed) {
      const newline = this.#buffer.indexOf(0x0a);
      if (newline < 0) return;
      const line = this.#buffer.subarray(0, newline);
      this.#buffer = this.#buffer.subarray(newline + 1);
      const frame = line.length > 0 && line[line.length - 1] === 0x0d ? line.subarray(0, line.length - 1) : line;
      this.#processFrame(frame);
    }
  };

  readonly #onEnd = (): void => {
    if (this.#buffer.length > 0) this.onerror?.(new Error('Incomplete STDIO frame at EOF'));
    void this.close();
  };

  readonly #onInputError = (): void => {
    this.onerror?.(new Error('STDIO input failure'));
    void this.close();
  };

  readonly #onOutputError = (): void => {
    this.onerror?.(new Error('STDIO output failure'));
    void this.close();
  };

  #processFrame(frame: Buffer): void {
    let parsed: unknown;
    try { parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(frame)); }
    catch {
      void this.#sendProtocolError(null, -32700, 'Parse error');
      return;
    }
    const validated = JSONRPCMessageSchema.safeParse(parsed);
    if (validated.success) {
      this.onmessage?.(validated.data);
      return;
    }

    if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const record = parsed as Record<string, unknown>;
      // JSON-RPC notifications never receive responses, including malformed notifications.
      if (record.jsonrpc === '2.0' && typeof record.method === 'string' && !Object.hasOwn(record, 'id')) return;
      // A client response is not a request. Do not answer malformed responses and create a loop.
      if (Object.hasOwn(record, 'result') || Object.hasOwn(record, 'error')) {
        this.onerror?.(new Error('Invalid client response message'));
        return;
      }
      const id = isRequestId(record.id) ? record.id : null;
      void this.#sendProtocolError(id, -32600, 'Invalid Request');
      return;
    }
    void this.#sendProtocolError(null, -32600, 'Invalid Request');
  }

  async #sendProtocolError(id: RequestId | null, code: -32700 | -32600, message: 'Parse error' | 'Invalid Request'): Promise<void> {
    if (this.#closed) return;
    const response = { jsonrpc: '2.0', id, error: { code, message } } as unknown as JSONRPCMessage;
    try { await this.send(response); }
    catch {
      // Never recurse by trying to report an output-budget or write failure.
      this.onerror?.(new Error('STDIO protocol error response unavailable'));
      if (this.#closed) return;
    }
  }
}

export function assertOutputBudget(serializedWireBytes: number, pendingWireBytes = 0): void {
  if (!Number.isSafeInteger(serializedWireBytes) || serializedWireBytes < 1 || !Number.isSafeInteger(pendingWireBytes) || pendingWireBytes < 0 ||
      serializedWireBytes > MAX_OUTGOING_RESPONSE_BYTES || pendingWireBytes + serializedWireBytes > MAX_OUTGOING_RESPONSE_BYTES) {
    throw new Error('RESPONSE_TOO_LARGE');
  }
}

function isRequestId(value: unknown): value is RequestId {
  return typeof value === 'string' || (typeof value === 'number' && Number.isSafeInteger(value));
}
