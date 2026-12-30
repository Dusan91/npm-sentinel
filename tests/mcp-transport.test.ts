import { PassThrough, Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { LimitedStdioTransport } from '../src/mcp/limited-stdio-transport.js';
import { MAX_OUTGOING_RESPONSE_BYTES } from '../src/mcp/mcp.types.js';

const tick = () => new Promise<void>((resolve) => setImmediate(resolve));
const wire = (message: unknown) => `${JSON.stringify(message)}\n`;

describe('bounded MCP STDIO transport', () => {
  it('returns parse and invalid-request errors without echoing input, and does not answer notifications or responses', async () => {
    const input = new PassThrough();
    let output = '';
    const stdout = new Writable({ write(chunk, _encoding, callback) { output += chunk.toString(); callback(); } });
    const transport = new LimitedStdioTransport(input, stdout);
    const received: unknown[] = [];
    transport.onmessage = (message) => received.push(message);
    await transport.start();

    input.write('not-json\n');
    input.write(Buffer.from([0x7b, 0x22, 0x78, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d, 0x0a]));
    input.write('{"jsonrpc":"2.0","id":7,"method":"tools/call","params":"bad"}\n');
    input.write('{"jsonrpc":"2.0","id":null,"method":"tools/call"}\n');
    input.write('{"jsonrpc":"2.0","method":"notifications/initialized","params":"bad"}\n');
    input.write('{"jsonrpc":"2.0","id":9,"result":{},"unexpected":true}\n');
    await tick();

    const messages = output.trimEnd().split('\n').map((line) => JSON.parse(line));
    expect(messages).toEqual([
      { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } },
      { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } },
      { jsonrpc: '2.0', id: 7, error: { code: -32600, message: 'Invalid Request' } },
      { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } },
    ]);
    expect(received).toHaveLength(0);
    expect(output.includes('not-json')).toBe(false);
    await transport.close();
  });

  it('processes fragmented and coalesced valid frames and ignores incomplete EOF without a response', async () => {
    const input = new PassThrough();
    let output = '';
    const stdout = new Writable({ write(chunk, _encoding, callback) { output += chunk.toString(); callback(); } });
    const transport = new LimitedStdioTransport(input, stdout);
    const received: unknown[] = [];
    transport.onmessage = (message) => received.push(message);
    await transport.start();
    input.write('{"jsonrpc":"2.0","method":"notifications/initialized"');
    input.write('}\n{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
    await tick();
    expect(received).toHaveLength(3);
    expect(output).toBe('');
    input.write('{"jsonrpc":"2.0","id":');
    input.end();
    await tick();
    expect(output).toBe('');
    expect(transport.pendingBytes).toBe(0);
  });

  it('accounts exact UTF-8 wire bytes and holds aggregate reservation until a backpressured write completes', async () => {
    const input = new PassThrough();
    let releaseWrite: (() => void) | undefined;
    const stdout = new Writable({ write(_chunk, _encoding, callback) { releaseWrite = () => callback(); } });
    const transport = new LimitedStdioTransport(input, stdout);
    await transport.start();

    const base = { jsonrpc: '2.0', id: 1, result: { value: '' } };
    const exact = { ...base, result: { value: 'é'.repeat(1) } };
    const overhead = Buffer.byteLength(wire(exact), 'utf8') - 2;
    const count = Math.floor((MAX_OUTGOING_RESPONSE_BYTES - overhead) / 2);
    const remainder = MAX_OUTGOING_RESPONSE_BYTES - overhead - count * 2;
    const exactValue = 'é'.repeat(count) + 'x'.repeat(remainder);
    const exactMessage = { ...base, result: { value: exactValue } };
    expect(Buffer.byteLength(wire(exactMessage), 'utf8')).toBe(MAX_OUTGOING_RESPONSE_BYTES);
    const oversizedMessage = { ...base, result: { value: `${exactValue}x` } };
    expect(Buffer.byteLength(wire(oversizedMessage), 'utf8')).toBe(MAX_OUTGOING_RESPONSE_BYTES + 1);
    await expect(transport.send(oversizedMessage as never)).rejects.toThrow('RESPONSE_TOO_LARGE');
    expect(transport.pendingBytes).toBe(0);
    const pending = transport.send(exactMessage as never);
    await tick();
    expect(transport.pendingBytes).toBe(MAX_OUTGOING_RESPONSE_BYTES);
    await expect(transport.send({ jsonrpc: '2.0', id: 2, result: {} } as never)).rejects.toThrow('RESPONSE_TOO_LARGE');
    releaseWrite?.();
    await pending;
    expect(transport.pendingBytes).toBe(0);

    const recovery = transport.send({ jsonrpc: '2.0', id: 3, result: { value: 'é' } } as never);
    await tick();
    releaseWrite?.();
    await recovery;
    expect(transport.pendingBytes).toBe(0);
    await transport.close();
  });

  it('releases byte reservations on failed writes', async () => {
    const input = new PassThrough();
    const stdout = new Writable({ write(_chunk, _encoding, callback) { callback(new Error('synthetic write failure')); } });
    const transport = new LimitedStdioTransport(input, stdout);
    await transport.start();
    await expect(transport.send({ jsonrpc: '2.0', id: 1, result: {} } as never)).rejects.toThrow('STDIO write failed');
    expect(transport.pendingBytes).toBe(0);
    await transport.close();
  });

  it('fails closed after the output stream disconnects and releases its reservation', async () => {
    const input = new PassThrough();
    const stdout = new Writable({ write(_chunk, _encoding, callback) { callback(); } });
    const transport = new LimitedStdioTransport(input, stdout);
    await transport.start();
    stdout.destroy();
    await tick();
    await expect(transport.send({ jsonrpc: '2.0', id: 1, result: {} } as never)).rejects.toThrow('STDIO write failed');
    expect(transport.pendingBytes).toBe(0);
  });
});
