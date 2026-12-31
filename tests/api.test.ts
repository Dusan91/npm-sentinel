import { afterEach, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { createApiServer } from '../src/api/server.js';
import { parseStrictJson, validateApiBody } from '../src/api/request-validator.js';

const token = randomBytes(32).toString('base64url');
const open = new Set<Awaited<ReturnType<typeof createApiServer>>>();
function server(allowedOperations: readonly ('scanPackage' | 'scanJavaScript' | 'scanDependencies' | 'scanThreats' | 'hashArtifact' | 'verifyArtifact' | 'generateReport' | 'compareReports')[] = []) {
  const instance = createApiServer({ workspaceRoot: process.cwd(), token, allowedOperations, ratePerMinute: 60 }); open.add(instance); return instance;
}
const headers = { host: '127.0.0.1:3201', authorization: `Bearer ${token}` };
afterEach(async () => { for (const item of open) await item.close(); open.clear(); });

describe('REST API v1 request security', () => {
  it('rejects duplicate object keys, including escaped aliases and nested duplicates', () => {
    expect(() => parseStrictJson('{"path":"a","path":"b"}')).toThrow('DUPLICATE_KEY');
    expect(() => parseStrictJson('{"path":"a","\\u0070ath":"b"}')).toThrow('DUPLICATE_KEY');
    expect(() => parseStrictJson('{"a":{"x":1,"x":2}}')).toThrow('DUPLICATE_KEY');
    expect(parseStrictJson('{"a":[1,{"x":2}]}')).toEqual({ a: [1, { x: 2 }] });
  });

  it('rejects unknown properties and invalid values at runtime', () => {
    expect(() => validateApiBody('scanPackage', { path: 'package.json', workspaceRoot: '/' })).toThrow('INVALID_INPUT');
    expect(() => validateApiBody('scanJavaScript', { path: 3 })).toThrow('INVALID_INPUT');
    expect(validateApiBody('scanJavaScript', { path: 'src.js', sourceType: 'module' })).toEqual({ path: 'src.js', sourceType: 'module' });
  });

  it('keeps health minimal and requires a single valid bearer header everywhere else', async () => {
    const app = server().app;
    expect((await app.inject({ method: 'GET', url: '/health', headers: { host: '127.0.0.1:3201' } })).json()).toEqual({ status: 'ok' });
    expect((await app.inject({ method: 'GET', url: '/api/v1/version', headers: { host: '127.0.0.1:3201' } })).statusCode).toBe(401);
    expect((await app.inject({ method: 'GET', url: '/api/v1/version', headers: { ...headers, authorization: `Bearer ${token}, Bearer ${token}` } })).statusCode).toBe(401);
    const version = await app.inject({ method: 'GET', url: '/api/v1/version', headers });
    expect(version.statusCode).toBe(200);
    expect(version.json()).toMatchObject({ version: '1.3.0', sdkVersion: '1.2.0', reportSchemaVersion: '1.2.0' });
    expect(version.body).not.toContain(token);
    expect((await app.inject({ method: 'GET', url: '/api/v1/version?token=not-used', headers: { host: '127.0.0.1:3201' } })).statusCode).toBe(401);
    expect((await app.inject({ method: 'GET', url: '/api/v1/version', headers: { ...headers, authorization: `Bearer ${'b'.repeat(43)}` } })).statusCode).toBe(401);
  });

  it('rejects unexpected hosts, browser origins, and compressed bodies', async () => {
    const app = server().app;
    expect((await app.inject({ method: 'GET', url: '/health', headers: { host: 'localhost:3201' } })).statusCode).toBe(400);
    expect((await app.inject({ method: 'GET', url: '/health', headers: { ...headers, origin: 'http://127.0.0.1:3201' } })).statusCode).toBe(403);
    expect((await app.inject({ method: 'GET', url: '/api/v1/version', headers: { ...headers, 'x-forwarded-host': 'evil.example' } })).statusCode).toBe(200);
    expect((await app.inject({ method: 'POST', url: '/api/v1/scan/package', headers: { ...headers, 'content-type': 'application/json', 'content-encoding': 'gzip' }, payload: '{}' })).statusCode).toBe(415);
    const malformedUtf8 = await app.inject({ method: 'POST', url: '/api/v1/scan/package', headers: { ...headers, 'content-type': 'application/json' }, payload: Buffer.from([0xff, 0xfe]) });
    expect(malformedUtf8.statusCode).toBe(400);
  });

  it('requires authentication on alternate methods and does not expose route details', async () => {
    const app = server().app;
    expect((await app.inject({ method: 'HEAD', url: '/api/v1/version', headers: { host: '127.0.0.1:3201' } })).statusCode).toBe(401);
    const options = await app.inject({ method: 'OPTIONS', url: '/api/v1/scan/package', headers: { host: '127.0.0.1:3201', origin: 'http://127.0.0.1:3201' } });
    expect(options.statusCode).toBe(403);
    expect(options.headers['access-control-allow-origin']).toBeUndefined();
    expect((await app.inject({ method: 'DELETE', url: '/api/v1/scan/package', headers: { host: '127.0.0.1:3201' } })).statusCode).toBe(401);
  });

  it('rejects non-loopback binds and malformed operator tokens', () => {
    expect(() => createApiServer({ workspaceRoot: process.cwd(), host: '0.0.0.0', token, allowedOperations: [] })).toThrow('Invalid API bind configuration');
    expect(() => createApiServer({ workspaceRoot: process.cwd(), token: 'too-short', allowedOperations: [] })).toThrow('Invalid API token');
  });

  it('enforces scan, report and comparison byte limits before analysis', async () => {
    const app = server(['scanPackage', 'generateReport', 'compareReports']).app;
    const send = (url: string, size: number) => app.inject({ method: 'POST', url, headers: { ...headers, 'content-type': 'application/json' }, payload: Buffer.alloc(size, 0x20) });
    expect((await send('/api/v1/scan/package', 1_048_577)).statusCode).toBe(413);
    expect((await send('/api/v1/reports/generate', 17_825_793)).statusCode).toBe(413);
    expect((await send('/api/v1/reports/compare', 35_651_585)).statusCode).toBe(413);
  });

  it('does not advertise disabled operations and denies their routes independently', async () => {
    const app = server([]).app;
    const caps = await app.inject({ method: 'GET', url: '/api/v1/capabilities', headers });
    expect(caps.json().operations).toEqual([]);
    const response = await app.inject({ method: 'POST', url: '/api/v1/scan/package', headers: { ...headers, 'content-type': 'application/json' }, payload: { path: 'package.json' } });
    expect(response.statusCode).toBe(403);
    expect(response.json()).toEqual({ error: { code: 'OPERATION_DISABLED' } });
  });

  it('bounds authenticated request rate state and returns a stable rate-limit error', async () => {
    const instance = createApiServer({ workspaceRoot: process.cwd(), token, allowedOperations: [], ratePerMinute: 1 }); open.add(instance);
    const first = await instance.app.inject({ method: 'GET', url: '/api/v1/version', headers });
    const second = await instance.app.inject({ method: 'GET', url: '/api/v1/version', headers });
    expect(first.statusCode).toBe(200);
    expect(second.statusCode).toBe(429);
    expect(second.json()).toEqual({ error: { code: 'RATE_LIMITED' } });
  });

  it('maps malformed JSON and validation errors to sanitized responses', async () => {
    const app = server(['scanPackage']).app;
    const duplicate = await app.inject({ method: 'POST', url: '/api/v1/scan/package', headers: { ...headers, 'content-type': 'application/json' }, payload: '{"path":"a","path":"b"}' });
    expect(duplicate.statusCode).toBe(400);
    expect(duplicate.body).not.toContain('path');
    const invalid = await app.inject({ method: 'POST', url: '/api/v1/scan/package', headers: { ...headers, 'content-type': 'application/json' }, payload: { path: '../outside' } });
    expect(invalid.statusCode).toBe(400);
  });
});
