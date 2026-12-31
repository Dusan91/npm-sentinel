import Fastify, { type FastifyInstance, type RawServerDefault } from 'fastify';
import { createServer, type ServerOptions } from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { DEFAULT_DEADLINE_MS, MAX_DEADLINE_MS, MAX_OUTGOING_RESPONSE_BYTES, WORKER_OLD_SPACE_MB, type WorkerOperation } from '../mcp/mcp.types.js';
import { WorkerManager } from '../mcp/worker-manager.js';
import { validateWorkspaceRoot } from '../sdk/workspace-policy.js';
import { createSentinel } from '../sdk/index.js';
import { validateCanonicalReport } from '../reporting/report-validation.js';
import { REPORT_SCHEMA_VERSION } from '../reporting/report.types.js';
import { z } from 'zod';
import { API_OPERATION_NAMES, validateApiBody, type ApiOperation, parseStrictJson } from './request-validator.js';

export const API_DEFAULTS = Object.freeze({ host: '127.0.0.1', port: 3201, workers: 2, pendingQueue: 0, ratePerMinute: 60,
  scanBodyBytes: 1_048_576, reportBodyBytes: 17_825_792, compareBodyBytes: 35_651_584, responseBytes: MAX_OUTGOING_RESPONSE_BYTES,
  maxConnections: 64, maxHeaderBytes: 16_384, aggregateRequestBytes: 41_943_040, aggregateResponseBytes: 33_554_432,
  defaultDeadlineMs: DEFAULT_DEADLINE_MS, maximumDeadlineMs: MAX_DEADLINE_MS, workerOldSpaceMiB: WORKER_OLD_SPACE_MB });
export const API_VERSION = '1.3.1';

export interface ApiServerOptions {
  readonly workspaceRoot: string;
  readonly token: string;
  readonly allowedOperations: readonly ApiOperation[];
  readonly host?: string;
  readonly port?: number;
  readonly deadlineMs?: number;
  readonly ratePerMinute?: number;
}

const ROUTES: ReadonlyArray<{ method: 'POST'; url: string; operation: ApiOperation; worker: WorkerOperation; maxBytes: number }> = [
  { method: 'POST', url: '/api/v1/scan/package', operation: 'scanPackage', worker: 'scan_package', maxBytes: API_DEFAULTS.scanBodyBytes },
  { method: 'POST', url: '/api/v1/scan/javascript', operation: 'scanJavaScript', worker: 'scan_javascript', maxBytes: API_DEFAULTS.scanBodyBytes },
  { method: 'POST', url: '/api/v1/scan/dependencies', operation: 'scanDependencies', worker: 'scan_dependencies', maxBytes: API_DEFAULTS.scanBodyBytes },
  { method: 'POST', url: '/api/v1/scan/threats', operation: 'scanThreats', worker: 'scan_threats', maxBytes: API_DEFAULTS.scanBodyBytes },
  { method: 'POST', url: '/api/v1/artifact/hash', operation: 'hashArtifact', worker: 'hash_artifact', maxBytes: API_DEFAULTS.scanBodyBytes },
  { method: 'POST', url: '/api/v1/artifact/verify', operation: 'verifyArtifact', worker: 'verify_integrity', maxBytes: API_DEFAULTS.scanBodyBytes },
  { method: 'POST', url: '/api/v1/reports/generate', operation: 'generateReport', worker: 'generate_report', maxBytes: API_DEFAULTS.reportBodyBytes },
  { method: 'POST', url: '/api/v1/reports/compare', operation: 'compareReports', worker: 'compare_reports', maxBytes: API_DEFAULTS.compareBodyBytes },
];

const KNOWN_ERRORS: Readonly<Record<string, { status: number; code: string }>> = Object.freeze({
  INVALID_INPUT: { status: 400, code: 'INVALID_INPUT' }, DUPLICATE_KEY: { status: 400, code: 'INVALID_INPUT' }, PARSE_ERROR: { status: 400, code: 'INVALID_INPUT' },
  ACCESS_DENIED: { status: 403, code: 'ACCESS_DENIED' }, UNSUPPORTED_FORMAT: { status: 400, code: 'INVALID_INPUT' },
  RESOURCE_LIMIT: { status: 413, code: 'RESOURCE_LIMIT' }, RESPONSE_TOO_LARGE: { status: 413, code: 'RESPONSE_TOO_LARGE' },
  CAPACITY_EXCEEDED: { status: 503, code: 'CAPACITY_EXCEEDED' }, WORKER_CLOSED: { status: 503, code: 'UNAVAILABLE' },
  DEADLINE_EXCEEDED: { status: 504, code: 'DEADLINE_EXCEEDED' }, CANCELLED: { status: 499, code: 'CANCELLED' },
  IO_ERROR: { status: 400, code: 'INPUT_UNAVAILABLE' }, ANALYSIS_FAILED: { status: 500, code: 'ANALYSIS_FAILED' },
  WORKER_FAILURE: { status: 500, code: 'ANALYSIS_FAILED' }, WORKER_PROTOCOL: { status: 500, code: 'ANALYSIS_FAILED' },
});
const comparisonResponse = z.object({
  schemaVersion: z.literal(REPORT_SCHEMA_VERSION), compatibleScope: z.boolean(), inputContentChanged: z.boolean(),
  inputContentStatus: z.enum(['same', 'changed', 'unavailable']), scopeExplanation: z.string().max(16_384),
  findings: z.array(z.object({ fingerprint: z.string().max(256), kind: z.enum(['base', 'threat']), status: z.enum(['new', 'persistent', 'changed', 'not-observed']),
    ruleId: z.string().max(128), scopeQualified: z.boolean() }).strict()).max(120_000),
  riskScoreChange: z.object({ available: z.boolean(), before: z.number().finite().optional(), after: z.number().finite().optional(), explanation: z.string().max(16_384) }).strict(),
}).strict();

function digest(value: string): Buffer { return createHash('sha256').update(value, 'utf8').digest(); }
function validToken(value: string): boolean { return /^[A-Za-z0-9_-]{43,128}$/.test(value); }
function errorCode(error: unknown): string { return error instanceof Error ? error.message : 'ANALYSIS_FAILED'; }
function sendError(reply: { code(status: number): { send(value: unknown): unknown } }, status: number, code: string): unknown {
  return reply.code(status).send({ error: { code } });
}
function clientAddress(request: { readonly socket: { readonly remoteAddress: string | undefined } }): string { return request.socket.remoteAddress ?? 'unknown'; }
function validateWorkerValue(operation: ApiOperation, value: unknown): unknown {
  if (operation === 'generateReport') {
    if (typeof value !== 'string') throw new Error('WORKER_PROTOCOL');
    return value;
  }
  if (operation === 'compareReports') {
    const parsed = comparisonResponse.safeParse(value);
    if (!parsed.success) throw new Error('WORKER_PROTOCOL');
    return parsed.data;
  }
  return validateCanonicalReport(value);
}

export function createApiServer(options: ApiServerOptions): { readonly app: FastifyInstance<RawServerDefault>; close(): Promise<void> } {
  if (options === null || typeof options !== 'object' || Object.getPrototypeOf(options) !== Object.prototype) throw new Error('Invalid API configuration');
  const allowedKeys = new Set(['workspaceRoot', 'token', 'allowedOperations', 'host', 'port', 'deadlineMs', 'ratePerMinute']);
  if (Reflect.ownKeys(options).some((key) => typeof key !== 'string' || !allowedKeys.has(key))) throw new Error('Invalid API configuration');
  const workspaceRoot = validateWorkspaceRoot(options.workspaceRoot);
  const host = options.host ?? API_DEFAULTS.host; const port = options.port ?? API_DEFAULTS.port;
  if (host !== API_DEFAULTS.host || !Number.isInteger(port) || port < 1 || port > 65_535) throw new Error('Invalid API bind configuration');
  if (typeof options.token !== 'string' || !validToken(options.token)) throw new Error('Invalid API token');
  const deadline = options.deadlineMs ?? DEFAULT_DEADLINE_MS;
  if (!Number.isSafeInteger(deadline) || deadline < 1 || deadline > MAX_DEADLINE_MS) throw new Error('Invalid API deadline');
  const rate = options.ratePerMinute ?? API_DEFAULTS.ratePerMinute;
  if (!Number.isSafeInteger(rate) || rate < 1 || rate > 10_000) throw new Error('Invalid API rate');
  if (!Array.isArray(options.allowedOperations) || new Set(options.allowedOperations).size !== options.allowedOperations.length || options.allowedOperations.some((op) => !API_OPERATION_NAMES.includes(op))) throw new Error('Invalid API allowlist');
  const allowed = new Set(options.allowedOperations);
  const tokenDigest = digest(options.token);
  const buckets = new Map<string, { count: number; until: number }>();
  let aggregateRequestBytes = 0;
  let aggregateResponseBytes = 0;
  const reservedRequests = new WeakMap<object, number>();
  const sdk = createSentinel({ workspaceRoot, maxConcurrentOperations: 2 });
  const workers = new WorkerManager(workspaceRoot, deadline);
  const app = Fastify<RawServerDefault>({ logger: false, bodyLimit: API_DEFAULTS.compareBodyBytes, maxRequestsPerSocket: 100, requestTimeout: 30_000,
    connectionTimeout: 10_000, keepAliveTimeout: 5_000, trustProxy: false,
    serverFactory: (handler, serverOptions) => createServer({ ...(serverOptions as ServerOptions), maxHeaderSize: API_DEFAULTS.maxHeaderBytes }, handler) });
  app.server.maxConnections = API_DEFAULTS.maxConnections;
  app.server.maxHeadersCount = 64;
  app.server.headersTimeout = 10_000;
  app.addContentTypeParser('application/json', { parseAs: 'buffer', bodyLimit: API_DEFAULTS.compareBodyBytes }, (_request, body, done) => {
    try {
      const bytes = body as Buffer;
      const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      done(null, parseStrictJson(text));
    } catch (error) { done(error instanceof Error && ['DUPLICATE_KEY', 'RESOURCE_LIMIT'].includes(error.message) ? error : new Error('PARSE_ERROR')); }
  });
  app.setErrorHandler((error, _request, reply) => {
    const statusCode = error !== null && typeof error === 'object' && 'statusCode' in error ? (error as { statusCode?: unknown }).statusCode : undefined;
    if (statusCode === 413) return sendError(reply, 413, 'RESOURCE_LIMIT');
    if (statusCode === 415) return sendError(reply, 415, 'UNSUPPORTED_MEDIA_TYPE');
    if (statusCode === 408) return sendError(reply, 408, 'REQUEST_TIMEOUT');
    const mapped = KNOWN_ERRORS[errorCode(error)];
    return mapped ? sendError(reply, mapped.status, mapped.code) : sendError(reply, 400, 'INVALID_INPUT');
  });
  app.addHook('onSend', async (_request, reply, payload) => {
    reply.header('cache-control', 'no-store');
    reply.header('x-content-type-options', 'nosniff');
    return payload;
  });

  app.addHook('onRequest', async (request, reply) => {
    const hostHeader = request.headers.host;
    if (hostHeader !== `${API_DEFAULTS.host}:${port}`) { sendError(reply, 400, 'INVALID_HOST'); return; }
    if (request.headers.origin !== undefined) { sendError(reply, 403, 'ORIGIN_REJECTED'); return; }
    const encoding = request.headers['content-encoding'];
    if (encoding !== undefined && encoding.toLowerCase() !== 'identity') { sendError(reply, 415, 'UNSUPPORTED_ENCODING'); return; }
    if (request.method === 'POST') {
      const contentType = request.headers['content-type'];
      if (typeof contentType !== 'string' || !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(contentType)) { sendError(reply, 415, 'UNSUPPORTED_MEDIA_TYPE'); return; }
      const rawLengths = request.raw.rawHeaders.filter((header, index) => index % 2 === 0 && header.toLowerCase() === 'content-length');
      const lengthText = request.headers['content-length'];
      if (rawLengths.length !== 1 || typeof lengthText !== 'string' || !/^(?:0|[1-9]\d{0,8})$/.test(lengthText)) { sendError(reply, 411, 'CONTENT_LENGTH_REQUIRED'); return; }
      const length = Number(lengthText);
      if (length > API_DEFAULTS.compareBodyBytes) { sendError(reply, 413, 'RESOURCE_LIMIT'); return; }
      if (aggregateRequestBytes + length > API_DEFAULTS.aggregateRequestBytes) { sendError(reply, 503, 'RESOURCE_BUDGET_EXCEEDED'); return; }
      aggregateRequestBytes += length;
      reservedRequests.set(request, length);
      let released = false;
      const release = (): void => { if (released) return; released = true; aggregateRequestBytes -= length; reservedRequests.delete(request); };
      reply.raw.once('finish', release); reply.raw.once('close', release);
    }
    if (request.url === '/health') return;
    const rawAuth = request.headers.authorization;
    const count = request.raw.rawHeaders.filter((header, index) => index % 2 === 0 && header.toLowerCase() === 'authorization').length;
    if (count !== 1 || typeof rawAuth !== 'string' || rawAuth.length > 140 || !/^Bearer [A-Za-z0-9_-]{43,128}$/.test(rawAuth)) { sendError(reply, 401, 'UNAUTHORIZED'); return; }
    const supplied = rawAuth.slice(7);
    const matches = timingSafeEqual(digest(supplied), tokenDigest) && supplied.length === options.token.length;
    if (!matches) { sendError(reply, 401, 'UNAUTHORIZED'); return; }
    const now = Date.now();
    const key = clientAddress(request);
    let bucket = buckets.get(key);
    if (!bucket || now >= bucket.until) { if (buckets.size >= 2_048) buckets.clear(); bucket = { count: 0, until: now + 60_000 }; buckets.set(key, bucket); }
    bucket.count += 1;
    if (bucket.count > rate) { reply.header('retry-after', '60'); sendError(reply, 429, 'RATE_LIMITED'); return; }
  });

  app.get('/health', async (_request, reply) => reply.code(200).send({ status: 'ok' }));
  app.get('/api/v1/version', async (_request, reply) => reply.send({ version: API_VERSION, sdkVersion: sdk.getVersion(), reportSchemaVersion: sdk.getCapabilities().reportSchemaVersion }));
  app.get('/api/v1/capabilities', async (_request, reply) => reply.send({ version: API_VERSION, sdkVersion: sdk.getVersion(), reportSchemaVersion: sdk.getCapabilities().reportSchemaVersion,
    operations: API_OPERATION_NAMES.filter((name) => allowed.has(name)), reportFormats: sdk.getCapabilities().reportFormats,
    maxConcurrentWorkers: 2, pendingQueue: 0, defaultDeadlineMs: DEFAULT_DEADLINE_MS, maximumDeadlineMs: MAX_DEADLINE_MS,
    maxRequestBytes: { analysis: API_DEFAULTS.scanBodyBytes, reportGeneration: API_DEFAULTS.reportBodyBytes, comparison: API_DEFAULTS.compareBodyBytes }, maxResponseBytes: API_DEFAULTS.responseBytes }));
  for (const route of ROUTES) {
    app.route({ method: route.method, url: route.url, bodyLimit: route.maxBytes, handler: async (request, reply) => {
      if (!allowed.has(route.operation)) return sendError(reply, 403, 'OPERATION_DISABLED');
      let input: Record<string, unknown>;
      try { input = validateApiBody(route.operation, request.body); }
      catch { return sendError(reply, 400, 'INVALID_INPUT'); }
      const abort = new AbortController();
      const onAbort = (): void => abort.abort();
      request.raw.once('aborted', onAbort);
      reply.raw.once('close', () => { if (!reply.raw.writableEnded) abort.abort(); });
      try {
        const value = validateWorkerValue(route.operation, await workers.run(route.worker, input, abort.signal));
        const serialized = JSON.stringify(value);
        if (serialized === undefined || Buffer.byteLength(serialized, 'utf8') > API_DEFAULTS.responseBytes) return sendError(reply, 413, 'RESPONSE_TOO_LARGE');
        const outputBytes = Buffer.byteLength(serialized, 'utf8');
        if (aggregateResponseBytes + outputBytes > API_DEFAULTS.aggregateResponseBytes) return sendError(reply, 503, 'RESOURCE_BUDGET_EXCEEDED');
        aggregateResponseBytes += outputBytes;
        let released = false;
        const release = (): void => { if (released) return; released = true; aggregateResponseBytes -= outputBytes; };
        reply.raw.once('finish', release); reply.raw.once('close', release);
        return reply.code(200).type('application/json; charset=utf-8').send(serialized);
      } catch (error) {
        const mapped = KNOWN_ERRORS[errorCode(error)] ?? { status: 500, code: 'ANALYSIS_FAILED' };
        return sendError(reply, mapped.status, mapped.code);
      } finally { request.raw.off('aborted', onAbort); }
    } });
  }
  return { app, close: async () => { await workers.close(); await app.close(); buckets.clear(); aggregateRequestBytes = 0; aggregateResponseBytes = 0; } };
}
