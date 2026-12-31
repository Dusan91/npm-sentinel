import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { fstatSync } from 'node:fs';
import type { RequestHandlerExtra } from '@modelcontextprotocol/sdk/shared/protocol.js';
import type { ServerRequest, ServerNotification } from '@modelcontextprotocol/sdk/types.js';
import { createSentinel } from '../sdk/index.js';
import { SentinelError } from '../sdk/sdk.errors.js';
import { validateWorkspaceRoot } from '../sdk/workspace-policy.js';
import { DEFAULT_DEADLINE_MS, DEFAULT_WORKER_LIMIT, MAX_DEADLINE_MS, MAX_INCOMING_MESSAGE_BYTES, MAX_OUTGOING_RESPONSE_BYTES, MCP_TOOL_NAMES, type McpServerOptions, type McpToolName, type WorkerOperation } from './mcp.types.js';
import { isMcpToolName } from './request-validator.js';
import { TOOL_REGISTRY } from './tool-registry.js';
import { WorkerManager } from './worker-manager.js';
import { LimitedStdioTransport, assertOutputBudget } from './limited-stdio-transport.js';

function errorCode(error: unknown): string {
  if (error instanceof SentinelError) return error.code;
  if (error instanceof Error && ['INVALID_INPUT','ACCESS_DENIED','RESOURCE_LIMIT','PARSE_ERROR','UNSUPPORTED_FORMAT','IO_ERROR','ANALYSIS_FAILED','CANCELLED','CAPACITY_EXCEEDED','DEADLINE_EXCEEDED','RESPONSE_TOO_LARGE','WORKER_FAILURE','WORKER_PROTOCOL','WORKER_CLOSED'].includes(error.message)) return error.message;
  return 'ANALYSIS_FAILED';
}

function safeToolError(code: string): { isError: true; content: [{ type: 'text'; text: string }]; structuredContent: { error: { code: string } } } {
  const allowed = new Set(['INVALID_INPUT','ACCESS_DENIED','RESOURCE_LIMIT','PARSE_ERROR','UNSUPPORTED_FORMAT','IO_ERROR','ANALYSIS_FAILED','CANCELLED','CAPACITY_EXCEEDED','DEADLINE_EXCEEDED','RESPONSE_TOO_LARGE','WORKER_FAILURE','WORKER_PROTOCOL','WORKER_CLOSED']);
  const safe = allowed.has(code) ? code : 'ANALYSIS_FAILED';
  return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: { code: safe } }) }], structuredContent: { error: { code: safe } } };
}

function resultTool(value: unknown): { content: [{ type: 'text'; text: string }]; structuredContent: { result: unknown } } {
  const json = JSON.stringify({ result: value });
  if (Buffer.byteLength(json, 'utf8') * 2 + 4_096 > MAX_OUTGOING_RESPONSE_BYTES) throw new Error('RESPONSE_TOO_LARGE');
  return { content: [{ type: 'text', text: json }], structuredContent: { result: value } };
}

export function createMcpServer(options: McpServerOptions): { readonly server: McpServer; close(): Promise<void> } {
  if (options === null || typeof options !== 'object' || Object.getPrototypeOf(options) !== Object.prototype ||
      Reflect.ownKeys(options).some((key) => key !== 'workspaceRoot' && key !== 'allowedTools' && key !== 'executionDeadlineMs' && key !== 'lockFd' && key !== 'lockOwnership')) throw new Error('Invalid MCP server configuration');
  const descriptors = Object.getOwnPropertyDescriptors(options);
  if (Reflect.ownKeys(descriptors).some((key) => typeof key !== 'string' || !('value' in descriptors[key]!))) throw new Error('Invalid MCP server configuration');
  const workspaceRoot = validateWorkspaceRoot(options.workspaceRoot);
  if (!Array.isArray(options.allowedTools) || Object.getPrototypeOf(options.allowedTools) !== Array.prototype ||
      Reflect.ownKeys(options.allowedTools).length !== options.allowedTools.length + 1 || Object.getOwnPropertySymbols(options.allowedTools).length > 0) throw new Error('Invalid MCP tool policy');
  const allowed = new Set<McpToolName>();
  for (let i = 0; i < options.allowedTools.length; i += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(options.allowedTools, String(i));
    if (!descriptor || !('value' in descriptor) || typeof descriptor.value !== 'string' || !isMcpToolName(descriptor.value) || allowed.has(descriptor.value)) throw new Error('Invalid MCP tool policy');
    allowed.add(descriptor.value);
  }
  const deadline = options.executionDeadlineMs ?? DEFAULT_DEADLINE_MS;
  if (!Number.isSafeInteger(deadline) || deadline < 1 || deadline > MAX_DEADLINE_MS) throw new Error('Invalid MCP deadline');
  const lockFd = options.lockFd;
  if (lockFd !== undefined) {
    if (process.platform !== 'darwin' || options.lockOwnership !== 'supervisor-darwin-flock-exclusive-v1') throw new Error('Invalid inherited lock ownership contract');
    if (!Number.isSafeInteger(lockFd) || lockFd < 3) throw new Error('Invalid inherited lock descriptor');
    try { if (!fstatSync(lockFd).isFile()) throw new Error(); }
    catch { throw new Error('Invalid inherited lock descriptor'); }
  } else if (options.lockOwnership !== undefined) throw new Error('Invalid inherited lock ownership contract');
  const sdk = createSentinel({ workspaceRoot });
  const workers = new WorkerManager(workspaceRoot, deadline, undefined, lockFd);
  const server = new McpServer({ name: 'npm-sentinel', version: sdk.getVersion() }, { maxToolInputElements: 20_000 });
  for (const name of MCP_TOOL_NAMES) {
    if (!allowed.has(name)) continue;
    const definition = TOOL_REGISTRY[name];
    server.registerTool(name, { description: definition.description, inputSchema: definition.inputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false } }, async (input: Record<string, unknown>, extra: RequestHandlerExtra<ServerRequest, ServerNotification>) => {
      try {
        if (name === 'sentinel_get_version') return resultTool(sdk.getVersion());
        if (name === 'sentinel_get_capabilities') return resultTool({ ...sdk.getCapabilities(), mcp: {
          maxConcurrentWorkers: DEFAULT_WORKER_LIMIT, pendingQueue: 0, defaultDeadlineMs: DEFAULT_DEADLINE_MS,
          maximumDeadlineMs: MAX_DEADLINE_MS, maximumIncomingMessageBytes: MAX_INCOMING_MESSAGE_BYTES,
          maximumOutgoingResponseBytes: MAX_OUTGOING_RESPONSE_BYTES, workerOldSpaceMiB: 256,
        } });
        const operation = name.slice('sentinel_'.length) as WorkerOperation;
        const value = await workers.run(operation, input, extra.signal);
        return resultTool(value);
      } catch (error) { return safeToolError(errorCode(error)); }
    });
  }
  return { server, close: async () => { await workers.close(); await server.close(); } };
}

export async function runMcpStdio(options: McpServerOptions): Promise<void> {
  const application = createMcpServer(options);
  const transport = new LimitedStdioTransport();
  let finish: (() => void) | undefined;
  const shutdownPromise = new Promise<void>((resolve) => { finish = resolve; });
  const shutdown = (): void => finish?.();
  process.stdin.once('end', shutdown);
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
  try {
    await application.server.connect(transport);
    const existingClose = transport.onclose;
    transport.onclose = () => { existingClose?.(); shutdown(); };
    await shutdownPromise;
  }
  finally {
    process.stdin.off('end', shutdown);
    process.off('SIGINT', shutdown);
    process.off('SIGTERM', shutdown);
    shutdown();
    await application.close();
  }
}
