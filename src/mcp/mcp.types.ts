export const MCP_TOOL_NAMES = [
  'sentinel_scan_package', 'sentinel_scan_javascript', 'sentinel_scan_dependencies',
  'sentinel_hash_artifact', 'sentinel_verify_integrity', 'sentinel_scan_threats',
  'sentinel_generate_report', 'sentinel_compare_reports', 'sentinel_get_capabilities',
  'sentinel_get_version',
] as const;

export type McpToolName = typeof MCP_TOOL_NAMES[number];
export interface McpServerOptions {
  readonly workspaceRoot: string;
  readonly allowedTools: readonly McpToolName[];
  readonly executionDeadlineMs?: number;
  /** Trusted supervisor-inherited, already-locked regular-file descriptor. Presence alone does not prove ownership. */
  readonly lockFd?: number;
  /** Required supervisor assertion; the application cannot query flock ownership through Node's core APIs. */
  readonly lockOwnership?: 'supervisor-darwin-flock-exclusive-v1';
}
export const DEFAULT_WORKER_LIMIT = 2;
export const MAX_WORKER_LIMIT = 2;
export const DEFAULT_DEADLINE_MS = 30_000;
export const MAX_DEADLINE_MS = 120_000;
export const MAX_INCOMING_MESSAGE_BYTES = 1_048_576;
export const MAX_WORKER_REQUEST_BYTES = 39_845_888;
export const MAX_OUTGOING_RESPONSE_BYTES = 16_777_216;
export const WORKER_OLD_SPACE_MB = 256;

export type WorkerOperation = 'scan_package' | 'scan_javascript' | 'scan_dependencies' | 'hash_artifact' |
  'verify_integrity' | 'scan_threats' | 'generate_report' | 'compare_reports';
export interface WorkerRequest { readonly operation: WorkerOperation; readonly workspaceRoot: string; readonly input: unknown; }
export type WorkerResponse = { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly code: string };
