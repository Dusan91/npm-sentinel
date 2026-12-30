import { z } from 'zod';
import { MCP_TOOL_NAMES, type McpToolName } from './mcp.types.js';

const path = z.string().min(1).max(4_096).refine((value) => !value.includes('\0'), 'Invalid path');
const integritySource = z.object({ identity: z.string().min(1).max(4_096), metadata: z.string().max(16_384).optional() }).strict();
const report = z.unknown();

export const TOOL_SCHEMAS = {
  sentinel_scan_package: z.object({ path }).strict(),
  sentinel_scan_javascript: z.object({ path, sourceType: z.enum(['script', 'module']).optional() }).strict(),
  sentinel_scan_dependencies: z.object({ path, lockfilePath: path.optional() }).strict(),
  sentinel_hash_artifact: z.object({ path }).strict(),
  sentinel_verify_integrity: z.object({ path, expected: z.array(integritySource).max(64) }).strict(),
  sentinel_scan_threats: z.object({ path }).strict(),
  sentinel_generate_report: z.object({ report, format: z.enum(['json', 'html', 'markdown', 'sarif']) }).strict(),
  sentinel_compare_reports: z.object({ baseline: report, current: report }).strict(),
  sentinel_get_capabilities: z.object({}).strict(),
  sentinel_get_version: z.object({}).strict(),
} satisfies Record<McpToolName, z.ZodType>;

export function isMcpToolName(value: string): value is McpToolName {
  return (MCP_TOOL_NAMES as readonly string[]).includes(value);
}
