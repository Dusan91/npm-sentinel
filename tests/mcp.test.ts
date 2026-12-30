import { describe, expect, it } from 'vitest';
import { MCP_TOOL_NAMES } from '../src/mcp/mcp.types.js';
import { TOOL_REGISTRY } from '../src/mcp/tool-registry.js';
import { TOOL_SCHEMAS } from '../src/mcp/request-validator.js';
import { assertOutputBudget } from '../src/mcp/limited-stdio-transport.js';
import { MAX_OUTGOING_RESPONSE_BYTES } from '../src/mcp/mcp.types.js';

describe('MCP tool registry', () => {
  it('defines all ten stable read-only tools with strict input schemas', () => {
    expect(Object.keys(TOOL_REGISTRY).sort()).toEqual([...MCP_TOOL_NAMES].sort());
    expect(Object.keys(TOOL_SCHEMAS).sort()).toEqual([...MCP_TOOL_NAMES].sort());
    for (const tool of Object.values(TOOL_REGISTRY)) {
      expect(tool.description.length).toBeGreaterThan(20);
      expect(tool.inputSchema).toBeDefined();
    }
  });

  it('rejects unknown properties and invalid path types before dispatch', () => {
    expect(TOOL_SCHEMAS.sentinel_scan_package.safeParse({ path: 'package.json', workspaceRoot: '/' }).success).toBe(false);
    expect(TOOL_SCHEMAS.sentinel_scan_package.safeParse({ path: 17 }).success).toBe(false);
    expect(TOOL_SCHEMAS.sentinel_verify_integrity.safeParse({ path: 'artifact', expected: Array(65).fill({ identity: 'x' }) }).success).toBe(false);
    expect(TOOL_SCHEMAS.sentinel_scan_javascript.safeParse({ path: 'setup.js', sourceType: 'commonjs' }).success).toBe(false);
  });

  it('enforces the outgoing wire-byte budget, including the newline frame byte', () => {
    expect(() => assertOutputBudget(MAX_OUTGOING_RESPONSE_BYTES)).not.toThrow();
    expect(() => assertOutputBudget(MAX_OUTGOING_RESPONSE_BYTES + 1)).toThrow('RESPONSE_TOO_LARGE');
    expect(() => assertOutputBudget(1, MAX_OUTGOING_RESPONSE_BYTES)).toThrow('RESPONSE_TOO_LARGE');
  });
});
