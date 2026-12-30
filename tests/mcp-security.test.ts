import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createMcpServer } from '../src/mcp/server.js';

const roots: string[] = [];
function workspace(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'sentinel-mcp-security-')));
  roots.push(root);
  return root;
}
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); });

describe('MCP startup authorization boundary', () => {
  it('rejects accessor options without invoking the getter', () => {
    let invoked = false;
    const options = Object.create(Object.prototype) as Record<string, unknown>;
    Object.defineProperty(options, 'workspaceRoot', { enumerable: true, get: () => { invoked = true; return workspace(); } });
    Object.defineProperty(options, 'allowedTools', { enumerable: true, value: ['sentinel_get_version'] });
    expect(() => createMcpServer(options as never)).toThrow();
    expect(invoked).toBe(false);
  });

  it('rejects non-ordinary configuration, sparse allowlists and unsupported tools', () => {
    expect(() => createMcpServer(Object.assign(Object.create(null), { workspaceRoot: workspace(), allowedTools: [] }))).toThrow();
    expect(() => createMcpServer({ workspaceRoot: workspace(), allowedTools: Array(1) as never })).toThrow();
    expect(() => createMcpServer({ workspaceRoot: workspace(), allowedTools: ['sentinel_scan_package', 'sentinel_scan_package'] as never })).toThrow();
    expect(() => createMcpServer({ workspaceRoot: workspace(), allowedTools: ['sentinel_unknown'] as never })).toThrow();
    expect(() => createMcpServer({ workspaceRoot: workspace(), allowedTools: [], executionDeadlineMs: 120_001 })).toThrow();
  });

  it('accepts an explicitly authorized workspace and empty deny-all policy', async () => {
    const app = createMcpServer({ workspaceRoot: workspace(), allowedTools: [] });
    await app.close();
  });
});
