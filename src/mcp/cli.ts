#!/usr/bin/env node
import { runMcpStdio } from './server.js';
import { MCP_TOOL_NAMES, type McpToolName } from './mcp.types.js';

function parseArguments(args: readonly string[]): { workspaceRoot: string; allowedTools: McpToolName[]; executionDeadlineMs?: number } {
  let workspaceRoot: string | undefined;
  let allowedTools: McpToolName[] | undefined;
  let executionDeadlineMs: number | undefined;
  for (let index = 0; index < args.length; index += 1) {
    const flag = args[index];
    const value = args[index + 1];
    if ((flag === '--workspace' || flag === '--allow-tools' || flag === '--deadline-ms') && value !== undefined) {
      index += 1;
      if (flag === '--workspace') workspaceRoot = value;
      else if (flag === '--allow-tools') {
        const names = value.split(',');
        if (names.some((name) => !(MCP_TOOL_NAMES as readonly string[]).includes(name)) || new Set(names).size !== names.length) throw new Error();
        allowedTools = names as McpToolName[];
      } else executionDeadlineMs = Number(value);
    } else throw new Error();
  }
  if (!workspaceRoot || !allowedTools) throw new Error();
  return { workspaceRoot, allowedTools, ...(executionDeadlineMs === undefined ? {} : { executionDeadlineMs }) };
}

try {
  const options = parseArguments(process.argv.slice(2));
  await runMcpStdio(options);
} catch {
  process.stderr.write('npm-sentinel-mcp: startup configuration invalid or server failed.\n');
  process.exitCode = 2;
}
