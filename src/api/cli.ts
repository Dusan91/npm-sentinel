#!/usr/bin/env node
import { API_OPERATION_NAMES, type ApiOperation } from './request-validator.js';
import { API_DEFAULTS, createApiServer } from './server.js';

function parse(args: readonly string[]): { workspaceRoot: string; allowedOperations: ApiOperation[]; deadlineMs: number; ratePerMinute: number } {
  let workspaceRoot: string | undefined; let allowlist: ApiOperation[] | undefined;
  let deadlineMs: number = API_DEFAULTS.defaultDeadlineMs; let ratePerMinute: number = API_DEFAULTS.ratePerMinute;
  const seen = new Set<string>();
  for (let i = 0; i < args.length; i += 1) {
    const flag = args[i]; const value = args[i + 1];
    if (value === undefined || !['--workspace', '--allow-operations', '--deadline-ms', '--rate-per-minute'].includes(flag!) || seen.has(flag!)) throw new Error();
    seen.add(flag!);
    i += 1;
    if (flag === '--workspace') workspaceRoot = value;
    else if (flag === '--allow-operations') {
      const list = value.split(',');
      if (list.length === 0 || list.some((name) => !API_OPERATION_NAMES.includes(name as ApiOperation)) || new Set(list).size !== list.length) throw new Error();
      allowlist = list as ApiOperation[];
    } else if (flag === '--deadline-ms') deadlineMs = Number(value);
    else ratePerMinute = Number(value);
  }
  if (!workspaceRoot || !allowlist) throw new Error();
  return { workspaceRoot, allowedOperations: allowlist, deadlineMs, ratePerMinute };
}

try {
  const token = process.env.NPM_SENTINEL_API_TOKEN;
  const config = parse(process.argv.slice(2));
  if (!token) throw new Error();
  const { app, close } = createApiServer({ ...config, token });
  const shutdown = (): void => { void close().finally(() => { process.exitCode = 0; }); };
  process.once('SIGINT', shutdown); process.once('SIGTERM', shutdown);
  await app.listen({ host: API_DEFAULTS.host, port: API_DEFAULTS.port });
} catch {
  process.stderr.write('npm-sentinel-api: startup configuration invalid or server failed.\n');
  process.exitCode = 2;
}
