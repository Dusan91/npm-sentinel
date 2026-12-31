import { spawnSync } from 'node:child_process';

const commands = [
  ['run', 'typecheck'], ['test'], ['run', 'test:security'], ['run', 'test:fuzz'], ['run', 'build'],
  ['run', 'test:sdk'], ['run', 'test:mcp'], ['run', 'test:terminal'], ['run', 'test:sdk-package'], ['run', 'sbom'],
  ['run', 'test:api'],
  ['exec', 'node', 'scripts/check-package.mjs'],
];
for (const args of commands) {
  const result = spawnSync('pnpm', args, { stdio: 'inherit', shell: process.platform === 'win32' });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}
