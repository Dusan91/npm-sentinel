import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';

const packageManifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));

const dir = await mkdtemp(join(tmpdir(), 'npm-sentinel-pack-check-'));
try {
  const packed = spawnSync('pnpm', ['pack', '--pack-destination', dir], { encoding: 'utf8', env: { ...process.env, npm_config_ignore_scripts: 'true' } });
  if (packed.status !== 0) throw new Error(`pnpm pack failed: ${packed.stderr || packed.stdout}`);
  const archive = join(dir, `npm-sentinel-${packageManifest.version}.tgz`);
  const listed = spawnSync('tar', ['-tzf', archive], { encoding: 'utf8' });
  if (listed.status !== 0) throw new Error('Could not inspect package archive contents.');
  const entries = listed.stdout.split('\n').filter(Boolean);
  const allowed = /^(package\/(?:dist\/|docs\/|reports\/)|package\/(?:package\.json|README\.md|SECURITY\.md|CHANGELOG\.md)$)/;
  const rejected = entries.filter((entry) => !allowed.test(entry));
  if (rejected.length > 0 || !entries.includes('package/dist/cli.js') || !entries.includes('package/dist/sdk/index.js') ||
      !entries.includes('package/dist/sdk/index.d.ts') || !entries.includes('package/dist/mcp/cli.js') ||
      !entries.includes('package/dist/mcp/analysis-worker.js') || !entries.includes('package/dist/api/cli.js') ||
      !entries.includes('package/dist/api/server.js') || !entries.includes('package/package.json')) {
    throw new Error(`Package file allowlist check failed: ${rejected.join(', ') || 'required entry absent'}`);
  }
  console.log(`Package content check passed (${entries.length} entries, archive not extracted).`);
} finally { await rm(dir, { recursive: true, force: true }); }
