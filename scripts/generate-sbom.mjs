import { constants } from 'node:fs';
import { lstat, open, writeFile, mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
async function readBounded(path, maximumBytes, label) {
  const before = await lstat(path);
  if (!before.isFile() || before.isSymbolicLink()) throw new Error(`${label} must be an explicitly selected regular file.`);
  if (typeof constants.O_NOFOLLOW !== 'number' || typeof constants.O_NONBLOCK !== 'number') throw new Error('Required no-follow file flags are unavailable.');
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maximumBytes) throw new Error(`${label} is nonregular or exceeds ${maximumBytes} bytes.`);
    const chunks = []; let total = 0; const buffer = Buffer.alloc(65_536);
    while (true) {
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maximumBytes) throw new Error(`${label} exceeds ${maximumBytes} bytes while being read.`);
      chunks.push(Buffer.from(buffer.subarray(0, bytesRead)));
    }
    return Buffer.concat(chunks, total);
  } finally { await handle.close(); }
}
const outputPath = process.argv[2];
if (typeof outputPath !== 'string' || outputPath.length === 0 || process.argv.length !== 3) {
  console.error('Usage: node scripts/generate-sbom.mjs <explicit-output-path>');
  process.exitCode = 2;
} else {
  const manifest = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await readBounded(resolve(root, 'package.json'), 1_048_576, 'Project package.json')));
  const lockText = new TextDecoder('utf-8', { fatal: true }).decode(await readBounded(resolve(root, 'pnpm-lock.yaml'), 16_777_216, 'Project pnpm lockfile'));
  if (!lockText.startsWith("lockfileVersion: '9.0'")) throw new Error('SBOM generator supports pnpm lockfile version 9.0 only.');
  const importer = new Map();
  let section = '';
  let dependencyGroup = '';
  for (const line of lockText.split('\n')) {
    if (/^packages:$/.test(line)) { section = 'packages'; dependencyGroup = ''; continue; }
    if (/^snapshots:$/.test(line)) { section = 'snapshots'; dependencyGroup = ''; continue; }
    if (/^importers:$/.test(line)) { section = 'importers'; dependencyGroup = ''; continue; }
    if (section !== 'importers') continue;
    const group = /^    (dependencies|devDependencies|optionalDependencies):$/.exec(line);
    if (group) { dependencyGroup = group[1]; continue; }
    const entry = /^      (?:'([^']+)'|"([^"]+)"|([^:]+)):$/.exec(line);
    if (dependencyGroup && entry) importer.set(entry[1] ?? entry[2] ?? entry[3], { scope: dependencyGroup === 'devDependencies' ? 'excluded' : dependencyGroup === 'optionalDependencies' ? 'optional' : 'required', version: undefined });
    const version = /^        version:\s*([^\s]+)$/.exec(line);
    if (dependencyGroup && version && importer.size > 0) {
      const lastName = [...importer.keys()].at(-1);
      if (lastName) importer.set(lastName, { ...importer.get(lastName), version: version[1] });
    }
  }
  const packageEntries = [];
  section = '';
  let current;
  for (const line of lockText.split('\n')) {
    if (/^packages:$/.test(line)) { section = 'packages'; current = undefined; continue; }
    if (/^snapshots:$/.test(line)) { section = 'snapshots'; current = undefined; continue; }
    if (/^importers:$/.test(line)) { section = 'importers'; current = undefined; continue; }
    if (section !== 'packages') continue;
    const entry = /^  (?! )(?:'([^']+)'|"([^"]+)"|([^:]+)):$/.exec(line);
    if (entry) {
      const key = entry[1] ?? entry[2] ?? entry[3];
      const at = key.lastIndexOf('@');
      if (at <= 0) { current = undefined; continue; }
      const name = key.slice(0, at);
      const version = key.slice(at + 1).split('(')[0];
      if (!name || !version) { current = undefined; continue; }
      const purlName = name.startsWith('@') ? `%40${name.slice(1)}` : name;
      current = { name, version, purl: `pkg:npm/${purlName}@${encodeURIComponent(version)}`, scope: importer.get(name)?.scope, hashes: [] };
      packageEntries.push(current);
      continue;
    }
    if (!current) continue;
    const integrity = /^    resolution:\s*\{\s*integrity:\s*([^, }]+)[, }]/.exec(line);
    if (integrity) {
      const sri = integrity[1].replace(/^['"]|['"]$/g, '');
      const dash = sri.indexOf('-');
      if (dash > 0 && ['sha256','sha384','sha512'].includes(sri.slice(0,dash))) current.hashes.push({ alg: sri.slice(0,dash).toUpperCase().replace('SHA','SHA-'), content: sri.slice(dash+1) });
    }
  }
  const unique = new Map(packageEntries.map((item) => [`${item.name}@${item.version}`, item]));
  const components = [...unique.values()].sort((a,b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version)).map((item) => ({ type: 'library', name: item.name, version: item.version, purl: item.purl, 'bom-ref': item.purl, ...(item.scope === undefined ? {} : { scope: item.scope }), ...(item.hashes.length ? { hashes: item.hashes } : {}) }));
  const rootRef = `pkg:npm/${manifest.name}@${manifest.version}`;
  const directRefs = [...importer.entries()].map(([name, declaration]) => {
    const selected = components.find((component) => component.name === name && declaration.version !== undefined && (component.version === declaration.version || declaration.version.startsWith(`${component.version}(`)));
    return selected?.purl;
  }).filter((purl) => purl !== undefined).sort();
  const bom = { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, metadata: { component: { type: 'application', name: manifest.name, version: manifest.version, 'bom-ref': rootRef } }, components, dependencies: [{ ref: rootRef, dependsOn: directRefs }], properties: [{ name: 'npm-sentinel:inventory-limitation', value: 'Direct root dependency relationships are included where the pnpm importer names a lockfile component. Transitive snapshot alias/peer/link relationships are not fully reconstructed. License data absent from the lockfile is omitted.' }] };
  const refs = new Set([rootRef, ...components.map((item) => item['bom-ref'])]);
  if (new Set(components.map((item) => item['bom-ref'])).size !== components.length || directRefs.some((ref) => !refs.has(ref)) ||
      components.some((item) => !item.name || !item.version || !item.purl.startsWith('pkg:npm/'))) {
    throw new Error('Generated CycloneDX inventory failed local structural checks.');
  }
  const json = `${JSON.stringify(bom, null, 2)}\n`;
  if (Buffer.byteLength(json, 'utf8') > 16_777_216) throw new Error('Generated SBOM exceeds the 16 MiB output limit.');
  const target = resolve(outputPath);
  await mkdir(dirname(target), { recursive: true });
  try {
    await writeFile(target, json, { flag: 'wx', mode: 0o600 });
    console.log(`Wrote offline CycloneDX 1.6 inventory: ${target}`);
  } catch (error) {
    if (error && typeof error === 'object' && 'code' in error && error.code === 'EEXIST') {
      const prior = new TextDecoder('utf-8', { fatal: true }).decode(await readBounded(target, 16_777_216, 'Existing SBOM output'));
      if (prior !== json) throw new Error('SBOM output exists and differs; inspect or remove it explicitly before regeneration.');
      console.log(`Offline CycloneDX inventory is already current: ${target}`);
    } else throw error;
  }
}
