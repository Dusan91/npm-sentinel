import { spawn } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import assert from 'node:assert/strict';
import { createSentinel } from '../dist/sdk/index.js';

const workspace = await mkdtemp(join(process.cwd(), '.api-check-'));
const token = randomBytes(32).toString('base64url');
const fixtureRoot = process.cwd();
const contextPath = join(workspace, 'threat.json');
const multipleFixture = await readFile(join(fixtureRoot, 'fixtures/security/multiple-indicators/package.json'), 'utf8');
await writeFile(join(workspace, 'package.json'), multipleFixture);
await writeFile(join(workspace, 'sample.js'), 'const value = "safe synthetic source";\n');
await writeFile(contextPath, JSON.stringify({ packageIdentity: { name: 'multiple-indicators', version: '1.0.0' }, packageJson: 'package.json', javascriptFiles: [{ path: 'sample.js' }] }));
const operations = 'scanPackage,scanJavaScript,scanDependencies,scanThreats,hashArtifact,verifyArtifact,generateReport,compareReports';
const server = spawn(process.execPath, [join(fixtureRoot, 'dist/api/cli.js'), '--workspace', workspace, '--allow-operations', operations], {
  cwd: fixtureRoot, env: { NPM_SENTINEL_API_TOKEN: token, PATH: process.env.PATH ?? '' }, stdio: ['ignore', 'ignore', 'pipe'],
});
let stderr = '';
server.stderr.setEncoding('utf8'); server.stderr.on('data', (chunk) => { stderr += chunk; });
const base = 'http://127.0.0.1:3201';
const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
async function request(path, body) {
  const response = await fetch(`${base}${path}`, { method: 'POST', headers, body: JSON.stringify(body), signal: AbortSignal.timeout(5_000) });
  const value = await response.json();
  if (!response.ok) throw new Error(`${path}: ${response.status} ${JSON.stringify(value)}`);
  return value;
}
function postRaw(path, body, pauseResponse = false) {
  const bytes = Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port: 3201, path, method: 'POST', headers: { ...headers, 'content-length': String(bytes.length) } }, (res) => {
      if (pauseResponse) { res.pause(); resolve({ req, res, statusCode: res.statusCode }); return; }
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve({ req, res, statusCode: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.once('error', reject); req.end(bytes);
  });
}
function childPids() {
  try { return execFileSync('pgrep', ['-P', String(server.pid)], { encoding: 'utf8' }).trim().split(/\s+/).filter(Boolean); }
  catch { return []; }
}
function rawHttp(requestText) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(3201, '127.0.0.1'); let response = '';
    socket.setTimeout(2_000, () => socket.destroy(new Error('raw HTTP test timed out')));
    socket.on('connect', () => socket.write(requestText));
    socket.on('data', (chunk) => { response += chunk.toString('latin1'); });
    socket.once('close', () => resolve(response));
    socket.once('error', reject);
  });
}
async function openPartialHttp(requestText) {
  const socket = net.connect(3201, '127.0.0.1');
  await new Promise((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject); });
  socket.write(requestText);
  await new Promise((resolve) => setTimeout(resolve, 30));
  return socket;
}
try {
  let listening = false;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    if (server.exitCode !== null) throw new Error(`API exited early (${server.exitCode}): ${stderr}`);
    try { const response = await fetch(`${base}/health`, { signal: AbortSignal.timeout(250) }); if (response.ok) { listening = true; break; } } catch { await new Promise((resolve) => setTimeout(resolve, 100)); }
  }
  if (!listening) throw new Error('API did not start');
  const version = await fetch(`${base}/api/v1/version`, { headers: { authorization: `Bearer ${token}` } });
  const versionInfo = await version.json();
  if (versionInfo.version !== '1.3.0' || versionInfo.sdkVersion !== '1.2.0' || versionInfo.reportSchemaVersion !== '1.2.0') throw new Error('API version metadata failed');
  const duplicateAuth = await rawHttp(`GET /api/v1/version HTTP/1.1\r\nHost: 127.0.0.1:3201\r\nAuthorization: Bearer ${token}\r\nAuthorization: Bearer ${token}\r\nConnection: close\r\n\r\n`);
  if (!duplicateAuth.startsWith('HTTP/1.1 401')) throw new Error('Duplicate Authorization headers were not rejected');
  const ambiguousFraming = await rawHttp('POST /api/v1/scan/package HTTP/1.1\r\nHost: 127.0.0.1:3201\r\nContent-Type: application/json\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n');
  if (!ambiguousFraming.startsWith('HTTP/1.1 400')) throw new Error('Ambiguous HTTP request framing was not rejected');
  const duplicateLength = await rawHttp('POST /api/v1/scan/package HTTP/1.1\r\nHost: 127.0.0.1:3201\r\nContent-Type: application/json\r\nContent-Length: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}');
  if (!duplicateLength.startsWith('HTTP/1.1 400')) throw new Error('Duplicate Content-Length was not rejected');
  const oversizedHeader = await rawHttp(`GET /health HTTP/1.1\r\nHost: 127.0.0.1:3201\r\nX-Oversized: ${'a'.repeat(17_000)}\r\nConnection: close\r\n\r\n`);
  if (!oversizedHeader.startsWith('HTTP/1.1 431')) throw new Error('Oversized HTTP headers were not rejected');
  const pkg = await request('/api/v1/scan/package', { path: 'package.json' });
  const sdk = createSentinel({ workspaceRoot: workspace });
  const sdkPackage = await sdk.scanPackage({ path: 'package.json' });
  assert.deepEqual(pkg, sdkPackage);
  if (pkg.malwareVerdict !== 'Unknown' || pkg.analysisMode !== 'package' || pkg.riskAssessment.finalScore !== 30 || pkg.riskAssessment.riskLevel !== 'MEDIUM' ||
      !pkg.baseFindings.some((item) => item.ruleId === 'NPM-001') || !pkg.baseFindings.some((item) => item.ruleId === 'NPM-002')) throw new Error('Package report semantics failed');
  const js = await request('/api/v1/scan/javascript', { path: 'sample.js', sourceType: 'script' });
  const deps = await request('/api/v1/scan/dependencies', { path: 'package.json' });
  const threat = await request('/api/v1/scan/threats', { path: 'threat.json' });
  const hash = await request('/api/v1/artifact/hash', { path: 'package.json' });
  const verified = await request('/api/v1/artifact/verify', { path: 'package.json', expected: [] });
  const critical = await request('/api/v1/artifact/verify', { path: 'package.json', expected: [{ identity: 'synthetic-api-fixture@1.0.0', metadata: `sha512-${Buffer.alloc(64).toString('base64')}` }] });
  const rendered = await request('/api/v1/reports/generate', { report: pkg, format: 'json' });
  if (typeof rendered !== 'string') throw new Error('Report generation did not return text');
  const comparison = await request('/api/v1/reports/compare', { baseline: pkg, current: pkg });
  for (const report of [pkg, js, deps, threat, hash, verified]) if (report.schemaVersion !== '1.2.0' || report.malwareVerdict !== 'Unknown') throw new Error('Canonical report semantics failed');
  if (critical.riskAssessment.finalScore !== 70 || critical.riskAssessment.riskLevel !== 'CRITICAL' || critical.malwareVerdict !== 'Unknown') throw new Error('Critical report semantics failed');
  if (comparison.schemaVersion !== '1.2.0' || comparison.compatibleScope !== true) throw new Error('Report comparison semantics failed');

  const denied = await fetch(`${base}/api/v1/scan/package`, { method: 'POST', headers, body: JSON.stringify({ path: join(fixtureRoot, 'fixtures/security/multiple-indicators/package.json') }) });
  if (denied.status !== 400) throw new Error('Absolute path was accepted');

  // Two slow consumers retain 12 MiB response reservations; the third cannot reserve another.
  const largeReport = structuredClone(pkg);
  largeReport.analysisLimitations = Array(2).fill('"'.repeat(1_000_000));
  const largeOutput = await sdk.generateReport({ report: largeReport, format: 'html' });
  if (Buffer.byteLength(largeOutput) > 16_777_216 || Buffer.byteLength(largeOutput) < 11_000_000) throw new Error('Slow-client fixture did not reach the intended response size');
  const largeBody = { report: largeReport, format: 'html' };
  const pausedA = await postRaw('/api/v1/reports/generate', largeBody, true);
  const pausedB = await postRaw('/api/v1/reports/generate', largeBody, true);
  const blocked = await postRaw('/api/v1/reports/generate', largeBody);
  if (pausedA.statusCode !== 200 || pausedB.statusCode !== 200 || blocked.statusCode !== 503 || JSON.parse(blocked.body).error.code !== 'RESOURCE_BUDGET_EXCEEDED') throw new Error('Slow-client response budget was not enforced');
  pausedA.req.destroy(); pausedA.res.destroy(); pausedB.req.destroy(); pausedB.res.destroy();
  const recoveredAfterSlowClients = await request('/api/v1/scan/package', { path: 'package.json' });
  if (recoveredAfterSlowClients.analysisMode !== 'package') throw new Error('Response budget was not released on client disconnect');

  // Incomplete uploads hold Content-Length reservations before parsing; the aggregate budget rejects a third.
  const reservedBytes = 20_971_520;
  const partialHead = `POST /api/v1/reports/compare HTTP/1.1\r\nHost: 127.0.0.1:3201\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: ${reservedBytes}\r\n\r\n`;
  const partialA = await openPartialHttp(partialHead);
  const partialB = await openPartialHttp(partialHead);
  const requestBudgetBlocked = await postRaw('/api/v1/scan/package', { path: 'package.json' });
  if (requestBudgetBlocked.statusCode !== 503 || JSON.parse(requestBudgetBlocked.body).error.code !== 'RESOURCE_BUDGET_EXCEEDED') throw new Error('Aggregate request budget was not enforced');
  partialA.destroy(); partialB.destroy();
  await new Promise((resolve) => setTimeout(resolve, 50));
  const recoveredAfterRequestClose = await request('/api/v1/scan/package', { path: 'package.json' });
  if (recoveredAfterRequestClose.analysisMode !== 'package') throw new Error('Request budget was not released on socket close');

  // Abort only after an actual analysis child appears, then require child cleanup and capacity recovery.
  const abortBytes = Buffer.from(JSON.stringify(largeBody));
  const aborted = http.request({ hostname: '127.0.0.1', port: 3201, path: '/api/v1/reports/generate', method: 'POST', headers: { ...headers, 'content-length': String(abortBytes.length) } }, (res) => { res.resume(); });
  aborted.on('error', () => {}); aborted.end(abortBytes);
  let childSeen = false;
  for (let attempt = 0; attempt < 100; attempt += 1) { if (childPids().length > 0) { childSeen = true; break; } await new Promise((resolve) => setTimeout(resolve, 10)); }
  if (!childSeen) throw new Error('Could not observe analysis worker for disconnect test');
  aborted.destroy();
  let childCleared = false;
  for (let attempt = 0; attempt < 100; attempt += 1) { if (childPids().length === 0) { childCleared = true; break; } await new Promise((resolve) => setTimeout(resolve, 20)); }
  if (!childCleared) throw new Error('Worker remained after HTTP client disconnect');
  const recoveredAfterAbort = await request('/api/v1/scan/package', { path: 'package.json' });
  if (recoveredAfterAbort.analysisMode !== 'package') throw new Error('Worker capacity was not recovered after client disconnect');
  process.stdout.write('Compiled REST HTTP checks passed (all eight operations, HTTP 200 CRITICAL and MEDIUM results, worker/backpressure controls, SDK parity and required fixture semantics).\n');
} finally {
  server.kill('SIGTERM');
  await Promise.race([once(server, 'exit'), new Promise((resolve) => setTimeout(resolve, 1_000))]);
  await rm(workspace, { recursive: true, force: true });
}
