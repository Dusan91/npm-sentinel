import { dirname, relative, resolve, sep } from 'node:path';
import { compareReports as compareCanonicalReports, renderHtmlReport, renderJsonReport, renderMarkdownReport, renderSarifReport } from '../reporting/index.js';
import { validateThreatContext } from '../threats/analysis-context.js';
import { readBoundedDependencyFile } from '../dependencies/dependency-reader.js';
import { analyzeThreatContextFile } from '../threats/threat-context-analyzer.js';
import { createCapabilities, SDK_VERSION } from './capabilities.js';
import { SentinelError, mapSdkError } from './sdk.errors.js';
import { OperationManager, DEFAULT_MAX_CONCURRENT_OPERATIONS } from './operation-manager.js';
import { adaptDependencies, adaptHash, adaptIntegrity, adaptJavaScript, adaptPackage, adaptThreats } from './scan-adapters.js';
import { assertWorkspaceRegularFile, resolveWorkspaceRequest, validateWorkspaceRoot, workspaceIdentity } from './workspace-policy.js';
import { cloneExpectedSources, readInputRecord, requireSignal, requireSourceType, requireWorkspacePath } from './sdk.validation.js';
import type { CanonicalReport, ReportFormat } from '../reporting/report.types.js';
import type { ReportComparison } from '../reporting/report.types.js';
import type { Sentinel, SentinelOptions, SentinelCapabilities } from './sdk.types.js';

function supportedFormat(value: unknown, operation: string): ReportFormat {
  if (value !== 'json' && value !== 'html' && value !== 'markdown' && value !== 'sarif') throw new SentinelError('UNSUPPORTED_FORMAT', operation);
  return value;
}

export class SentinelClient implements Sentinel {
  readonly #root: string;
  readonly #operations: OperationManager;
  readonly #capabilities: SentinelCapabilities;

  constructor(options: unknown) {
    const input = readInputRecord(options, 'Sentinel options', ['workspaceRoot','maxConcurrentOperations'], ['workspaceRoot'], 'createSentinel');
    this.#root = validateWorkspaceRoot(input.workspaceRoot);
    const maximum = input.maxConcurrentOperations ?? DEFAULT_MAX_CONCURRENT_OPERATIONS;
    if (!Number.isSafeInteger(maximum) || (maximum as number) < 1 || (maximum as number) > 16) throw new SentinelError('INVALID_INPUT', 'createSentinel');
    this.#operations = new OperationManager(maximum as number);
    this.#capabilities = createCapabilities(maximum as number);
    Object.freeze(this);
  }

  getCapabilities(): SentinelCapabilities { return this.#capabilities; }
  getVersion(): string { return SDK_VERSION; }

  async #path(request: unknown, operation: string): Promise<{ absolute: string; identity: string }> {
    const relativePath = requireWorkspacePath(request, operation);
    const absolute = resolveWorkspaceRequest(this.#root, relativePath, operation);
    assertWorkspaceRegularFile(this.#root, absolute, operation);
    return { absolute, identity: workspaceIdentity(this.#root, absolute) };
  }

  async #run<T>(operation: string, signal: AbortSignal | undefined, callback: () => Promise<T>): Promise<T> {
    try { return await this.#operations.run(operation, signal, callback); }
    catch (error) { throw mapSdkError(error, operation); }
  }

  async scanPackage(raw: unknown): Promise<CanonicalReport> {
    const op = 'scanPackage'; const input = readInputRecord(raw, op, ['path','signal'], ['path'], op);
    const request = requireWorkspacePath(input.path, op); const signal = requireSignal(input.signal, op);
    return this.#run(op, signal, async () => { const file = await this.#path(request, op); return adaptPackage(file.absolute, file.identity); });
  }

  async scanJavaScript(raw: unknown): Promise<CanonicalReport> {
    const op = 'scanJavaScript'; const input = readInputRecord(raw, op, ['path','sourceType','signal'], ['path'], op);
    const request = requireWorkspacePath(input.path, op); const sourceType = requireSourceType(input.sourceType, op); const signal = requireSignal(input.signal, op);
    return this.#run(op, signal, async () => { const file = await this.#path(request, op); return adaptJavaScript(file.absolute, file.identity, sourceType); });
  }

  async scanDependencies(raw: unknown): Promise<CanonicalReport> {
    const op = 'scanDependencies'; const input = readInputRecord(raw, op, ['path','lockfilePath','signal'], ['path'], op);
    const manifestRequest = requireWorkspacePath(input.path, op);
    const lockRequest = input.lockfilePath === undefined ? undefined : requireWorkspacePath(input.lockfilePath, op);
    const signal = requireSignal(input.signal, op);
    return this.#run(op, signal, async () => {
      const manifest = await this.#path(manifestRequest, op);
      const lock = lockRequest === undefined ? undefined : await this.#path(lockRequest, op);
      return adaptDependencies(manifest.absolute, manifest.identity, lock?.absolute, lock?.identity);
    });
  }

  async hashArtifact(raw: unknown): Promise<CanonicalReport> {
    const op = 'hashArtifact'; const input = readInputRecord(raw, op, ['path','signal'], ['path'], op);
    const request = requireWorkspacePath(input.path, op); const signal = requireSignal(input.signal, op);
    return this.#run(op, signal, async () => { const file = await this.#path(request, op); return adaptHash(file.absolute, file.identity); });
  }

  async verifyIntegrity(raw: unknown): Promise<CanonicalReport> {
    const op = 'verifyIntegrity'; const input = readInputRecord(raw, op, ['path','expected','signal'], ['path','expected'], op);
    const request = requireWorkspacePath(input.path, op); const expected = cloneExpectedSources(input.expected, op); const signal = requireSignal(input.signal, op);
    return this.#run(op, signal, async () => { const file = await this.#path(request, op); return adaptIntegrity(file.absolute, file.identity, expected); });
  }

  async scanThreats(raw: unknown): Promise<CanonicalReport> {
    const op = 'scanThreats'; const input = readInputRecord(raw, op, ['path','signal'], ['path'], op);
    const request = requireWorkspacePath(input.path, op); const signal = requireSignal(input.signal, op);
    return this.#run(op, signal, async () => {
      const contextFile = await this.#path(request, op);
      const bytes = await readBoundedDependencyFile(contextFile.absolute, 262_144, 'Threat context file');
      let contextValue: unknown;
      try { contextValue = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown; }
      catch { throw new SentinelError('PARSE_ERROR', op); }
      const context = validateThreatContext(contextValue);
      const nestedPaths = [context.packageJson, ...(context.packageLock === undefined ? [] : [context.packageLock]),
        ...context.javascriptFiles.map((item) => item.path), ...(context.artifact === undefined ? [] : [context.artifact.path])];
      const contextDirectory = dirname(contextFile.absolute);
      for (const nested of nestedPaths) {
        const target = resolve(contextDirectory, nested);
        const relativePath = relative(this.#root, target);
        if (relativePath === '' || relativePath === '..' || relativePath.startsWith(`..${sep}`)) throw new SentinelError('ACCESS_DENIED', op);
        const authorized = resolveWorkspaceRequest(this.#root, relativePath, op);
        assertWorkspaceRegularFile(this.#root, authorized, op);
      }
      const run = await analyzeThreatContextFile(contextFile.absolute);
      return adaptThreats(run);
    });
  }

  async generateReport(raw: unknown): Promise<string> {
    const op = 'generateReport'; const input = readInputRecord(raw, op, ['report','format','signal'], ['report','format'], op);
    const format = supportedFormat(input.format, op); const signal = requireSignal(input.signal, op);
    return this.#run(op, signal, async () => format === 'json' ? renderJsonReport(input.report) : format === 'html' ? renderHtmlReport(input.report) :
      format === 'markdown' ? renderMarkdownReport(input.report) : renderSarifReport(input.report));
  }

  async compareReports(raw: unknown): Promise<ReportComparison> {
    const op = 'compareReports'; const input = readInputRecord(raw, op, ['baseline','current','signal'], ['baseline','current'], op);
    const signal = requireSignal(input.signal, op);
    return this.#run(op, signal, async () => compareCanonicalReports(input.baseline, input.current));
  }
}

export function createSentinel(options: SentinelOptions): Sentinel {
  return new SentinelClient(options);
}
