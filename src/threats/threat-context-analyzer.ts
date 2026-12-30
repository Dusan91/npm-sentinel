import { lstat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { dirname, resolve, sep } from 'node:path';
import { readBoundedDependencyFile, MAX_DEPENDENCY_LOCKFILE_BYTES, MAX_DEPENDENCY_MANIFEST_BYTES } from '../dependencies/dependency-reader.js';
import { parseDependencyManifestText } from '../dependencies/dependency-normalizer.js';
import { parsePackageLockText } from '../dependencies/lockfile-parser.js';
import { analyzeDependencies } from '../dependencies/dependency-detection-engine.js';
import { scanLifecycleScripts } from '../scanners/lifecycle-scanner.js';
import { detectSuspiciousCommands } from '../detection/detection-engine.js';
import { detectJavaScriptIndicators } from '../detection/javascript-detection-engine.js';
import { detectObfuscationIndicators } from '../detection/obfuscation-detection-engine.js';
import { hashArtifact } from '../integrity/integrity-hasher.js';
import { verifyIntegrity } from '../integrity/integrity-verifier.js';
import { analyzeIntegrity } from '../integrity/integrity-detection-engine.js';
import { validateThreatContext, MAX_THREAT_CONTEXT_FILE_BYTES, MAX_THREAT_REFERENCED_FILES, MAX_THREAT_CUMULATIVE_INPUT_BYTES,
  MAX_THREAT_CUMULATIVE_ARTIFACT_BYTES } from './analysis-context.js';
import { analyzeThreats } from './threat-detection-engine.js';
import type { ThreatAnalysisContext, ThreatAnalysisResult } from './threat.types.js';
import type { DependencyAnalysisResult } from '../dependencies/dependency.types.js';
import type { LifecycleScript } from '../scanners/lifecycle-scanner.js';
import type { IntegrityAnalysisResult } from '../integrity/integrity.types.js';

export interface ThreatContextRun {
  readonly context: ThreatAnalysisContext;
  readonly contextPath: string;
  readonly analyzedInputs: readonly string[];
  readonly inputContentIdentities: readonly { readonly identity: string; readonly digest: string }[];
  readonly dependencyAnalysis: DependencyAnalysisResult;
  readonly result: ThreatAnalysisResult;
  readonly lifecycleScripts: readonly LifecycleScript[];
  readonly integrityAnalysis?: IntegrityAnalysisResult;
}

function decodeUtf8(bytes: Buffer, label: string): string {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); }
  catch (error) { throw new Error(`${label} is not valid UTF-8.`, { cause: error }); }
}

async function rejectSymlinkPath(path: string, baseDirectory?: string): Promise<void> {
  const absolute = resolve(path);
  const root = baseDirectory === undefined ? undefined : resolve(baseDirectory);
  const insideRoot = root === undefined || absolute === root || (root === sep ? absolute.startsWith(sep) : absolute.startsWith(`${root}${sep}`));
  if (!insideRoot) throw new Error('Threat context input path escapes the context directory.');
  const segments: string[] = [];
  let current = absolute;
  while (current !== dirname(current)) { segments.unshift(current); current = dirname(current); }
  segments.unshift(current);
  for (let index = 0; index < segments.length; index += 1) {
    const stat = await lstat(segments[index]!);
    if (stat.isSymbolicLink()) throw new Error(`Threat context input traverses a symbolic link: ${segments[index]}`);
    if (index < segments.length - 1 && !stat.isDirectory()) throw new Error('Threat context input parent is not a directory.');
  }
}

async function readContextInput(contextPath: string, relativePath: string, maximumBytes: number): Promise<{ path: string; bytes: Buffer }> {
  const root = dirname(resolve(contextPath));
  const path = resolve(root, relativePath);
  await rejectSymlinkPath(path, root);
  return { path, bytes: await readBoundedDependencyFile(path, maximumBytes, 'Threat context input') };
}

function emptyFindings() {
  return { lifecycleFindings: [] as unknown[], javascriptFindings: [] as unknown[], obfuscationFindings: [] as unknown[],
    dependencyFindings: [] as unknown[], integrityFindings: [] as unknown[], activeDependencyFindings: [] as unknown[], lifecycleScripts: [] as unknown[] };
}

/** Runs every explicitly named input before returning a reportable result. */
export async function analyzeThreatContextFile(contextFilePath: string): Promise<ThreatContextRun> {
  if (typeof contextFilePath !== 'string' || contextFilePath.length === 0 || contextFilePath.length > 4_096) {
    throw new Error('Threat context file path must be a nonempty path of at most 4,096 UTF-16 code units.');
  }
  const absoluteContext = resolve(contextFilePath);
  await rejectSymlinkPath(absoluteContext);
  const contextBytes = await readBoundedDependencyFile(absoluteContext, MAX_THREAT_CONTEXT_FILE_BYTES, 'Threat context file');
  const contextText = decodeUtf8(contextBytes, 'Threat context file');
  let rawContext: unknown;
  try { rawContext = JSON.parse(contextText); } catch (error) { throw new Error('Threat context file is malformed JSON.', { cause: error }); }
  const context = validateThreatContext(rawContext);
  const referencedCount = 1 + (context.packageLock === undefined ? 0 : 1) + context.javascriptFiles.length + (context.artifact === undefined ? 0 : 1);
  if (referencedCount > MAX_THREAT_REFERENCED_FILES) throw new Error(`Threat context references exceed ${MAX_THREAT_REFERENCED_FILES} files.`);
  let cumulativeBytes = contextBytes.length;
  const charge = (bytes: Buffer): void => {
    cumulativeBytes += bytes.length;
    if (cumulativeBytes > MAX_THREAT_CUMULATIVE_INPUT_BYTES) throw new Error(`Threat cumulative input exceeds ${MAX_THREAT_CUMULATIVE_INPUT_BYTES} bytes.`);
  };
  const analyzedInputs: string[] = [absoluteContext];
  const inputContentIdentities: Array<{ identity: string; digest: string }> = [
    { identity: 'context.json', digest: createHash('sha256').update(contextBytes).digest('hex') },
  ];
  const packageFile = await readContextInput(absoluteContext, context.packageJson, MAX_DEPENDENCY_MANIFEST_BYTES);
  charge(packageFile.bytes); analyzedInputs.push(packageFile.path);
  inputContentIdentities.push({ identity: context.packageJson, digest: createHash('sha256').update(packageFile.bytes).digest('hex') });
  const packageText = decodeUtf8(packageFile.bytes, 'Threat package.json');
  let packageValue: unknown;
  try { packageValue = JSON.parse(packageText); } catch (error) { throw new Error('Threat package.json is malformed JSON.', { cause: error }); }
  const manifest = parseDependencyManifestText(packageText, packageFile.path);
  const lifecycleScripts = scanLifecycleScripts(packageValue as { scripts?: Record<string, unknown> });
  const lifecycleFindings = detectSuspiciousCommands(lifecycleScripts);

  let parsedLockfile;
  if (context.packageLock !== undefined) {
    const lockFile = await readContextInput(absoluteContext, context.packageLock, MAX_DEPENDENCY_LOCKFILE_BYTES);
    charge(lockFile.bytes); analyzedInputs.push(lockFile.path);
    inputContentIdentities.push({ identity: context.packageLock!, digest: createHash('sha256').update(lockFile.bytes).digest('hex') });
    parsedLockfile = parsePackageLockText(decodeUtf8(lockFile.bytes, 'Threat package-lock.json'), lockFile.path);
  }
  const dependencyAnalysis = analyzeDependencies(manifest, parsedLockfile);
  if (parsedLockfile !== undefined) {
    for (const claim of context.packageInstances) {
      const selected = parsedLockfile.packages.find((item) => item.installedPath === claim.installedPath);
      if (selected !== undefined && ((selected.name !== undefined && selected.name !== claim.packageName) ||
          (claim.version !== undefined && selected.version !== undefined && selected.version !== claim.version))) {
        throw new Error(`Threat installed package claim contradicts lockfile record at ${claim.installedPath}.`);
      }
    }
  }
  const javascriptFindings: unknown[] = [];
  const obfuscationFindings: unknown[] = [];
  for (const input of context.javascriptFiles) {
    const sourceFile = await readContextInput(absoluteContext, input.path, 1_048_576);
    charge(sourceFile.bytes); analyzedInputs.push(sourceFile.path);
    inputContentIdentities.push({ identity: input.path, digest: createHash('sha256').update(sourceFile.bytes).digest('hex') });
    const source = decodeUtf8(sourceFile.bytes, `Threat JavaScript input ${input.path}`);
    const sourceType = input.sourceType ?? 'module';
    javascriptFindings.push(...detectJavaScriptIndicators(source, input.path, sourceType));
    obfuscationFindings.push(...detectObfuscationIndicators(source, input.path, sourceType));
  }
  const integrityFindings: unknown[] = [];
  let integrityAnalysis: IntegrityAnalysisResult | undefined;
  if (context.artifact !== undefined) {
    const artifactPath = resolve(dirname(absoluteContext), context.artifact.path);
    await rejectSymlinkPath(artifactPath, dirname(absoluteContext));
    analyzedInputs.push(artifactPath);
    const hashes = await hashArtifact(artifactPath);
    inputContentIdentities.push({ identity: context.artifact.path, digest: hashes.digests.find((item) => item.algorithm === 'sha256')!.hex });
    if (hashes.artifactSize > MAX_THREAT_CUMULATIVE_ARTIFACT_BYTES) throw new Error(`Threat cumulative artifact bytes exceed ${MAX_THREAT_CUMULATIVE_ARTIFACT_BYTES}.`);
    const expectedSources: Array<{ identity: string; metadata?: string }> = [];
    if (context.artifact.expectedIntegrity !== undefined) expectedSources.push({ identity: 'context:expectedIntegrity', metadata: context.artifact.expectedIntegrity });
    if (context.artifact.lockfilePackagePath !== undefined) {
      const record = parsedLockfile?.packages.filter((item) => item.installedPath === context.artifact!.lockfilePackagePath) ?? [];
      if (record.length !== 1) throw new Error('Threat artifact lockfile package selection is missing or ambiguous.');
      expectedSources.push({ identity: `lockfile:${context.artifact.lockfilePackagePath}`, ...(record[0]!.integrity === undefined ? {} : { metadata: record[0]!.integrity }) });
    }
    integrityAnalysis = analyzeIntegrity(verifyIntegrity(hashes, expectedSources));
    integrityFindings.push(...integrityAnalysis.findings);
  }
  const findings = { lifecycleFindings, javascriptFindings, obfuscationFindings, dependencyFindings: dependencyAnalysis.findings,
    integrityFindings, activeDependencyFindings: dependencyAnalysis.activeFindings, lifecycleScripts };
  const result = analyzeThreats(context, findings, dependencyAnalysis);
  return { context, contextPath: absoluteContext, analyzedInputs, inputContentIdentities, dependencyAnalysis, result, lifecycleScripts,
    ...(integrityAnalysis === undefined ? {} : { integrityAnalysis }) };
}
