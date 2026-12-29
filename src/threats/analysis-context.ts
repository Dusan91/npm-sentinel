import { isAbsolute, win32 } from 'node:path';
import type {
  ExpectedRegistryPolicy,
  ThreatAnalysisContext,
  ThreatArtifactContext,
  ThreatJavaScriptInput,
  ThreatLifecycleAssociation,
  ThreatPackageIdentity,
  ThreatPackageInstanceContext,
  TrustedPackageIdentityReference,
} from './threat.types.js';

export const MAX_THREAT_CONTEXT_FILE_BYTES = 262_144;
export const MAX_THREAT_REFERENCED_FILES = 35;
export const MAX_THREAT_CUMULATIVE_INPUT_BYTES = 20_971_520;
export const MAX_THREAT_CUMULATIVE_ARTIFACT_BYTES = 67_108_864;
export const MAX_THREAT_JAVASCRIPT_INPUTS = 32;
export const MAX_THREAT_PACKAGE_INSTANCES = 128;
export const MAX_THREAT_TRUSTED_IDENTITIES = 256;
export const MAX_THREAT_REGISTRY_POLICIES = 128;
export const MAX_THREAT_POLICY_HOSTS = 64;
export const MAX_THREAT_IDENTITY_LENGTH = 4_096;
export const MAX_THREAT_PACKAGE_NAME_LENGTH = 214;
export const MAX_THREAT_CONTEXT_ID_LENGTH = 128;
export const MAX_THREAT_PATH_SEGMENTS = 64;

function ordinaryRecord(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(`${label} must be an ordinary data object.`);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw new Error(`${label} must be an ordinary data object.`);
  return value as Record<string, unknown>;
}

function keysOnly(record: object, allowed: readonly string[], required: readonly string[], label: string): void {
  if (Object.getOwnPropertySymbols(record).length > 0) throw new Error(`${label} must not contain symbol properties.`);
  const keys = Object.getOwnPropertyNames(record);
  for (const key of keys) {
    if (!allowed.includes(key)) throw new Error(`${label} contains unsupported property ${key}.`);
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
      throw new Error(`${label} property ${key} must be an own data property.`);
    }
  }
  for (const key of required) {
    if (Object.getOwnPropertyDescriptor(record, key) === undefined) throw new Error(`${label} is missing required property ${key}.`);
  }
}

function text(record: object, key: string, label: string, maximum = MAX_THREAT_IDENTITY_LENGTH): string {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value') ||
    typeof descriptor.value !== 'string' || descriptor.value.length === 0 || descriptor.value.length > maximum) {
    throw new Error(`${label} ${key} must be a nonempty bounded string.`);
  }
  return descriptor.value;
}

function optionalText(record: object, key: string, label: string, maximum = MAX_THREAT_IDENTITY_LENGTH): string | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined) return undefined;
  if (!Object.prototype.hasOwnProperty.call(descriptor, 'value') || typeof descriptor.value !== 'string' ||
    descriptor.value.length === 0 || descriptor.value.length > maximum) {
    throw new Error(`${label} ${key} must be a nonempty bounded string.`);
  }
  return descriptor.value;
}

function denseArray(value: unknown, label: string, maximum: number): readonly unknown[] {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > maximum) {
    throw new Error(`${label} must be a standard array of at most ${maximum} entries.`);
  }
  if (Object.getOwnPropertySymbols(value).length > 0 || Object.getOwnPropertyNames(value).length !== value.length + 1) {
    throw new Error(`${label} must be dense and must not override iteration.`);
  }
  const result: unknown[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
      throw new Error(`${label} elements must be own data properties.`);
    }
    result.push(descriptor.value);
  }
  return result;
}

function packageName(value: string, label: string): string {
  if (value.length > MAX_THREAT_PACKAGE_NAME_LENGTH ||
    !/^(?:@[a-z0-9._~-]+\/[a-z0-9._~-]+|[a-z0-9._~-]+)$/i.test(value)) {
    throw new Error(`${label} must be a valid bounded package name.`);
  }
  return value;
}

function relativeInputPath(value: string, label: string): string {
  const segments = value.split('/');
  if (value.length > MAX_THREAT_IDENTITY_LENGTH || value.includes('\\') || isAbsolute(value) || win32.isAbsolute(value) ||
    segments.length > MAX_THREAT_PATH_SEGMENTS || segments.some((segment) => segment.length === 0 || segment === '.' || segment === '..')) {
    throw new Error(`${label} must be a relative path without empty, dot, or parent segments.`);
  }
  return value;
}

function registryHost(value: string): string {
  if (value.length > 253 || value.trim() !== value || /[\/:@?#]/.test(value)) throw new Error('Registry policy contains an invalid hostname.');
  let parsed: URL;
  try { parsed = new URL(`https://${value}`); } catch (error) { throw new Error('Registry policy contains an invalid hostname.', { cause: error }); }
  if (parsed.hostname.length === 0 || parsed.port.length > 0 || parsed.username.length > 0 || parsed.password.length > 0 || parsed.pathname !== '/') {
    throw new Error('Registry policies must contain hostnames without ports or URL components.');
  }
  return parsed.hostname.toLowerCase();
}

function packageIdentity(value: unknown): ThreatPackageIdentity {
  const record = ordinaryRecord(value, 'Threat package identity');
  keysOnly(record, ['name', 'version'], ['name'], 'Threat package identity');
  const name = packageName(text(record, 'name', 'Threat package identity', MAX_THREAT_PACKAGE_NAME_LENGTH), 'Threat package identity name');
  const version = optionalText(record, 'version', 'Threat package identity', 4_096);
  return { name, ...(version === undefined ? {} : { version }) };
}

function packageInstance(value: unknown): ThreatPackageInstanceContext {
  const record = ordinaryRecord(value, 'Threat package instance');
  keysOnly(record, ['id', 'packageName', 'version', 'installedPath'], ['id', 'packageName', 'installedPath'], 'Threat package instance');
  const id = text(record, 'id', 'Threat package instance', MAX_THREAT_CONTEXT_ID_LENGTH);
  if (id === 'root') throw new Error('Threat package instance id root is reserved.');
  const packageNameValue = packageName(text(record, 'packageName', 'Threat package instance', MAX_THREAT_PACKAGE_NAME_LENGTH), 'Threat package instance name');
  const installedPath = relativeInputPath(text(record, 'installedPath', 'Threat package instance'), 'Threat installed package path');
  const version = optionalText(record, 'version', 'Threat package instance', 4_096);
  return { id, packageName: packageNameValue, installedPath, ...(version === undefined ? {} : { version }) };
}

function javascriptInput(value: unknown): ThreatJavaScriptInput {
  const record = ordinaryRecord(value, 'Threat JavaScript input');
  keysOnly(record, ['path', 'sourceType', 'packageInstanceId'], ['path'], 'Threat JavaScript input');
  const path = relativeInputPath(text(record, 'path', 'Threat JavaScript input'), 'Threat JavaScript path');
  const sourceType = optionalText(record, 'sourceType', 'Threat JavaScript input', 16);
  if (sourceType !== undefined && sourceType !== 'module' && sourceType !== 'script') throw new Error('Threat JavaScript sourceType must be module or script.');
  const packageInstanceId = optionalText(record, 'packageInstanceId', 'Threat JavaScript input', MAX_THREAT_CONTEXT_ID_LENGTH);
  return { path, ...(sourceType === undefined ? {} : { sourceType }), ...(packageInstanceId === undefined ? {} : { packageInstanceId }) };
}

function lifecycleAssociation(value: unknown): ThreatLifecycleAssociation {
  const record = ordinaryRecord(value, 'Threat lifecycle association');
  keysOnly(record, ['scriptName', 'filePath', 'packageInstanceId'], ['scriptName', 'filePath'], 'Threat lifecycle association');
  const scriptName = text(record, 'scriptName', 'Threat lifecycle association', 16);
  if (scriptName !== 'preinstall' && scriptName !== 'install' && scriptName !== 'postinstall') {
    throw new Error('Threat lifecycle association has an unsupported lifecycle script name.');
  }
  const filePath = relativeInputPath(text(record, 'filePath', 'Threat lifecycle association'), 'Threat lifecycle file path');
  const packageInstanceId = optionalText(record, 'packageInstanceId', 'Threat lifecycle association', MAX_THREAT_CONTEXT_ID_LENGTH);
  return { scriptName, filePath, ...(packageInstanceId === undefined ? {} : { packageInstanceId }) };
}

function artifactContext(value: unknown): ThreatArtifactContext {
  const record = ordinaryRecord(value, 'Threat artifact context');
  keysOnly(record, ['path', 'expectedIntegrity', 'lockfilePackagePath', 'packageInstanceId'], ['path'], 'Threat artifact context');
  const path = relativeInputPath(text(record, 'path', 'Threat artifact context'), 'Threat artifact path');
  const expectedIntegrity = optionalText(record, 'expectedIntegrity', 'Threat artifact context', 16_384);
  const lockfilePackagePathRaw = optionalText(record, 'lockfilePackagePath', 'Threat artifact context', 2_048);
  const lockfilePackagePath = lockfilePackagePathRaw === undefined ? undefined : relativeInputPath(lockfilePackagePathRaw, 'Threat lockfile package path');
  const packageInstanceId = optionalText(record, 'packageInstanceId', 'Threat artifact context', MAX_THREAT_CONTEXT_ID_LENGTH);
  return { path, ...(expectedIntegrity === undefined ? {} : { expectedIntegrity }),
    ...(lockfilePackagePath === undefined ? {} : { lockfilePackagePath }),
    ...(packageInstanceId === undefined ? {} : { packageInstanceId }) };
}

function trustedIdentity(value: unknown): TrustedPackageIdentityReference {
  const record = ordinaryRecord(value, 'Trusted package identity');
  keysOnly(record, ['packageName', 'version'], ['packageName'], 'Trusted package identity');
  const name = packageName(text(record, 'packageName', 'Trusted package identity', MAX_THREAT_PACKAGE_NAME_LENGTH), 'Trusted package identity name');
  const version = optionalText(record, 'version', 'Trusted package identity', 4_096);
  return { packageName: name, ...(version === undefined ? {} : { version }) };
}

function registryPolicy(value: unknown): ExpectedRegistryPolicy {
  const record = ordinaryRecord(value, 'Expected registry policy');
  keysOnly(record, ['kind', 'selector', 'registryHosts'], ['kind', 'selector', 'registryHosts'], 'Expected registry policy');
  const kind = text(record, 'kind', 'Expected registry policy', 16);
  if (kind !== 'package' && kind !== 'scope') throw new Error('Expected registry policy kind must be package or scope.');
  const selectorRaw = text(record, 'selector', 'Expected registry policy', MAX_THREAT_PACKAGE_NAME_LENGTH);
  const selector = kind === 'package' ? packageName(selectorRaw, 'Expected registry policy selector') : selectorRaw;
  if (kind === 'scope' && !/^@[a-z0-9._~-]+$/i.test(selector)) throw new Error('Expected registry scope selector must be an @scope name.');
  const hosts = denseArray(recordValue(record, 'registryHosts', 'Expected registry policy'), 'Expected registry hosts', 64);
  if (hosts.length === 0) throw new Error('Expected registry policy must list at least one host.');
  const registryHosts = hosts.map((host) => {
    if (typeof host !== 'string') throw new Error('Expected registry host must be a string.');
    return registryHost(host);
  });
  if (new Set(registryHosts).size !== registryHosts.length) throw new Error('Expected registry policy contains duplicate hosts.');
  registryHosts.sort();
  return { kind, selector: kind === 'scope' ? selector.toLowerCase() : selector, registryHosts };
}

function recordValue(record: object, key: string, label: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) throw new Error(`${label} ${key} must be an own data property.`);
  return descriptor.value;
}

/** Validates the complete ordinary-data context before any referenced file is analyzed. */
export function validateThreatContext(value: unknown): ThreatAnalysisContext {
  const record = ordinaryRecord(value, 'Threat analysis context');
  keysOnly(record, ['packageIdentity', 'packageJson', 'packageLock', 'javascriptFiles', 'lifecycleAssociations',
    'artifact', 'packageInstances', 'trustedPackageIdentities', 'expectedRegistryPolicies'], ['packageIdentity', 'packageJson'], 'Threat analysis context');
  const identity = packageIdentity(recordValue(record, 'packageIdentity', 'Threat analysis context'));
  const packageJson = relativeInputPath(text(record, 'packageJson', 'Threat analysis context'), 'Threat package.json path');
  const packageLockRaw = optionalText(record, 'packageLock', 'Threat analysis context');
  const packageLock = packageLockRaw === undefined ? undefined : relativeInputPath(packageLockRaw, 'Threat package-lock.json path');
  const jsRaw = Object.getOwnPropertyDescriptor(record, 'javascriptFiles')?.value ?? [];
  const javascriptFiles = denseArray(jsRaw, 'Threat JavaScript inputs', MAX_THREAT_JAVASCRIPT_INPUTS).map(javascriptInput);
  const associationsRaw = Object.getOwnPropertyDescriptor(record, 'lifecycleAssociations')?.value ?? [];
  const lifecycleAssociations = denseArray(associationsRaw, 'Threat lifecycle associations', 64).map(lifecycleAssociation);
  const artifactDescriptor = Object.getOwnPropertyDescriptor(record, 'artifact');
  if (artifactDescriptor !== undefined && !Object.prototype.hasOwnProperty.call(artifactDescriptor, 'value')) throw new Error('Threat context artifact must be a data property.');
  const artifact = artifactDescriptor === undefined ? undefined : artifactContext(artifactDescriptor.value);
  const instancesRaw = Object.getOwnPropertyDescriptor(record, 'packageInstances')?.value ?? [];
  const packageInstances = denseArray(instancesRaw, 'Threat package instances', MAX_THREAT_PACKAGE_INSTANCES).map(packageInstance);
  const trustedRaw = Object.getOwnPropertyDescriptor(record, 'trustedPackageIdentities')?.value ?? [];
  const trustedPackageIdentities = denseArray(trustedRaw, 'Trusted package identities', MAX_THREAT_TRUSTED_IDENTITIES).map(trustedIdentity);
  const policiesRaw = Object.getOwnPropertyDescriptor(record, 'expectedRegistryPolicies')?.value ?? [];
  const expectedRegistryPolicies = denseArray(policiesRaw, 'Expected registry policies', MAX_THREAT_REGISTRY_POLICIES).map(registryPolicy);
  if (packageLock === undefined && artifact?.lockfilePackagePath !== undefined) throw new Error('Artifact lockfile selection requires an explicit package-lock.json input.');

  const ids = new Set<string>();
  const installedPaths = new Set<string>();
  for (const instance of packageInstances) {
    if (ids.has(instance.id) || installedPaths.has(instance.installedPath)) throw new Error('Threat package instance ids and installed paths must be unique.');
    ids.add(instance.id);
    installedPaths.add(instance.installedPath);
  }
  const validInstanceId = (id: string | undefined): void => {
    if (id !== undefined && id !== 'root' && !ids.has(id)) throw new Error(`Unknown threat package instance id: ${id}.`);
  };
  for (const input of javascriptFiles) validInstanceId(input.packageInstanceId);
  for (const association of lifecycleAssociations) {
    if (!javascriptFiles.some((input) => input.path === association.filePath)) throw new Error('Lifecycle association must reference an explicitly supplied JavaScript file.');
    validInstanceId(association.packageInstanceId);
  }
  if (artifact !== undefined) validInstanceId(artifact.packageInstanceId);
  if (artifact?.lockfilePackagePath !== undefined && artifact.packageInstanceId !== undefined && artifact.packageInstanceId !== 'root') {
    const selectedInstance = packageInstances.find((instance) => instance.id === artifact.packageInstanceId);
    if (selectedInstance?.installedPath !== artifact.lockfilePackagePath) {
      throw new Error('Artifact lockfile package path must match its explicitly declared package instance path.');
    }
  }
  const policyKeys = expectedRegistryPolicies.map((policy) => `${policy.kind}\0${policy.selector.toLowerCase()}`);
  if (new Set(policyKeys).size !== policyKeys.length) throw new Error('Expected registry policy selectors must be unique.');
  const trustedKeys = trustedPackageIdentities.map((item) => `${item.packageName.toLowerCase()}\0${item.version ?? ''}`);
  if (new Set(trustedKeys).size !== trustedKeys.length) throw new Error('Trusted package identity references must be unique.');
  const trustedNames = trustedPackageIdentities.map((item) => item.packageName.toLowerCase());
  if (new Set(trustedNames).size !== trustedNames.length) throw new Error('Trusted package references with the same name are ambiguous.');
  const jsPaths = javascriptFiles.map((input) => input.path);
  if (new Set(jsPaths).size !== jsPaths.length) throw new Error('Threat JavaScript input paths must be unique.');
  const associationKeys = lifecycleAssociations.map((item) => `${item.scriptName}\0${item.filePath}`);
  if (new Set(associationKeys).size !== associationKeys.length) throw new Error('Threat lifecycle associations must be unique.');
  for (const association of lifecycleAssociations) {
    const input = javascriptFiles.find((item) => item.path === association.filePath);
    if (association.packageInstanceId !== undefined && association.packageInstanceId !== 'root') {
      throw new Error('Lifecycle associations can only reference the explicitly analyzed root package scripts.');
    }
    if (input?.packageInstanceId !== undefined && association.packageInstanceId !== undefined &&
        input.packageInstanceId !== association.packageInstanceId) {
      throw new Error('Threat lifecycle association contradicts its JavaScript package-instance claim.');
    }
  }

  return { packageIdentity: identity, packageJson, ...(packageLock === undefined ? {} : { packageLock }),
    javascriptFiles, lifecycleAssociations, ...(artifact === undefined ? {} : { artifact }), packageInstances,
    trustedPackageIdentities, expectedRegistryPolicies };
}
