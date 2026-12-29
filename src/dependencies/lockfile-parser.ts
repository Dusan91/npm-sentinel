import { MAX_DEPENDENCY_NAME_LENGTH, MAX_DEPENDENCY_SPECIFIER_LENGTH } from './dependency-normalizer.js';
import { MAX_DEPENDENCY_LOCKFILE_BYTES } from './dependency-reader.js';
import type { LockPackageRecord, ParsedLockfile } from './dependency.types.js';

// Leaves one graph slot for the separately represented root package.
export const MAX_LOCKFILE_PACKAGES = 99_999;
export const MAX_LOCKFILE_DEPENDENCY_DECLARATIONS = 200_000;
const MAX_LOCKFILE_INTEGRITY_LENGTH = 16_384;
const MAX_DEPENDENCY_DECLARATIONS_PER_PACKAGE = 20_000;

interface LockParseBudget {
  dependencyDeclarations: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function optionalString(
  record: Record<string, unknown>,
  key: string,
  location: string,
  maximumLength = MAX_DEPENDENCY_SPECIFIER_LENGTH,
): string | undefined {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined) return undefined;
  if (!Object.prototype.hasOwnProperty.call(descriptor, 'value') || typeof descriptor.value !== 'string') {
    throw new Error(`Lockfile ${location} field ${key} must be a string data property.`);
  }
  if (descriptor.value.length === 0) {
    throw new Error(`Lockfile ${location} field ${key} must not be empty.`);
  }
  if (descriptor.value.length > maximumLength) {
    throw new Error(`Lockfile ${location} field ${key} exceeds its text length limit.`);
  }
  return descriptor.value;
}

function optionalBoolean(record: Record<string, unknown>, key: string, location: string): boolean {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined) return false;
  if (!Object.prototype.hasOwnProperty.call(descriptor, 'value') || typeof descriptor.value !== 'boolean') {
    throw new Error(`Lockfile ${location} field ${key} must be a boolean data property.`);
  }
  return descriptor.value;
}

function parseDeclarationMap(
  value: unknown,
  key: string,
  location: string,
  budget: LockParseBudget,
): ReadonlyMap<string, string> {
  if (value === undefined) return new Map<string, string>();
  if (!isRecord(value)) throw new Error(`Lockfile ${location} ${key} must be an object.`);
  const result = new Map<string, string>();
  const names = Object.keys(value);
  if (names.length > MAX_DEPENDENCY_DECLARATIONS_PER_PACKAGE) {
    throw new Error(`Lockfile ${location} ${key} has too many declarations.`);
  }
  if (budget.dependencyDeclarations + names.length > MAX_LOCKFILE_DEPENDENCY_DECLARATIONS) {
    throw new Error(`Lockfile dependency declarations exceed the maximum of ${MAX_LOCKFILE_DEPENDENCY_DECLARATIONS}.`);
  }
  budget.dependencyDeclarations += names.length;
  for (const name of names) {
    if (name.length === 0 || name.length > MAX_DEPENDENCY_NAME_LENGTH) {
      throw new Error(`Lockfile ${location} has an invalid dependency name.`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, name);
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value') ||
      typeof descriptor.value !== 'string' || descriptor.value.length === 0 ||
      descriptor.value.length > MAX_DEPENDENCY_SPECIFIER_LENGTH) {
      throw new Error(`Lockfile ${location} dependency ${name} must have a bounded string specifier.`);
    }
    result.set(name, descriptor.value);
  }
  return result;
}

function inferPackageName(installedPath: string): string | undefined {
  const segments = installedPath.split('/');
  let nodeModulesIndex = -1;
  for (let index = 0; index < segments.length; index += 1) {
    if (segments[index] === 'node_modules') nodeModulesIndex = index;
  }
  if (nodeModulesIndex < 0) return undefined;
  const first = segments[nodeModulesIndex + 1];
  if (first === undefined) return undefined;
  if (first.startsWith('@')) {
    const second = segments[nodeModulesIndex + 2];
    return second === undefined ? undefined : `${first}/${second}`;
  }
  return first;
}

function validateInstalledPath(installedPath: string): void {
  if (installedPath.length === 0) return;
  if (installedPath.length > 4_096 || installedPath.startsWith('/') || installedPath.includes('\\')) {
    throw new Error(`Invalid lockfile package location: ${installedPath}.`);
  }
  const segments = installedPath.split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    throw new Error(`Invalid lockfile package location: ${installedPath}.`);
  }
}

function parsePackageRecord(installedPath: string, value: unknown, budget: LockParseBudget): LockPackageRecord {
  validateInstalledPath(installedPath);
  if (!isRecord(value)) throw new Error(`Lockfile package ${installedPath || '<root>'} must be an object.`);
  const location = installedPath || '<root>';
  const name = optionalString(value, 'name', location);
  const inferredName = installedPath.length === 0 ? undefined : inferPackageName(installedPath);
  const packageName = name ?? inferredName;
  if (installedPath.length > 0 && packageName === undefined) {
    throw new Error(`Lockfile package ${installedPath} does not have a resolvable package identity.`);
  }
  if (packageName !== undefined && (packageName.length === 0 || packageName.length > MAX_DEPENDENCY_NAME_LENGTH)) {
    throw new Error(`Lockfile package ${location} has an invalid name.`);
  }
  const version = optionalString(value, 'version', location);
  const resolved = optionalString(value, 'resolved', location);
  const integrity = optionalString(value, 'integrity', location, MAX_LOCKFILE_INTEGRITY_LENGTH);
  const dependencies = parseDeclarationMap(value.dependencies, 'dependencies', location, budget);
  const devDependencies = parseDeclarationMap(value.devDependencies, 'devDependencies', location, budget);
  const peerDependencies = parseDeclarationMap(value.peerDependencies, 'peerDependencies', location, budget);
  const optionalDependencies = parseDeclarationMap(value.optionalDependencies, 'optionalDependencies', location, budget);
  const declarationSections = (['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'] as const)
    .filter((section) => Object.getOwnPropertyDescriptor(value, section) !== undefined);
  return {
    installedPath,
    ...(packageName === undefined ? {} : { name: packageName }),
    ...(version === undefined ? {} : { version }),
    ...(resolved === undefined ? {} : { resolved }),
    ...(integrity === undefined ? {} : { integrity }),
    dependencies,
    devDependencies,
    peerDependencies,
    optionalDependencies,
    declarationSections,
    dev: optionalBoolean(value, 'dev', location),
    optional: optionalBoolean(value, 'optional', location),
    devOptional: optionalBoolean(value, 'devOptional', location),
    link: optionalBoolean(value, 'link', location),
    inBundle: optionalBoolean(value, 'inBundle', location),
    hasInstallScript: optionalBoolean(value, 'hasInstallScript', location),
  };
}

export function parsePackageLockText(text: string, sourceIdentity: string): ParsedLockfile {
  // Lock text has a UTF-8 byte ceiling; package field limits are UTF-16 units.
  if (Buffer.byteLength(text, 'utf8') > MAX_DEPENDENCY_LOCKFILE_BYTES) {
    throw new Error(`Dependency lockfile exceeds the ${MAX_DEPENDENCY_LOCKFILE_BYTES}-byte size limit.`);
  }
  let value: unknown;
  try {
    value = JSON.parse(text) as unknown;
  } catch (error) {
    throw new Error(`Invalid dependency lockfile JSON: ${sourceIdentity}`, { cause: error });
  }
  if (!isRecord(value)) throw new Error('Dependency lockfile must be a JSON object.');
  const versionDescriptor = Object.getOwnPropertyDescriptor(value, 'lockfileVersion');
  if (versionDescriptor === undefined || !Object.prototype.hasOwnProperty.call(versionDescriptor, 'value')) {
    throw new Error('Dependency lockfile requires a numeric lockfileVersion.');
  }
  if (versionDescriptor.value !== 2 && versionDescriptor.value !== 3) {
    throw new Error('Unsupported package-lock lockfileVersion; only versions 2 and 3 are supported.');
  }
  const packagesDescriptor = Object.getOwnPropertyDescriptor(value, 'packages');
  if (packagesDescriptor === undefined || !Object.prototype.hasOwnProperty.call(packagesDescriptor, 'value') ||
    !isRecord(packagesDescriptor.value)) {
    throw new Error('Package-lock v2/v3 requires a packages object.');
  }
  const rawPackages = packagesDescriptor.value;
  const locations = Object.keys(rawPackages);
  if (locations.length === 0 || locations.length > MAX_LOCKFILE_PACKAGES + 1) {
    throw new Error(`Lockfile packages count must be between 1 and ${MAX_LOCKFILE_PACKAGES + 1}.`);
  }
  if (!locations.includes('')) throw new Error('Package-lock packages representation must contain the root entry.');

  let root: LockPackageRecord | undefined;
  const packages: LockPackageRecord[] = [];
  const budget: LockParseBudget = { dependencyDeclarations: 0 };
  for (const installedPath of locations) {
    const descriptor = Object.getOwnPropertyDescriptor(rawPackages, installedPath);
    if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
      throw new Error(`Lockfile package ${installedPath || '<root>'} must be a data property.`);
    }
    const parsed = parsePackageRecord(installedPath, descriptor.value, budget);
    if (installedPath === '') root = parsed;
    else packages.push(parsed);
  }
  if (root === undefined) throw new Error('Package-lock root entry is missing.');
  return { sourceIdentity, lockfileVersion: versionDescriptor.value, root, packages };
}
