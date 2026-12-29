import { classifyDependencySpecifier } from './dependency-specifier.js';
import { MAX_DEPENDENCY_MANIFEST_BYTES } from './dependency-reader.js';
import type { DependencyDeclaration, DependencyManifest, DependencyType } from './dependency.types.js';

// High enough for ordinary manifests while bounding per-declaration rule work.
export const MAX_DEPENDENCY_DECLARATIONS = 20_000;
export const MAX_DEPENDENCY_NAME_LENGTH = 214;
export const MAX_DEPENDENCY_SPECIFIER_LENGTH = 4_096;
export const MAX_DEPENDENCY_SOURCE_IDENTITY_LENGTH = 4_096;

const SECTIONS: readonly DependencyType[] = [
  'dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies',
];

function isRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function readOwnData(record: object, key: string, context: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (descriptor === undefined || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) {
    throw new Error(`${context} must contain own data property ${key}.`);
  }
  return descriptor.value;
}

/**
 * Normalize an ordinary JSON-like data object without invoking property
 * accessors. Arbitrary Proxy traps cannot be neutralized by descriptor checks
 * and are outside this API's supported trust boundary; CLI input is parsed
 * from bounded JSON text before it reaches this function.
 */
export function normalizeDependencyManifest(
  value: unknown,
  sourceIdentity: string,
): DependencyManifest {
  if (sourceIdentity.trim().length === 0 || sourceIdentity.length > MAX_DEPENDENCY_SOURCE_IDENTITY_LENGTH) {
    throw new Error(`Dependency manifest source identity must be nonblank and at most ${MAX_DEPENDENCY_SOURCE_IDENTITY_LENGTH} UTF-16 code units.`);
  }
  if (!isRecord(value)) throw new Error('Dependency manifest must be an ordinary object.');

  const declarations: DependencyDeclaration[] = [];
  const nameDescriptor = Object.getOwnPropertyDescriptor(value, 'name');
  const versionDescriptor = Object.getOwnPropertyDescriptor(value, 'version');
  for (const [key, descriptor] of [['name', nameDescriptor], ['version', versionDescriptor]] as const) {
    if (descriptor !== undefined && (!Object.prototype.hasOwnProperty.call(descriptor, 'value') ||
      typeof descriptor.value !== 'string' || descriptor.value.length === 0 ||
      descriptor.value.length > MAX_DEPENDENCY_SPECIFIER_LENGTH)) {
      throw new Error(`Dependency manifest ${key} must be a bounded string data property.`);
    }
  }
  const counts: Record<DependencyType, number> = {
    dependencies: 0,
    devDependencies: 0,
    peerDependencies: 0,
    optionalDependencies: 0,
  };

  for (const type of SECTIONS) {
    const sectionDescriptor = Object.getOwnPropertyDescriptor(value, type);
    if (sectionDescriptor === undefined) continue;
    if (!Object.prototype.hasOwnProperty.call(sectionDescriptor, 'value')) {
      throw new Error(`Dependency manifest ${type} must be a data property.`);
    }
    const section = sectionDescriptor.value;
    if (!isRecord(section)) throw new Error(`Dependency manifest ${type} must be an object.`);

    if (Object.getOwnPropertySymbols(section).length > 0) {
      throw new Error(`Dependency manifest ${type} must not contain symbol properties.`);
    }
    const names = Object.getOwnPropertyNames(section);
    if (declarations.length + names.length > MAX_DEPENDENCY_DECLARATIONS) {
      throw new Error(`Dependency declarations exceed the maximum of ${MAX_DEPENDENCY_DECLARATIONS}.`);
    }
    for (const name of names) {
      if (name.length === 0 || name.length > MAX_DEPENDENCY_NAME_LENGTH ||
        !/^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i.test(name) || name === '.' || name === '..') {
        throw new Error(`Invalid dependency package name: ${name}.`);
      }
      const specifier = readOwnData(section, name, `Dependency section ${type}`);
      if (typeof specifier !== 'string') {
        throw new Error(`Dependency specifier for ${name} in ${type} must be a string.`);
      }
      if (specifier.length === 0 || specifier.length > MAX_DEPENDENCY_SPECIFIER_LENGTH) {
        throw new Error(`Dependency specifier for ${name} has an invalid length.`);
      }
      declarations.push({
        name,
        specifier,
        type,
        sourceIdentity,
        classification: classifyDependencySpecifier(specifier),
      });
      counts[type] += 1;
    }
  }

  return {
    sourceIdentity,
    ...(nameDescriptor === undefined ? {} : { name: nameDescriptor.value as string }),
    ...(versionDescriptor === undefined ? {} : { version: versionDescriptor.value as string }),
    declarations,
    counts: Object.freeze({ ...counts }),
  };
}

export function parseDependencyManifestText(
  text: string,
  sourceIdentity: string,
): DependencyManifest {
  // This exported text boundary uses UTF-8 bytes; declaration/name/specifier
  // limits below remain UTF-16 code-unit limits after JSON decoding.
  if (typeof text !== 'string') throw new Error('Dependency manifest input must be text.');
  if (Buffer.byteLength(text, 'utf8') > MAX_DEPENDENCY_MANIFEST_BYTES) {
    throw new Error(`Dependency manifest exceeds the ${MAX_DEPENDENCY_MANIFEST_BYTES}-byte size limit.`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch (error) {
    throw new Error(`Invalid dependency manifest JSON: ${sourceIdentity}`, { cause: error });
  }
  return normalizeDependencyManifest(parsed, sourceIdentity);
}
