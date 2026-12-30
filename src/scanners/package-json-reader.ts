import { readBoundedDependencyFile } from '../dependencies/dependency-reader.js';
import type { PackageJson } from './lifecycle-scanner.js';

/** Lifecycle mode has a separate 16 MiB ceiling; dependency mode remains at 1 MiB. */
export const MAX_PACKAGE_JSON_BYTES = 16_777_216;

export async function readPackageJson(filePath: string): Promise<PackageJson> {
  let contents: string;

  try {
    const bytes = await readBoundedDependencyFile(filePath, MAX_PACKAGE_JSON_BYTES, 'Package JSON');
    contents = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch (error) {
    const missingCause = findCauseCode(error, 'ENOENT');
    if (missingCause !== undefined) {
      throw new Error(`Package JSON file not found: ${filePath}`, { cause: missingCause });
    }
    throw new Error(`Unable to read Package JSON file: ${filePath}`, { cause: error });
  }

  let parsed: unknown;

  try {
    parsed = JSON.parse(contents) as unknown;
  } catch (error) {
    throw new Error(`Invalid JSON in Package JSON file: ${filePath}`, {
      cause: error,
    });
  }

  if (!isRecord(parsed)) {
    throw new Error('Package JSON must contain a JSON object');
  }

  if ('scripts' in parsed && !isRecord(parsed.scripts)) {
    throw new Error('Package JSON "scripts" field must be an object');
  }

  return parsed as PackageJson;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
}

function findCauseCode(error: unknown, code: string): Error | undefined {
  let current: unknown = error;
  for (let depth = 0; depth < 8 && current instanceof Error; depth += 1) {
    if ('code' in current && current.code === code) return current;
    current = current.cause;
  }
  return undefined;
}
