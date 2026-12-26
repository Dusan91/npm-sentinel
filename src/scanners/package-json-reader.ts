import { readFile } from 'node:fs/promises';
import type { PackageJson } from './lifecycle-scanner.js';

export async function readPackageJson(filePath: string): Promise<PackageJson> {
  let contents: string;

  try {
    contents = await readFile(filePath, 'utf8');
  } catch (error) {
    if (isNodeError(error) && error.code === 'ENOENT') {
      throw new Error(`Package JSON file not found: ${filePath}`, { cause: error });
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
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return error instanceof Error && 'code' in error;
}
