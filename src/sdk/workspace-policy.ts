import { lstatSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve, sep, win32 } from 'node:path';
import { SentinelError } from './sdk.errors.js';

function inside(root: string, target: string): boolean {
  const rel = relative(root, target);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function assertNoSymlinkAncestors(path: string, operation: string): void {
  const absolute = resolve(path);
  const components: string[] = [];
  let current = absolute;
  while (current !== dirname(current)) { components.unshift(current); current = dirname(current); }
  components.unshift(current);
  for (let index = 0; index < components.length; index += 1) {
    let stat;
    try { stat = lstatSync(components[index]!); }
    catch { throw new SentinelError('ACCESS_DENIED', operation); }
    if (stat.isSymbolicLink() || (index < components.length - 1 && !stat.isDirectory())) throw new SentinelError('ACCESS_DENIED', operation);
  }
}

export function validateWorkspaceRoot(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4_096 || value.includes('\0') || !isAbsolute(value)) {
    throw new SentinelError('INVALID_INPUT', 'createSentinel');
  }
  const root = resolve(value);
  assertNoSymlinkAncestors(root, 'createSentinel');
  try { if (!lstatSync(root).isDirectory()) throw new Error(); }
  catch { throw new SentinelError('INVALID_INPUT', 'createSentinel'); }
  return root;
}

export function resolveWorkspaceRequest(root: string, request: unknown, operation: string): string {
  if (typeof request !== 'string' || request.length === 0 || request.length > 4_096 || request.includes('\0') ||
      isAbsolute(request) || win32.isAbsolute(request) || request.includes(':')) throw new SentinelError('INVALID_INPUT', operation);
  const components = request.split(/[\\/]+/);
  if (components.some((part) => part.length === 0 || part === '.' || part === '..')) throw new SentinelError('ACCESS_DENIED', operation);
  const target = resolve(root, request);
  if (!inside(root, target)) throw new SentinelError('ACCESS_DENIED', operation);
  return target;
}

export function assertWorkspaceRegularFile(root: string, target: string, operation: string): void {
  if (!inside(root, target)) throw new SentinelError('ACCESS_DENIED', operation);
  const rel = relative(root, target);
  const parts = rel === '' ? [] : rel.split(sep);
  let current = root;
  try {
    for (let index = 0; index < parts.length; index += 1) {
      current = resolve(current, parts[index]!);
      const stat = lstatSync(current);
      if (stat.isSymbolicLink()) throw new Error();
      if (index < parts.length - 1 && !stat.isDirectory()) throw new Error();
      if (index === parts.length - 1 && !stat.isFile()) throw new Error();
    }
  } catch (error) {
    if (error !== null && typeof error === 'object' && 'code' in error && (error as { code?: unknown }).code === 'ENOENT') {
      throw new SentinelError('IO_ERROR', operation);
    }
    throw new SentinelError('ACCESS_DENIED', operation);
  }
}

export function workspaceIdentity(root: string, absolutePath: string): string {
  const rel = relative(root, absolutePath);
  return rel.split(sep).join('/');
}
