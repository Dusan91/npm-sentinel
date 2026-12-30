import { SentinelError } from './sdk.errors.js';

export type SafeRecord = Readonly<Record<string, unknown>>;

const NATIVE_ABORT_SIGNAL_PROTOTYPE = AbortSignal.prototype;
const NATIVE_ABORTED_GETTER = Object.getOwnPropertyDescriptor(NATIVE_ABORT_SIGNAL_PROTOTYPE, 'aborted')?.get;
const NATIVE_REFLECT_APPLY = Reflect.apply;

/**
 * Reads only the captured native state getter. Node's AbortSignal instances have
 * runtime-owned symbol properties, so those data properties are retained; own
 * string properties and symbol accessors are rejected without reading them.
 */
export function readAbortSignalState(value: unknown, operation: string): boolean {
  if (typeof AbortSignal === 'undefined' || value === null || typeof value !== 'object' ||
      !(value instanceof AbortSignal) || Object.getPrototypeOf(value) !== NATIVE_ABORT_SIGNAL_PROTOTYPE ||
      NATIVE_ABORTED_GETTER === undefined) {
    throw new SentinelError('INVALID_INPUT', operation);
  }

  for (const key of Reflect.ownKeys(value)) {
    if (typeof key === 'string') throw new SentinelError('INVALID_INPUT', operation);
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined || !('value' in descriptor)) throw new SentinelError('INVALID_INPUT', operation);
  }

  try {
    const state: unknown = NATIVE_REFLECT_APPLY(NATIVE_ABORTED_GETTER, value, []);
    if (typeof state !== 'boolean') throw new SentinelError('INVALID_INPUT', operation);
    return state;
  } catch (error) {
    if (error instanceof SentinelError) throw error;
    throw new SentinelError('INVALID_INPUT', operation);
  }
}

export function readInputRecord(value: unknown, label: string, allowed: readonly string[], required: readonly string[], operation: string): SafeRecord {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new SentinelError('INVALID_INPUT', operation);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) throw new SentinelError('INVALID_INPUT', operation);
  const keys = Reflect.ownKeys(value);
  if (keys.some((key) => typeof key !== 'string' || !allowed.includes(key))) throw new SentinelError('INVALID_INPUT', operation);
  const copy: Record<string, unknown> = {};
  for (const key of keys as string[]) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') throw new SentinelError('INVALID_INPUT', operation);
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (descriptor === undefined || !('value' in descriptor)) throw new SentinelError('INVALID_INPUT', operation);
    copy[key] = descriptor.value;
  }
  if (required.some((key) => !Object.prototype.hasOwnProperty.call(copy, key))) throw new SentinelError('INVALID_INPUT', operation);
  void label;
  return copy;
}

export function requireWorkspacePath(value: unknown, operation: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4_096 || value.includes('\0')) {
    throw new SentinelError('INVALID_INPUT', operation);
  }
  return value;
}

export function requireSignal(value: unknown, operation: string): AbortSignal | undefined {
  if (value === undefined) return undefined;
  // This native getter call validates the internal brand without consulting an
  // own `aborted`/`reason` accessor supplied by the caller.
  readAbortSignalState(value, operation);
  return value as AbortSignal;
}

export function requireSourceType(value: unknown, operation: string): 'script' | 'module' {
  if (value === undefined) return 'module';
  if (value !== 'script' && value !== 'module') throw new SentinelError('INVALID_INPUT', operation);
  return value;
}

export function cloneExpectedSources(value: unknown, operation: string): Array<{ identity: string; metadata?: string }> {
  if (!Array.isArray(value) || Object.getPrototypeOf(value) !== Array.prototype || value.length > 64 ||
      Reflect.ownKeys(value).length !== value.length + 1 || Object.getOwnPropertySymbols(value).length !== 0) {
    throw new SentinelError('INVALID_INPUT', operation);
  }
  const result: Array<{ identity: string; metadata?: string }> = [];
  for (let index = 0; index < value.length; index += 1) {
    const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
    if (descriptor === undefined || !('value' in descriptor)) throw new SentinelError('INVALID_INPUT', operation);
    const item = readInputRecord(descriptor.value, 'Expected metadata', ['identity','metadata'], ['identity'], operation);
    if (typeof item.identity !== 'string' || item.identity.length === 0 || item.identity.length > 4_096 ||
        (item.metadata !== undefined && (typeof item.metadata !== 'string' || item.metadata.length > 16_384))) {
      throw new SentinelError('INVALID_INPUT', operation);
    }
    result.push({ identity: item.identity, ...(item.metadata === undefined ? {} : { metadata: item.metadata as string }) });
  }
  return result;
}
