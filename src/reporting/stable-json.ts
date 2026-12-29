import { MAX_SERIALIZED_REPORT_BYTES } from './report-limits.js';

/** Serializes already validated ordinary JSON values with sorted record keys and an incremental byte ceiling. */
export function stableJson(value: unknown, pretty = true): string {
  if (typeof pretty !== 'boolean') throw new Error('JSON formatting option must be boolean.');
  const normalized = cloneJsonInput(value);
  const chunks: string[] = [];
  let bytes = 0;
  const append = (text: string): void => {
    bytes += Buffer.byteLength(text, 'utf8');
    if (bytes > MAX_SERIALIZED_REPORT_BYTES) throw new Error('Serialized report exceeds its configured limit.');
    chunks.push(text);
  };
  const visit = (item: unknown, depth: number): void => {
    if (depth > 32) throw new Error('Serialized report nesting exceeds its limit.');
    if (item === null || typeof item !== 'object') { append(JSON.stringify(item)); return; }
    const indent = pretty ? '  '.repeat(depth + 1) : '';
    const closeIndent = pretty ? '  '.repeat(depth) : '';
    if (Array.isArray(item)) {
      append('[');
      if (item.length > 0) {
        if (pretty) append('\n');
        for (let index = 0; index < item.length; index += 1) { if (index > 0) append(pretty ? ',\n' : ','); if (pretty) append(indent); visit(item[index], depth + 1); }
        if (pretty) { append('\n'); append(closeIndent); }
      }
      append(']'); return;
    }
    const keys = Object.keys(item as Record<string, unknown>).sort();
    append('{');
    if (keys.length > 0) {
      if (pretty) append('\n');
      for (let index = 0; index < keys.length; index += 1) { const key = keys[index]!; if (index > 0) append(pretty ? ',\n' : ','); if (pretty) append(indent); append(JSON.stringify(key)); append(pretty ? ': ' : ':'); visit((item as Record<string, unknown>)[key], depth + 1); }
      if (pretty) { append('\n'); append(closeIndent); }
    }
    append('}');
  };
  visit(normalized, 0);
  append('\n');
  return chunks.join('');
}

/** Conservative preflight for renderers whose escaping can expand input text. */
export function assertProjectedReportBytes(value: unknown, multiplier: number, overhead = 65_536): void {
  if (typeof multiplier !== 'number' || !Number.isFinite(multiplier) || multiplier < 1 || multiplier > 8 ||
    typeof overhead !== 'number' || !Number.isSafeInteger(overhead) || overhead < 0 || overhead > MAX_SERIALIZED_REPORT_BYTES) throw new Error('Report size estimate parameters are invalid.');
  const normalized = cloneJsonInput(value);
  const stack: unknown[] = [normalized];
  let textBytes = 0;
  let nodes = 0;
  while (stack.length > 0) {
    const item = stack.pop();
    nodes += 1;
    if (nodes > 500_000) throw new Error('Report rendering work limit exceeded.');
    if (typeof item === 'string') textBytes += Buffer.byteLength(item, 'utf8');
    else if (Array.isArray(item)) for (const child of item) stack.push(child);
    else if (item !== null && typeof item === 'object') for (const child of Object.values(item as Record<string, unknown>)) stack.push(child);
    if (textBytes * multiplier + overhead > MAX_SERIALIZED_REPORT_BYTES) throw new Error('Projected report output exceeds its configured limit.');
  }
}

function cloneJsonInput(input: unknown): unknown {
  const active = new WeakSet<object>();
  const seen = new WeakSet<object>();
  let nodes = 0;
  let bytes = 0;
  const clone = (value: unknown, depth: number): unknown => {
    nodes += 1;
    if (nodes > 500_000 || depth > 32) throw new Error('JSON input exceeds its node or nesting limit.');
    if (value === null || typeof value === 'boolean') return value;
    if (typeof value === 'string') {
      bytes += Buffer.byteLength(value, 'utf8');
      if (bytes > MAX_SERIALIZED_REPORT_BYTES) throw new Error('JSON input exceeds its byte limit.');
      return value;
    }
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) throw new Error('JSON input contains a non-finite number.');
      return value;
    }
    if (typeof value !== 'object' || value === undefined) throw new Error('JSON input contains an unsupported value.');
    if (seen.has(value)) throw new Error('JSON input cannot contain cycles or shared object references.');
    seen.add(value); active.add(value);
    try {
      if (Array.isArray(value)) {
        if (Object.getPrototypeOf(value) !== Array.prototype || value.length > 100_000) throw new Error('JSON arrays must be bounded standard arrays.');
        const keys = Reflect.ownKeys(value);
        if (keys.length !== value.length + 1 || Object.getOwnPropertySymbols(value).length !== 0) throw new Error('JSON arrays must be dense and cannot have custom properties.');
        const output: unknown[] = [];
        for (let index = 0; index < value.length; index += 1) {
          const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
          if (descriptor === undefined || !('value' in descriptor)) throw new Error('JSON arrays cannot contain accessors or holes.');
          output.push(clone(descriptor.value, depth + 1));
        }
        return output;
      }
      const prototype = Object.getPrototypeOf(value);
      if (prototype !== Object.prototype && prototype !== null) throw new Error('JSON records must be ordinary objects.');
      const keys = Reflect.ownKeys(value);
      if (keys.length > 100_000 || keys.some((key) => typeof key !== 'string' || key === '__proto__' || key === 'constructor' || key === 'prototype' || key === 'toJSON')) throw new Error('JSON record has unsupported keys.');
      const output: Record<string, unknown> = {};
      for (const key of keys as string[]) {
        bytes += Buffer.byteLength(key, 'utf8');
        if (bytes > MAX_SERIALIZED_REPORT_BYTES) throw new Error('JSON input exceeds its byte limit.');
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (descriptor === undefined || !('value' in descriptor)) throw new Error('JSON records cannot contain accessors.');
        output[key] = clone(descriptor.value, depth + 1);
      }
      return output;
    } finally {
      active.delete(value);
    }
  };
  return clone(input, 0);
}
