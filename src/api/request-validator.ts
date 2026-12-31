import { z } from 'zod';

const path = z.string().min(1).max(4_096).refine((value) => !value.includes('\0') && !value.includes(':') && !value.startsWith('/') && !/^[A-Za-z]:[\\/]/.test(value) &&
  !value.startsWith('\\\\') && value.split(/[\\/]+/).every((part) => part.length > 0 && part !== '.' && part !== '..'), 'invalid workspace-relative path');
const expectedItem = z.object({ identity: z.string().min(1).max(4_096), metadata: z.string().max(16_384).optional() }).strict();
const report = z.unknown();

export const API_SCHEMAS = Object.freeze({
  scanPackage: z.object({ path }).strict(),
  scanJavaScript: z.object({ path, sourceType: z.enum(['script', 'module']).optional() }).strict(),
  scanDependencies: z.object({ path, lockfilePath: path.optional() }).strict(),
  scanThreats: z.object({ path }).strict(),
  hashArtifact: z.object({ path }).strict(),
  verifyArtifact: z.object({ path, expected: z.array(expectedItem).max(64) }).strict(),
  generateReport: z.object({ report, format: z.enum(['json', 'html', 'markdown', 'sarif']) }).strict(),
  compareReports: z.object({ baseline: report, current: report }).strict(),
});

export type ApiOperation = keyof typeof API_SCHEMAS;
export const API_OPERATION_NAMES: readonly ApiOperation[] = Object.freeze(Object.keys(API_SCHEMAS) as ApiOperation[]);

export function validateApiBody(operation: ApiOperation, body: unknown): Record<string, unknown> {
  const result = API_SCHEMAS[operation].safeParse(body);
  if (!result.success) throw new Error('INVALID_INPUT');
  return result.data as Record<string, unknown>;
}

/** Reject duplicate keys before JSON.parse, which otherwise silently keeps the last value. */
export function parseStrictJson(text: string): unknown {
  let i = 0;
  const ws = (): void => { while (i < text.length && /[\t\n\r ]/.test(text[i]!)) i += 1; };
  const stringToken = (): string => {
    const start = i;
    if (text[i] !== '"') throw new Error('PARSE_ERROR');
    i += 1;
    while (i < text.length) {
      const c = text[i++]!;
      if (c === '"') return JSON.parse(text.slice(start, i)) as string;
      if (c === '\\') { if (i >= text.length) throw new Error('PARSE_ERROR'); i += 1; }
      else if (c.charCodeAt(0) < 0x20) throw new Error('PARSE_ERROR');
    }
    throw new Error('PARSE_ERROR');
  };
  const value = (depth: number): void => {
    if (depth > 64) throw new Error('RESOURCE_LIMIT');
    ws(); const c = text[i];
    if (c === '{') {
      i += 1; ws(); const keys = new Set<string>();
      if (text[i] === '}') { i += 1; return; }
      while (true) {
        ws(); const key = stringToken(); if (keys.has(key)) throw new Error('DUPLICATE_KEY'); keys.add(key);
        ws(); if (text[i++] !== ':') throw new Error('PARSE_ERROR'); value(depth + 1); ws();
        if (text[i] === '}') { i += 1; return; }
        if (text[i++] !== ',') throw new Error('PARSE_ERROR');
      }
    }
    if (c === '[') {
      i += 1; ws(); if (text[i] === ']') { i += 1; return; }
      while (true) { value(depth + 1); ws(); if (text[i] === ']') { i += 1; return; } if (text[i++] !== ',') throw new Error('PARSE_ERROR'); }
    }
    if (c === '"') { stringToken(); return; }
    const rest = text.slice(i);
    const literal = /^(?:true|false|null)/.exec(rest)?.[0];
    if (literal) { i += literal.length; return; }
    const number = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(rest)?.[0];
    if (number) { i += number.length; return; }
    throw new Error('PARSE_ERROR');
  };
  value(0); ws(); if (i !== text.length) throw new Error('PARSE_ERROR');
  try { return JSON.parse(text) as unknown; } catch { throw new Error('PARSE_ERROR'); }
}
