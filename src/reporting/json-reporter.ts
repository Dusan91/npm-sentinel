import { validateCanonicalReport } from './report-validation.js';
import { stableJson } from './stable-json.js';
import { MAX_SERIALIZED_REPORT_BYTES } from './report-limits.js';
import type { CanonicalReport } from './report.types.js';
export function renderJsonReport(input: unknown): string {
  const report: CanonicalReport = validateCanonicalReport(input);
  return stableJson(report);
}
export function parseJsonReport(text: string): CanonicalReport {
  if (typeof text !== 'string') throw new Error('Imported report input must be a string.');
  if (Buffer.byteLength(text, 'utf8') > MAX_SERIALIZED_REPORT_BYTES) throw new Error('Imported report exceeds its configured limit.');
  let value: unknown;
  try { value = JSON.parse(text) as unknown; } catch { throw new Error('Imported report is malformed JSON.'); }
  return validateCanonicalReport(value);
}
