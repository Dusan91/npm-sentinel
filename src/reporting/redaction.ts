import { MAX_REPORT_TEXT_CODE_UNITS } from './report-limits.js';

const JSON_CREDENTIAL = /(["'](?:password|passwd|token|api[_-]?key|secret|authorization|auth|credential|client[_-]?secret)["']\s*:\s*)("(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|[^\s,}\]]*)/giu;
const ASSIGNMENT_CREDENTIAL = /\b(password|passwd|token|api[_-]?key|secret|authorization|auth|credential|client[_-]?secret)\b\s*([=:])\s*("(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|[^\s,;]+)/giu;
const SENSITIVE_URL_USERINFO = /(https?:\/\/)[^/@\s]+@/giu;
const URL_QUERY_SEGMENT = /([?&])([^=&#\s]+)=([^&#\s]*)/gu;
const ABSOLUTE_HOME = /(?:\/Users\/|\/home\/)[^/\s]+/gu;
const WINDOWS_HOME = /(?:[A-Za-z]:[\\/](?:Users|home)[\\/]|\\(?:Users|home)\\)[^\\/\s]+/gu;

function decodeQueryKey(key: string): string | undefined {
  try { return decodeURIComponent(key.replace(/\+/g, ' ')); } catch { return undefined; }
}
function sensitiveQueryKey(key: string): boolean {
  const normalized = decodeQueryKey(key);
  return normalized !== undefined && /^(?:token|key|password|passwd|secret|signature|credential|api[_-]?key|client[_-]?secret|authorization|auth)$/i.test(normalized);
}
/** Redacts a single bounded string. Aggregate report budgets are enforced by the caller before invoking this function. */
export function redactText(input: unknown): string {
  if (typeof input !== 'string') throw new Error('Redaction input must be a string.');
  if (input.length > MAX_REPORT_TEXT_CODE_UNITS) throw new Error('Report text exceeds its configured UTF-16 code-unit limit.');
  return input.replace(JSON_CREDENTIAL, '$1"[REDACTED]"')
    .replace(ASSIGNMENT_CREDENTIAL, (_whole, key: string, separator: string) => `${key}${separator}"[REDACTED]"`)
    .replace(SENSITIVE_URL_USERINFO, '$1[REDACTED]@')
    .replace(URL_QUERY_SEGMENT, (whole, separator: string, key: string) => sensitiveQueryKey(key) ? `${separator}${key}=[REDACTED]` : whole)
    .replace(ABSOLUTE_HOME, '[LOCAL_PATH]')
    .replace(WINDOWS_HOME, '[LOCAL_PATH]')
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');
}
