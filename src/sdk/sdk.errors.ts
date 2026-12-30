export type SentinelErrorCode = 'INVALID_INPUT' | 'ACCESS_DENIED' | 'RESOURCE_LIMIT' | 'PARSE_ERROR' |
  'UNSUPPORTED_FORMAT' | 'IO_ERROR' | 'ANALYSIS_FAILED' | 'CANCELLED' | 'CAPACITY_EXCEEDED';

const PUBLIC_MESSAGES: Readonly<Record<SentinelErrorCode, string>> = Object.freeze({
  INVALID_INPUT: 'The SDK input is invalid.',
  ACCESS_DENIED: 'The requested path is outside the authorized workspace or is not an allowed regular file.',
  RESOURCE_LIMIT: 'The operation exceeded a configured resource limit.',
  PARSE_ERROR: 'The input could not be parsed.',
  UNSUPPORTED_FORMAT: 'The requested report format is unsupported.',
  IO_ERROR: 'A required local file operation failed.',
  ANALYSIS_FAILED: 'The analysis could not be completed.',
  CANCELLED: 'The operation was cancelled.',
  CAPACITY_EXCEEDED: 'The SDK operation capacity is full.',
});

export class SentinelError extends Error {
  readonly code: SentinelErrorCode;
  readonly operation: string;

  constructor(code: SentinelErrorCode, operation: string) {
    super(PUBLIC_MESSAGES[code]);
    this.name = 'SentinelError';
    this.code = code;
    this.operation = operation;
  }

  toJSON(): { readonly name: 'SentinelError'; readonly code: SentinelErrorCode; readonly operation: string; readonly message: string } {
    return { name: 'SentinelError', code: this.code, operation: this.operation, message: this.message };
  }
}

export function mapSdkError(error: unknown, operation: string): SentinelError {
  if (error instanceof SentinelError) return error;
  if (error instanceof Error && error.name === 'AbortError') return new SentinelError('CANCELLED', operation);
  if (error instanceof SyntaxError) return new SentinelError('PARSE_ERROR', operation);
  const message = error instanceof Error ? error.message : '';
  if (/path escapes|relative path|symbolic link|outside the authorized workspace/i.test(message)) return new SentinelError('ACCESS_DENIED', operation);
  if (/unsupported format/i.test(message)) return new SentinelError('UNSUPPORTED_FORMAT', operation);
  if (/exceed|maximum|limit|too many|oversized/i.test(message)) return new SentinelError('RESOURCE_LIMIT', operation);
  if (/JSON|UTF-8|encoded data|malformed|parse|syntax/i.test(message)) return new SentinelError('PARSE_ERROR', operation);
  if (error !== null && typeof error === 'object' && 'code' in error &&
      ['ENOENT','EACCES','EPERM','EISDIR','ENOTDIR','ELOOP','EMFILE','ENFILE'].includes(String((error as { code?: unknown }).code))) {
    return new SentinelError('IO_ERROR', operation);
  }
  return new SentinelError('ANALYSIS_FAILED', operation);
}
