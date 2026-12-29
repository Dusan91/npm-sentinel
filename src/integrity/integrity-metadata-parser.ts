import type { ParsedIntegrityMetadata, ParsedIntegrityToken } from './integrity.types.js';

// Metadata uses UTF-16 code units; token and digest counts are independent caps.
export const MAX_INTEGRITY_METADATA_LENGTH = 16_384;
export const MAX_INTEGRITY_METADATA_TOKENS = 64;
export const MAX_INTEGRITY_DIGESTS = 64;

const DIGEST_LENGTHS: Readonly<Record<string, number>> = Object.freeze({
  md5: 16,
  sha1: 20,
  sha256: 32,
  sha384: 48,
  sha512: 64,
});
const SUPPORTED = new Set(['sha256', 'sha384', 'sha512']);
const WEAK = new Set(['md5', 'sha1']);
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function decodeCanonicalBase64(value: string): Buffer | undefined {
  if (value.length === 0 || !BASE64.test(value)) return undefined;
  const decoded = Buffer.from(value, 'base64');
  return decoded.toString('base64') === value ? decoded : undefined;
}

/** Supports whitespace-separated `algorithm-base64` tokens without SRI options. */
export function parseIntegrityMetadata(metadata: string): ParsedIntegrityMetadata {
  if (typeof metadata !== 'string') throw new Error('Integrity metadata must be a string.');
  if (metadata.length > MAX_INTEGRITY_METADATA_LENGTH) {
    throw new Error(`Integrity metadata exceeds the ${MAX_INTEGRITY_METADATA_LENGTH}-code-unit limit.`);
  }
  const rawTokens = metadata.trim().length === 0 ? [] : metadata.trim().split(/\s+/);
  if (rawTokens.length > MAX_INTEGRITY_METADATA_TOKENS || rawTokens.length > MAX_INTEGRITY_DIGESTS) {
    throw new Error(`Integrity metadata exceeds the ${MAX_INTEGRITY_METADATA_TOKENS}-token limit.`);
  }
  const tokens: ParsedIntegrityToken[] = [];
  const invalidTokens: string[] = [];
  const unsupportedSyntax: string[] = [];
  const seen = new Set<string>();
  for (const raw of rawTokens) {
    if (raw.includes('?')) {
      unsupportedSyntax.push(raw);
      continue;
    }
    const match = /^([A-Za-z0-9]+)-([A-Za-z0-9+/]+={0,2})$/.exec(raw);
    if (match === null) {
      invalidTokens.push(raw);
      continue;
    }
    const algorithm = match[1]!;
    const digestBase64 = match[2]!;
    const decoded = decodeCanonicalBase64(digestBase64);
    if (decoded === undefined) {
      invalidTokens.push(raw);
      continue;
    }
    const expectedLength = DIGEST_LENGTHS[algorithm];
    if (expectedLength !== undefined && decoded.length !== expectedLength) {
      invalidTokens.push(raw);
      continue;
    }
    const strength: ParsedIntegrityToken['strength'] = SUPPORTED.has(algorithm)
      ? 'supported' : WEAK.has(algorithm) ? 'weak' : 'unsupported';
    const identity = `${algorithm}\0${digestBase64}`;
    if (seen.has(identity)) continue;
    seen.add(identity);
    tokens.push({ algorithm, digestBase64, digestBytes: decoded.length, strength });
  }
  return { original: metadata, tokens, invalidTokens, unsupportedSyntax };
}
