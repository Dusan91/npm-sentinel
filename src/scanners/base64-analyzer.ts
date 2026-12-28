export const MIN_BASE64_LENGTH = 16;
export const LARGE_BASE64_LENGTH = 256;
export const MAX_BASE64_LENGTH = 65_536;

export interface Base64Analysis {
  readonly isBase64: boolean;
  readonly encodedLength: number;
  readonly decodedByteLength: number;
  readonly isLarge: boolean;
}

function rejectedAnalysis(encodedLength: number): Base64Analysis {
  return {
    isBase64: false,
    encodedLength,
    decodedByteLength: 0,
    isLarge: false,
  };
}

export function analyzeBase64(value: string): Base64Analysis {
  const encodedLength = value.length;

  if (
    encodedLength < MIN_BASE64_LENGTH ||
    encodedLength > MAX_BASE64_LENGTH ||
    encodedLength % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    return rejectedAnalysis(encodedLength);
  }

  const decoded = Buffer.from(value, 'base64');
  const canonicalEncoding = decoded.toString('base64');
  if (canonicalEncoding !== value) {
    return rejectedAnalysis(encodedLength);
  }

  return {
    isBase64: true,
    encodedLength,
    decodedByteLength: decoded.length,
    isLarge: encodedLength >= LARGE_BASE64_LENGTH,
  };
}
