export { createSentinel } from './sentinel.js';
export { SentinelError } from './sdk.errors.js';
export type { SentinelErrorCode } from './sdk.errors.js';
export type { CanonicalReport, ReportComparison, ReportFormat } from '../reporting/report.types.js';
export type { ExpectedIntegrityMetadata } from '../integrity/integrity.types.js';
export type { Sentinel, SentinelOptions, SentinelCapabilities, PathInput, JavaScriptScanInput, DependencyScanInput,
  IntegrityScanInput, ThreatScanInput, GenerateReportInput, CompareReportsInput } from './sdk.types.js';
