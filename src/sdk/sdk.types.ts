import type { ExpectedIntegrityMetadata } from '../integrity/integrity.types.js';
import type { CanonicalReport, ReportFormat } from '../reporting/report.types.js';
import type { ReportComparison } from '../reporting/report.types.js';

export interface SentinelOptions {
  readonly workspaceRoot: string;
  readonly maxConcurrentOperations?: number;
}
export interface PathInput { readonly path: string; readonly signal?: AbortSignal; }
export interface JavaScriptScanInput extends PathInput { readonly sourceType?: 'script' | 'module'; }
export interface DependencyScanInput extends PathInput { readonly lockfilePath?: string; }
export interface IntegrityScanInput extends PathInput { readonly expected: readonly ExpectedIntegrityMetadata[]; }
export interface ThreatScanInput extends PathInput {}
export interface GenerateReportInput { readonly report: unknown; readonly format: ReportFormat; readonly signal?: AbortSignal; }
export interface CompareReportsInput { readonly baseline: unknown; readonly current: unknown; readonly signal?: AbortSignal; }

export interface SentinelCapabilities {
  readonly version: string;
  readonly reportSchemaVersion: string;
  readonly analysisModes: readonly ['package','javascript','dependencies','hash','integrity','supply-chain-threats'];
  readonly reportFormats: readonly ['json','html','markdown','sarif'];
  readonly maxConcurrentOperations: number;
  readonly queuePolicy: 'reject-when-full';
  readonly cancellation: 'checked-before-and-after-operation; synchronous analysis is not interruptible';
}

export interface Sentinel {
  scanPackage(input: PathInput): Promise<CanonicalReport>;
  scanJavaScript(input: JavaScriptScanInput): Promise<CanonicalReport>;
  scanDependencies(input: DependencyScanInput): Promise<CanonicalReport>;
  hashArtifact(input: PathInput): Promise<CanonicalReport>;
  verifyIntegrity(input: IntegrityScanInput): Promise<CanonicalReport>;
  scanThreats(input: ThreatScanInput): Promise<CanonicalReport>;
  generateReport(input: GenerateReportInput): Promise<string>;
  compareReports(input: CompareReportsInput): Promise<ReportComparison>;
  getCapabilities(): SentinelCapabilities;
  getVersion(): string;
}
