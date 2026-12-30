import { REPORT_SCHEMA_VERSION, TOOL_VERSION } from '../reporting/report.types.js';
import { MAX_CONCURRENT_OPERATIONS } from './operation-manager.js';
import type { SentinelCapabilities } from './sdk.types.js';

export const SDK_VERSION = TOOL_VERSION;
export function createCapabilities(maxConcurrentOperations: number): SentinelCapabilities {
  return Object.freeze({
    version: SDK_VERSION,
    reportSchemaVersion: REPORT_SCHEMA_VERSION,
    analysisModes: Object.freeze(['package','javascript','dependencies','hash','integrity','supply-chain-threats'] as const),
    reportFormats: Object.freeze(['json','html','markdown','sarif'] as const),
    maxConcurrentOperations: Math.min(maxConcurrentOperations, MAX_CONCURRENT_OPERATIONS),
    queuePolicy: 'reject-when-full' as const,
    cancellation: 'checked-before-and-after-operation; synchronous analysis is not interruptible' as const,
  });
}
