import type { McpToolName } from './mcp.types.js';
import { TOOL_SCHEMAS } from './request-validator.js';

export const TOOL_REGISTRY: Readonly<Record<McpToolName, { readonly description: string; readonly inputSchema: typeof TOOL_SCHEMAS[McpToolName] }>> = Object.freeze({
  sentinel_scan_package: { description: 'Inspect an explicitly selected package manifest for supply-chain indicators. This is defensive analysis and does not certify malware safety.', inputSchema: TOOL_SCHEMAS.sentinel_scan_package },
  sentinel_scan_javascript: { description: 'Statically inspect an explicitly selected JavaScript file. Analyzed code is never executed; results do not certify safety.', inputSchema: TOOL_SCHEMAS.sentinel_scan_javascript },
  sentinel_scan_dependencies: { description: 'Analyze a package manifest and optional explicitly selected lockfile for dependency indicators and reachability.', inputSchema: TOOL_SCHEMAS.sentinel_scan_dependencies },
  sentinel_hash_artifact: { description: 'Compute supported digests for an explicitly selected artifact; hash-only analysis does not verify integrity or safety.', inputSchema: TOOL_SCHEMAS.sentinel_hash_artifact },
  sentinel_verify_integrity: { description: 'Compare an explicitly selected artifact with caller-provided integrity metadata. A match is not an authenticity or safety certification.', inputSchema: TOOL_SCHEMAS.sentinel_verify_integrity },
  sentinel_scan_threats: { description: 'Correlate observations from an explicitly selected threat-context document and its referenced workspace files.', inputSchema: TOOL_SCHEMAS.sentinel_scan_threats },
  sentinel_generate_report: { description: 'Validate and render a canonical report in JSON, HTML, Markdown or SARIF without writing files.', inputSchema: TOOL_SCHEMAS.sentinel_generate_report },
  sentinel_compare_reports: { description: 'Compare two canonical reports conservatively; imported reports are not authenticated.', inputSchema: TOOL_SCHEMAS.sentinel_compare_reports },
  sentinel_get_capabilities: { description: 'Return supported analysis modes, report formats and public resource behavior.', inputSchema: TOOL_SCHEMAS.sentinel_get_capabilities },
  sentinel_get_version: { description: 'Return the NPM Sentinel SDK version.', inputSchema: TOOL_SCHEMAS.sentinel_get_version },
});
