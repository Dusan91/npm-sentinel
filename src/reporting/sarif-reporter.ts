import { validateCanonicalReport } from './report-validation.js';
import { REMEDIATION_CATALOG } from './remediation-catalog.js';
import { TOOL_VERSION, type CanonicalReport } from './report.types.js';
import { stableJson } from './stable-json.js';
import { assertProjectedReportBytes } from './stable-json.js';
function level(severity: string): 'error' | 'warning' | 'note' { return severity === 'critical' || severity === 'high' ? 'error' : severity === 'medium' ? 'warning' : 'note'; }
function safeUri(path: string): string | undefined {
  if (path.length === 0 || path.startsWith('/') || path.startsWith('\\') || /^[a-z][a-z0-9+.-]*:/i.test(path) || path.split(/[\\/]/).includes('..')) return undefined;
  return path.split('/').map(encodeURIComponent).join('/');
}
export function renderSarifReport(input: unknown): string {
  const report: CanonicalReport = validateCanonicalReport(input);
  const referenceCount = report.threats.reduce((sum, item) => sum + item.supportingEvidence.length, 0);
  assertProjectedReportBytes(report, 6, 65_536 + report.baseFindings.length * 512 + report.threats.length * 512 + referenceCount * 128);
  const ruleIds = [...new Set([...report.baseFindings.map((item) => item.ruleId), ...report.threats.map((item) => item.ruleId)])].sort();
  const rules = ruleIds.map((id) => ({ id, name: REMEDIATION_CATALOG[id]?.title ?? id, shortDescription: { text: REMEDIATION_CATALOG[id]?.guidance ?? id } }));
  const results = [
    ...report.baseFindings.map((item) => ({ ruleId: item.ruleId, level: level(item.severity), message: { text: `${item.name}: ${item.description}` }, partialFingerprints: { 'npmSentinel/v1': item.fingerprint }, properties: { findingKind: 'base', category: item.category, provenance: item.provenance, dependencyScope: item.dependencyScope ?? 'not-applicable', integrityStatus: item.integrityStatus ?? 'not-applicable', remediation: item.remediation }, ...(safeUri(item.sourceIdentity ?? '') === undefined ? {} : { locations: [{ physicalLocation: { artifactLocation: { uri: safeUri(item.sourceIdentity!)! }, ...(item.location === undefined ? {} : { region: { startLine: item.location.line, startColumn: item.location.column + 1 } }) } }] }) })),
    ...report.threats.map((item) => ({ ruleId: item.ruleId, level: level(item.severity), message: { text: `${item.name}: ${item.explanation}` }, partialFingerprints: { 'npmSentinel/v1': item.fingerprint }, properties: { findingKind: 'threat', indicatorConfidence: item.indicatorConfidence, packageAttributionConfidence: item.packageAttributionConfidence, dependencyScope: item.dependencyScope ?? 'not-applicable', supportingEvidence: item.supportingEvidence.map((ref) => ref.fingerprint), unverifiedRelationships: item.unverifiedRelationships } })),
  ];
  const value = { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{ tool: { driver: { name: 'NPM Sentinel', version: TOOL_VERSION, rules } }, results, properties: { reportSchemaVersion: report.schemaVersion, analysisMode: report.analysisMode, analysisAvailability: report.analysisAvailability, analysisCompleteness: report.scope.completeness, completenessReasons: report.scope.reasons, dependencyGraphStatus: report.dependencyGraph.status, integrityStatus: report.integrity.status, riskScore: report.riskAssessment.finalScore, riskScoreStatus: report.riskScoreStatus, threatCount: report.threats.length, malwareVerdict: report.malwareVerdict, unverifiedRelationships: report.unverifiedRelationships, limitations: report.analysisLimitations } }] };
  return stableJson(value);
}
