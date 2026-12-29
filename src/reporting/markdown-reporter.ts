import { validateCanonicalReport } from './report-validation.js';
import type { CanonicalReport } from './report.types.js';
import { MAX_SERIALIZED_REPORT_BYTES } from './report-limits.js';
import { assertProjectedReportBytes } from './stable-json.js';
function md(value: unknown): string {
  if (typeof value !== 'string' && typeof value !== 'number') throw new Error('Markdown text must be a primitive string or number.');
  return String(value)
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ')
    .replace(/(?:https?:\/\/|ftp:\/\/|www\.)[^\s<>]+/giu, '[external URL omitted]')
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/giu, '[email omitted]')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/[\\`*_{}\[\]()#+.!|~^-]/g, '\\$&')
    .replace(/[\r\n]+/g, ' ');
}
export function renderMarkdownReport(input: unknown): string {
  const report: CanonicalReport = validateCanonicalReport(input);
  const evidenceReferences = report.threats.reduce((sum, item) => sum + item.supportingEvidence.length, 0);
  const projectedSyntax = 65_536 + report.baseFindings.length * 256 + report.threats.length * 320 +
    report.dependencyReachability.sourceObservations.length * 112 + report.integrity.results.length * 96 + evidenceReferences * 32 +
    report.remediationGuidance.length * 32 + report.analysisLimitations.length * 32;
  // Markdown entity neutralization expands '&' to five ASCII bytes; account
  // for the maximum per-input-byte expansion before building report lines.
  assertProjectedReportBytes(report, 5, projectedSyntax);
  const lines = [`# NPM Sentinel security report`, ``, `Report: ${md(report.reportIdentity)} · schema ${md(report.schemaVersion)} · tool ${md(report.tool.version)}`, ``, `## Executive summary`, ``, md(report.executiveSummary), ``, `Risk score: ${report.riskAssessment.finalScore}/100 (${md(report.riskAssessment.riskLevel)}); ${md(report.riskScoreStatus)}. Malware verdict: Unknown.`, ``, `## Scope`, ``, `Package: ${md(report.scope.packageIdentity)}; completeness: ${md(report.scope.completeness)}.`, `Claimed identity: ${md(report.packageIdentities.claimed)}; observed identity: ${md(report.packageIdentities.observed ?? 'unavailable')}.`, ``, `## Base findings`, ``];
  if (report.baseFindings.length === 0) lines.push('No base findings.', '');
  for (const item of report.baseFindings) lines.push(`### ${md(item.ruleId)} — ${md(item.name)}`, ``, `Severity: ${md(item.severity)}; scope: ${md(item.dependencyScope ?? 'not applicable')}.`, ``, md(item.description), ``, `Evidence: ${md(item.evidence)}`, ``, `Remediation: ${md(item.remediation)}`, '');
  lines.push('## Threat assessment', '');
  if (report.threats.length === 0) lines.push('No correlated threat patterns.', '');
  for (const item of report.threats) lines.push(`### ${md(item.ruleId)} — ${md(item.name)}`, '', `Severity: ${md(item.severity)}; indicator confidence: ${md(item.indicatorConfidence)}; package attribution: ${md(item.packageAttributionConfidence)}.`, '', md(item.explanation), '', `Evidence references: ${item.supportingEvidence.map((ref) => md(`${ref.ruleId ?? ref.evidenceKind} ${ref.evidenceIdentity}`)).join(', ')}`, '');
  lines.push('## Dependency reachability', '', `${report.dependencyReachability.available ? 'Available' : 'Unavailable'}; ${report.dependencyReachability.sourceObservations.length} source observations.`, '', ...report.dependencyReachability.sourceObservations.map((item) => `- ${md(item.packageName)} [${md(item.scope)}]: ${md(item.status)}`), '', '## Integrity', '', `${md(report.integrity.status)}; ${report.integrity.findingCount} finding(s). ${md(report.integrity.limitation ?? '')}`, '', ...report.integrity.results.map((item) => `- ${md(item.ruleId)} — ${md(item.identity)}: ${md(item.verificationStatus)}`), '', '## Scoring explanations', '', ...(report.riskAssessment.explanations.length === 0 ? ['No scoring adjustments.'] : report.riskAssessment.explanations.map((item) => `- ${md(item.explanation)}`)), '', '## Remediation guidance', '', ...report.remediationGuidance.map((item) => `- ${md(item)}`), '', '## Limitations', '', ...report.analysisLimitations.map((item) => `- ${md(item)}`), '');
  const output = `${lines.join('\n')}\n`;
  if (Buffer.byteLength(output,'utf8') > MAX_SERIALIZED_REPORT_BYTES) throw new Error('Markdown report exceeds its configured limit.');
  return output;
}
